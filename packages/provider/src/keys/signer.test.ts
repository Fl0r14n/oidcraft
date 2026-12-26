import { afterEach, describe, expect, setSystemTime, test } from 'bun:test'
import { externalKey, generateKey, staticKeyStore } from '@oidcraft/adapter'
import { createLocalJWKSet, decodeProtectedHeader, type JSONWebKeySet, jwtVerify } from 'jose'
import type { ProviderConfig } from '../config'
import type { Client } from '../index'
import { adapter, basic, build, client, drive, ISSUER, loginAndConsent, post, provider, REDIRECT, useFlow, verifier } from '../test-flow'

const rs256 = await generateKey('RS256')
const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])) as CryptoKeyPair
const publicKey = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
const signHere = async (data: Uint8Array) =>
  new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, data as BufferSource))

useFlow()

/** The default provider, signing with a key kept elsewhere; `kms.sign` is swapped to make it fail. */
const withKms = async (over: Partial<Client> = {}, config: Partial<ProviderConfig> = {}) => {
  const kms = { sign: signHere }
  const key = await externalKey({ alg: 'ES256', publicKey, sign: data => kms.sign(data) })
  await adapter.clients.upsert?.(client({ accessTokenFormat: 'jwt', ...over }))
  const errors: unknown[] = []
  drive(
    build({
      adapter: { ...adapter, keys: staticKeyStore([key, rs256]) },
      onError: error => {
        errors.push(error)
      },
      ...config
    })
  )
  return { kms, key, errors }
}

const down = async () => {
  throw new Error('KMS is unreachable')
}

const redeemCode = (code: string) =>
  post('/token', { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier }, { authorization: basic() })
const refresh = (refreshToken: string) =>
  post('/token', { grant_type: 'refresh_token', refresh_token: refreshToken }, { authorization: basic() })
const codeFrom = async () => (await loginAndConsent()).location.searchParams.get('code') as string

describe('a key that signs elsewhere (FR-C10)', () => {
  test('signs both tokens, which the published key set verifies and the provider accepts', async () => {
    const { key } = await withKms()
    const tokens = await (await redeemCode(await codeFrom())).json()
    const published = (await (await provider.handle(new Request(`${ISSUER}/jwks`))).json()) as JSONWebKeySet
    expect(published.keys.map(jwk => jwk.kid)).toEqual([key.kid, rs256.kid])
    for (const [token, typ] of [
      [tokens.id_token, 'JWT'],
      [tokens.access_token, 'at+jwt']
    ]) {
      expect(decodeProtectedHeader(token)).toEqual({ alg: 'ES256', kid: key.kid, typ })
      expect((await jwtVerify(token, createLocalJWKSet(published), { issuer: ISSUER })).payload.sub).toBe('ada')
    }
    const userinfo = await provider.handle(
      new Request(`${ISSUER}/userinfo`, { headers: { authorization: `Bearer ${tokens.access_token}` } })
    )
    expect(userinfo.status).toBe(200)
  })

  // A KMS pointed at the wrong key signs without complaint, and every client would then refuse the token.
  test('a key written as a class keeps its own state', async () => {
    class KmsKey {
      kid = rs256.kid
      alg = 'RS256'
      publicJwk = rs256.publicJwk
      calls = 0
      async sign(data: Uint8Array) {
        this.calls++
        const key = await crypto.subtle.importKey(
          'jwk',
          rs256.privateJwk as JsonWebKey,
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
          false,
          ['sign']
        )
        return new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, data as BufferSource))
      }
    }
    const key = new KmsKey()
    drive(build({ adapter: { ...adapter, keys: staticKeyStore([key]) } }))
    expect((await redeemCode(await codeFrom())).status).toBe(200)
    expect(key.calls).toBeGreaterThan(0)
  })

  test('a signature the public key does not verify is an error, never a token', async () => {
    const { kms, errors } = await withKms()
    const code = await codeFrom()
    kms.sign = async data => (await signHere(data)).reverse()
    const refused = await redeemCode(code)
    expect(refused.status).toBe(500)
    expect((await refused.json()).error).toBe('server_error')
    expect(String(errors[0])).toContain('does not verify as ES256')
  })
})

// NFR-D7: a client whose refresh token was spent by a request that then failed would present it again, and be revoked as a thief (FR-T3).
describe('a signing failure spends nothing (NFR-D7)', () => {
  afterEach(() => {
    setSystemTime()
  })

  test('an authorization code redeems once signing works again', async () => {
    const { kms } = await withKms()
    const code = await codeFrom()
    kms.sign = down
    expect((await redeemCode(code)).status).toBe(500)
    kms.sign = signHere
    expect((await redeemCode(code)).status).toBe(200)
    expect((await redeemCode(code)).status).toBe(400)
  })

  test('a refresh token rotates once signing works again', async () => {
    const { kms } = await withKms()
    const { refresh_token: first } = await (await redeemCode(await codeFrom())).json()
    kms.sign = down
    expect((await refresh(first)).status).toBe(500)
    kms.sign = signHere
    const rotated = await refresh(first)
    expect(rotated.status).toBe(200)
    const { refresh_token: second } = await rotated.json()
    expect((await refresh(second)).status).toBe(200)
    expect((await refresh(first)).status).toBe(400)
  })

  test('an approved device code redeems once signing works again', async () => {
    const grantType = 'urn:ietf:params:oauth:grant-type:device_code'
    const { kms } = await withKms({ grantTypes: [grantType] }, { features: { deviceFlow: true } })
    const issued = await (await post('/device/authorize', { scope: 'openid' }, { authorization: basic() })).json()
    await adapter.sessions.upsert({ id: 's1', accountId: 'ada', authTime: Date.now(), clients: [], expiresAt: Date.now() + 60_000 })
    await provider.device.resolve(issued.user_code, { accountId: 'ada', sessionId: 's1', scopes: ['openid'] })
    const poll = () => post('/token', { grant_type: grantType, device_code: issued.device_code }, { authorization: basic() })
    kms.sign = down
    expect((await poll()).status).toBe(500)
    kms.sign = signHere
    setSystemTime(new Date(Date.now() + 6_000))
    expect((await poll()).status).toBe(200)
    setSystemTime(new Date(Date.now() + 6_000))
    expect((await (await poll()).json()).error).toBe('expired_token')
  })
})
