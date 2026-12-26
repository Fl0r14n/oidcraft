import { afterEach, beforeEach, describe, expect, spyOn, test } from 'bun:test'
import {
  createDpopProof,
  type DpopAnswer,
  type DpopSigner,
  defaultOAuthFunctions,
  dpopThumbprint,
  generateDpopKeys,
  type OpenIdConfig
} from '@oidcraft/core'
import { adapter, build, client, drive, ISSUER, loginAndConsent, provider, REDIRECT, useFlow, verifier } from '../test-flow'

/** The proofs `@oidcraft/core` makes, as a browser client uses them, against what this provider accepts (FR-L9, FR-C13). */
useFlow()

const { clientSecretHash: _, ...publicClient } = client()

let fetched: ReturnType<typeof spyOn<typeof globalThis, 'fetch'>>
beforeEach(async () => {
  await adapter.clients.upsert?.({ ...publicClient, clientId: 'spa', tokenEndpointAuthMethod: 'none' })
  fetched = spyOn(globalThis, 'fetch').mockImplementation(((input: string, init?: RequestInit) =>
    provider.handle(new Request(input, init))) as typeof fetch)
})
afterEach(() => fetched.mockRestore())

const signer = async (): Promise<DpopSigner> => {
  const keys = await generateDpopKeys()
  let nonce: string | undefined
  return {
    jkt: await dpopThumbprint(keys),
    proof: request => createDpopProof(keys, request, { nonce }),
    needsNewProof: (_, { headers, body }: DpopAnswer) => {
      nonce = (headers.get('dpop-nonce') as string | null) ?? nonce
      return (body as { error?: string } | undefined)?.error === 'use_dpop_nonce'
    }
  }
}

const config = (dpopSigner?: DpopSigner): Partial<OpenIdConfig> => ({
  clientId: 'spa',
  tokenPath: `${ISSUER}/token`,
  tokenEndpointAuthMethod: 'none',
  ...(dpopSigner && { dpopSigner })
})

const signIn = async (dpopSigner?: DpopSigner) => {
  const { location } = await loginAndConsent({ client_id: 'spa', ...(dpopSigner && { dpop_jkt: dpopSigner.jkt }) })
  const code = location.searchParams.get('code') as string
  return defaultOAuthFunctions.authorize({ code, redirect_uri: REDIRECT, code_verifier: verifier }, config(dpopSigner))
}

describe('the client library against this provider', () => {
  for (const dpopNonces of [false, true]) {
    test(`signs in and refreshes with one key${dpopNonces ? ', through nonces' : ''}`, async () => {
      drive(build({ features: { dpop: true, dpopNonces } }))
      const key = await signer()
      const token = await signIn(key)
      expect(token?.token_type).toBe('DPoP')
      const refreshed = await defaultOAuthFunctions.refresh(token, config(key))
      expect(refreshed).toMatchObject({ token_type: 'DPoP' })
      expect(refreshed?.refresh_token).not.toBe(token?.refresh_token)
    })
  }

  test('moves a session that began plain to a key at its next refresh, and then holds it to that key', async () => {
    drive(build({ features: { dpop: true } }))
    const plain = await signIn()
    expect(plain?.token_type).toBe('Bearer')

    const key = await signer()
    const moved = await defaultOAuthFunctions.refresh(plain, config(key))
    expect(moved?.token_type).toBe('DPoP')

    expect(await defaultOAuthFunctions.refresh(moved, config())).toHaveProperty('error')
    expect(await defaultOAuthFunctions.refresh(moved, config(await signer()))).toHaveProperty('error')
    expect(await defaultOAuthFunctions.refresh(moved, config(key))).toMatchObject({ token_type: 'DPoP' })
  })

  test('answers a proof with a plain token where DPoP is off', async () => {
    drive(build())
    expect((await signIn(await signer()))?.token_type).toBe('Bearer')
  })
})
