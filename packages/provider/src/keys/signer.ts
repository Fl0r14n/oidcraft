import type { ActiveKey, Client, ExternalKey } from '@oidcraft/adapter'
import { base64url, compactVerify, importJWK, type JWK, type JWTPayload, SignJWT } from 'jose'
import type { ResolvedConfig } from '../config'
import { defaultSigningAlg } from '../profile/fapi'
import { signingKey } from './keys'

const signElsewhere = async (key: ExternalKey, header: object, payload: object) => {
  const input = [header, payload].map(part => base64url.encode(JSON.stringify(part))).join('.')
  const { kid, alg, publicJwk } = key
  const token = `${input}.${base64url.encode(await key.sign(new TextEncoder().encode(input)))}`
  // FR-C10: a KMS set to another key, padding or encoding answers happily, and every client would then refuse what it signed.
  await compactVerify(token, await importJWK(publicJwk as JWK, alg)).catch(cause => {
    throw new Error(`key ${kid} made a signature its own public key does not verify as ${alg}`, { cause })
  })
  return token
}

// The algorithm the client registered for this kind of token, else the first the profile allows (FR-T1, FR-C21).
export const signerFor = async (config: ResolvedConfig, client: Client | undefined, registered?: string | undefined) => {
  const keys = await config.adapter.keys.list()
  const alg = registered ?? defaultSigningAlg(config, client, keys)
  const key = alg ? signingKey(keys, alg) : undefined
  if (!key || !alg) return undefined
  const headerOf = (typ?: string) => ({ alg, kid: key.kid, ...(typ && { typ }) })
  if ('sign' in key)
    return { alg, sign: (payload: JWTPayload, typ?: string) => signElsewhere(key, headerOf(typ), { ...payload, iss: config.issuer }) }
  const privateKey = await importJWK(key.privateJwk as JWK, alg)
  return {
    alg,
    sign: (payload: JWTPayload, typ?: string) =>
      new SignJWT({ ...payload, iss: config.issuer }).setProtectedHeader(headerOf(typ)).sign(privateKey)
  }
}

/** One key read per request: a token response signs an ID token and a JWT access token from the same set. */
export const withKeysOnce = (config: ResolvedConfig): ResolvedConfig => {
  let active: Promise<ActiveKey[]> | undefined
  const keys = { list: () => (active ??= config.adapter.keys.list()) }
  return { ...config, adapter: { ...config.adapter, keys } }
}
