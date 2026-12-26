import { calculateJwkThumbprint, exportJWK, generateKeyPair, importSPKI } from 'jose'
import type { ActiveKey, ExternalKey, KeyStore, LocalKey } from './adapter'
import { derToRaw } from './der'
import { ConfigurationError } from './errors'
import type { Seconds } from './types'

const assertKeys = (keys: ActiveKey[]) => {
  if (!keys?.length) throw new ConfigurationError(['the key store was given no keys; the provider cannot sign anything (FR-C10)'])
  for (const key of keys) {
    if (!key.kid) throw new ConfigurationError(['every key needs a kid, or a verifier cannot tell them apart during rotation'])
    if (!key.alg)
      throw new ConfigurationError([`key ${key.kid} declares no alg; the signing key for an algorithm is chosen by it (FR-C10)`])
  }
  if (!keys.some(key => key.alg === 'RS256')) {
    throw new ConfigurationError(['the key set has no RS256 key; every OpenID Provider must sign with RS256 (FR-T1, OIDC Core §15.1)'])
  }
}

/** Keys from configuration: the production path, where nothing is generated behind the operator's back. */
export const staticKeyStore = (keys: ActiveKey[]): KeyStore => {
  assertKeys(keys)
  return { list: async () => keys }
}

export type ReloadingKeyStoreOptions = {
  /** How long a set is served before it is read again, 60 seconds unless said: how soon a rotation, or a leaked key's removal, takes hold. */
  every?: Seconds
  /** A read that failed, or took over two seconds. The keys last read stay in use, so without this a removal that never arrived goes unnoticed. */
  onError?: (error: unknown) => void | Promise<void>
}

/** How long a caller waits for a read while there are keys to go on with. */
const READ_LIMIT_MS = 2000

/** Keys the host keeps where they change, a secrets manager or a database, read again without a restart (FR-C10). */
export const reloadingKeyStore = (load: () => Promise<ActiveKey[]>, { every = 60, onError }: ReloadingKeyStoreOptions = {}): KeyStore => {
  let held: ActiveKey[] | undefined
  let staleAt = 0
  let reading: Promise<ActiveKey[]> | undefined
  let started = 0
  let latest = 0

  const keepHeld = async (error: unknown) => {
    staleAt = Date.now() + every * 1000
    try {
      await onError?.(error)
    } catch {}
  }

  const read = async (turn: number) => {
    const keys = await load()
    assertKeys(keys)
    // One given up on may still finish, and never over a later one: that would bring a removed key back.
    if (turn < latest) return keys
    latest = turn
    held = keys
    staleAt = Date.now() + every * 1000
    return keys
  }

  const readOnce = () => {
    if (!reading) {
      const current = read(++started).finally(() => {
        if (reading === current) reading = undefined
      })
      reading = current
    }
    return reading
  }

  /** The keys read, or the ones held when that fails or hangs: a secrets manager that is down must not stop the provider. */
  const readOrKeep = async (kept: ActiveKey[]) => {
    const current = readOnce()
    let timer: ReturnType<typeof setTimeout> | undefined
    const limit = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`reading the signing keys took over ${READ_LIMIT_MS / 1000} seconds`)), READ_LIMIT_MS)
    })
    try {
      return await Promise.race([current, limit])
    } catch (error) {
      // Reported by the first caller to see it; a read that hangs is dropped, so the next one starts afresh.
      if (Date.now() >= staleAt) void keepHeld(error)
      if (reading === current) reading = undefined
      return held ?? kept
    } finally {
      clearTimeout(timer)
    }
  }

  return {
    async list() {
      if (!held) return readOnce()
      return Date.now() < staleAt ? held : readOrKeep(held)
    }
  }
}

export type ExternalKeyOptions = {
  alg: string
  /** DER SubjectPublicKeyInfo, as a KMS returns a public key. */
  publicKey: Uint8Array
  /** Signs `data`, hashing it as `alg` says. An ECDSA signature may come back DER-encoded or as r ‖ s. */
  sign: (data: Uint8Array) => Promise<Uint8Array>
  /** The key's RFC 7638 thumbprint unless said. */
  kid?: string
}

/** Bytes in each half of an ECDSA signature (RFC 7518 §3.4). */
const ECDSA_SIZES: Record<string, number> = { ES256: 32, ES384: 48, ES512: 66 }

const pemOf = (spki: Uint8Array) => `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...spki))}\n-----END PUBLIC KEY-----`

/** A key that signs where it is kept, such as in AWS KMS: the provider asks for signatures and never holds the private half (FR-C10). */
export const externalKey = async ({ alg, publicKey, sign, kid }: ExternalKeyOptions): Promise<ExternalKey> => {
  const pub = await exportJWK(await importSPKI(pemOf(publicKey), alg, { extractable: true }))
  const id = kid ?? (await calculateJwkThumbprint(pub))
  const size = ECDSA_SIZES[alg]
  return {
    kid: id,
    alg,
    publicJwk: { ...pub, kid: id, alg, use: 'sig' },
    async sign(data) {
      const signature = await sign(data)
      if (!size || signature.length === size * 2) return signature
      const raw = derToRaw(signature, size)
      if (!raw) throw new Error(`key ${id} returned a signature that is neither DER nor ${size * 2} bytes of r ‖ s`)
      return raw
    }
  }
}

/** Development and tests only: every restart generates a new key, which signs everyone out. */
export const generateKey = async (alg = 'ES256'): Promise<LocalKey> => {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true })
  const priv = await exportJWK(privateKey)
  const pub = await exportJWK(publicKey)
  const kid = await calculateJwkThumbprint(pub)
  return { kid, alg, privateJwk: { ...priv, kid, alg }, publicJwk: { ...pub, kid, alg, use: 'sig' } }
}

// One RSA key per process: generating one costs ~50ms, and tests build a store per provider.
let generatedRsa: Promise<LocalKey> | undefined

/** `alg` signs by default; an RS256 key is added beside it, because the provider must always offer one (FR-T1). */
export const generatedKeyStore = async (alg = 'ES256') => {
  generatedRsa ??= generateKey('RS256')
  return staticKeyStore(alg === 'RS256' ? [await generatedRsa] : [await generateKey(alg), await generatedRsa])
}
