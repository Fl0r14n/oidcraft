import { afterEach, describe, expect, setSystemTime, test } from 'bun:test'
import { compactVerify, importJWK, type JWK } from 'jose'
import type { ActiveKey } from './adapter'
import { ConfigurationError } from './errors'
import { externalKey, generateKey, reloadingKeyStore, staticKeyStore } from './keys'

const es256 = await generateKey('ES256')
const rs256 = await generateKey('RS256')

describe('key stores', () => {
  test('a generated key carries a thumbprint kid and its algorithm', () => {
    expect(es256.kid).toBeTruthy()
    expect(es256.alg).toBe('ES256')
  })

  test('a keystore with no keys is a configuration error, not a runtime surprise', () => {
    expect(() => staticKeyStore([])).toThrow(ConfigurationError)
  })

  // FR-T1, OIDC Core §15.1: RS256 is the one algorithm every OP must sign with.
  test('a key set without RS256 is a configuration error', () => {
    expect(() => staticKeyStore([es256])).toThrow(ConfigurationError)
    expect(staticKeyStore([es256, rs256])).toBeTruthy()
  })

  test('a key without an alg is rejected', () => {
    expect(() => staticKeyStore([{ ...es256, alg: '' }, rs256])).toThrow(ConfigurationError)
  })
})

describe('reloadingKeyStore', () => {
  afterEach(() => {
    setSystemTime()
  })
  const pass = (seconds: number) => setSystemTime(new Date(Date.now() + seconds * 1000))

  test('reads once for a burst, then again only once the set is stale', async () => {
    setSystemTime(new Date())
    let reads = 0
    const store = reloadingKeyStore(
      async () => {
        reads++
        return [es256, rs256]
      },
      { every: 30 }
    )
    await Promise.all([store.list(), store.list(), store.list()])
    pass(29)
    await store.list()
    expect(reads).toBe(1)
    pass(2)
    await Promise.all([store.list(), store.list()])
    expect(reads).toBe(2)
  })

  // FR-C10: a leaked key taken out of the secret stops being served without a restart.
  test('a key added or removed is seen at the next read', async () => {
    setSystemTime(new Date())
    const next = await generateKey('ES256')
    let keys: ActiveKey[] = [es256, rs256]
    const store = reloadingKeyStore(async () => keys)
    expect(await store.list()).toEqual([es256, rs256])
    keys = [next, rs256]
    pass(61)
    expect(await store.list()).toEqual([next, rs256])
  })

  test.each([
    ['rejects', () => Promise.reject(new Error('secrets manager is down'))],
    [
      'throws',
      () => {
        throw new Error('secrets manager is down')
      }
    ],
    ['returns no RS256 key', async () => [es256]]
  ] as [string, () => Promise<ActiveKey[]>][])('a read that %s keeps the last keys, says so, and is tried again', async (_, fail) => {
    setSystemTime(new Date())
    const errors: unknown[] = []
    let load: () => Promise<ActiveKey[]> = async () => [es256, rs256]
    const store = reloadingKeyStore(() => load(), {
      onError: error => {
        errors.push(error)
        throw new Error('the hook is broken too')
      }
    })
    await store.list()
    load = fail
    pass(61)
    expect(await store.list()).toEqual([es256, rs256])
    expect(errors).toHaveLength(1)
    load = async () => [rs256]
    pass(61)
    expect(await store.list()).toEqual([rs256])
  })

  test('a read that hangs is given up on, and the keys held stay in use', async () => {
    setSystemTime(new Date())
    const errors: unknown[] = []
    let load = async (): Promise<ActiveKey[]> => [es256, rs256]
    // A hook that never settles must not hold anyone up either.
    const store = reloadingKeyStore(() => load(), {
      onError(error) {
        errors.push(error)
        return new Promise(() => {})
      }
    })
    await store.list()
    let finish: (keys: ActiveKey[]) => void = () => {}
    load = () =>
      new Promise(resolve => {
        finish = resolve
      })
    pass(61)
    expect(await Promise.all([store.list(), store.list()])).toEqual([
      [es256, rs256],
      [es256, rs256]
    ])
    expect(errors).toHaveLength(1)

    load = async () => [rs256]
    pass(61)
    expect(await store.list()).toEqual([rs256])
    // The read given up on finishes last, with the key since removed.
    finish([es256, rs256])
    await Bun.sleep(0)
    expect(await store.list()).toEqual([rs256])
  })

  test('with nothing read yet a failure is the caller’s, and the next call tries again', async () => {
    let load = (): Promise<ActiveKey[]> => {
      throw new Error('down')
    }
    const store = reloadingKeyStore(() => load())
    expect(store.list()).rejects.toThrow('down')
    await Promise.resolve(store.list()).catch(() => undefined)
    load = async () => [rs256]
    expect(await store.list()).toEqual([rs256])
  })
})

/** r ‖ s as the DER SEQUENCE a KMS answers with. */
const rawToDer = (raw: Uint8Array) => {
  const integer = (half: Uint8Array) => {
    let value = half
    while (value.length > 1 && value[0] === 0) value = value.slice(1)
    if ((value[0] as number) & 0x80) value = new Uint8Array([0, ...value])
    return [0x02, value.length, ...value]
  }
  const body = [...integer(raw.slice(0, raw.length / 2)), ...integer(raw.slice(raw.length / 2))]
  return new Uint8Array([0x30, ...(body.length > 127 ? [0x81] : []), body.length, ...body])
}

describe('externalKey', () => {
  const ALGORITHMS = {
    ES256: [
      { name: 'ECDSA', namedCurve: 'P-256' },
      { name: 'ECDSA', hash: 'SHA-256' }
    ],
    ES384: [
      { name: 'ECDSA', namedCurve: 'P-384' },
      { name: 'ECDSA', hash: 'SHA-384' }
    ],
    ES512: [
      { name: 'ECDSA', namedCurve: 'P-521' },
      { name: 'ECDSA', hash: 'SHA-512' }
    ],
    RS256: [
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
      { name: 'RSASSA-PKCS1-v1_5' }
    ]
  } as Record<string, [EcKeyGenParams | RsaHashedKeyGenParams, AlgorithmIdentifier | EcdsaParams]>

  const kms = async (alg: string, encode: (signature: Uint8Array) => Uint8Array) => {
    const [generate, using] = ALGORITHMS[alg] as (typeof ALGORITHMS)[string]
    const pair = (await crypto.subtle.generateKey(generate, false, ['sign', 'verify'])) as CryptoKeyPair
    return externalKey({
      alg,
      publicKey: new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)),
      sign: async data => encode(new Uint8Array(await crypto.subtle.sign(using, pair.privateKey, data as BufferSource)))
    })
  }

  // Many times over: a DER integer loses its leading zeros and gains one for its sign, in about half of all signatures.
  test.each([
    ['ES256', 'DER', rawToDer],
    ['ES256', 'raw', (raw: Uint8Array) => raw],
    ['ES384', 'DER', rawToDer],
    ['ES512', 'DER', rawToDer],
    ['RS256', 'raw', (raw: Uint8Array) => raw]
  ] as [string, string, (raw: Uint8Array) => Uint8Array][])(
    '%s answered as %s is a signature its public JWK verifies',
    async (alg, _, encode) => {
      const key = await kms(alg, encode)
      expect(key).not.toHaveProperty('privateJwk')
      const input = `${btoa(JSON.stringify({ alg })).replace(/=+$/, '')}.${btoa('{}').replace(/=+$/, '')}`
      for (let round = 0; round < 40; round++) {
        const signature = await key.sign(new TextEncoder().encode(input))
        await compactVerify(`${input}.${Buffer.from(signature).toString('base64url')}`, await importJWK(key.publicJwk as JWK, alg))
      }
    }
  )

  test('its kid is the thumbprint, or the one it is given', async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair
    const options = {
      alg: 'ES256',
      publicKey: new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)),
      sign: async () => new Uint8Array(3)
    }
    expect((await externalKey(options)).kid).toHaveLength(43)
    const named = await externalKey({ ...options, kid: 'alias/oidc' })
    expect(named.publicJwk).toMatchObject({ kid: 'alias/oidc', alg: 'ES256', use: 'sig', kty: 'EC' })
    expect(named.sign(new Uint8Array(1))).rejects.toThrow('neither DER')
  })
})
