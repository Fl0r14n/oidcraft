import { beforeEach, describe, expect, setSystemTime, test } from 'bun:test'
import { SignJWT } from 'jose'
import { createDpopProof, type DpopKeys, dpopThumbprint, generateDpopKeys } from './dpop'
import { accessTokenOf, checkTokenBinding, type ProofReplay, type ResourceRequest } from './token-binding'

const API = 'https://api.example.com/orders'
let keys: DpopKeys
let jkt: string
let claimed: Array<[string, number]>
let replay: ProofReplay

beforeEach(async () => {
  keys = await generateDpopKeys()
  jkt = await dpopThumbprint(keys)
  claimed = []
  replay = {
    claim: async (namespace, value, seconds) => {
      const known = claimed.some(([name]) => name === `${namespace}:${value}`)
      claimed.push([`${namespace}:${value}`, seconds])
      return !known
    }
  }
})

const request = async (
  over: Partial<ResourceRequest> & { by?: DpopKeys; provenFor?: string; now?: number } = {}
): Promise<ResourceRequest> => {
  const { by = keys, provenFor = 'at', now, ...rest } = over
  return {
    method: 'GET',
    url: `${API}?page=2`,
    authorization: 'DPoP at',
    dpop: await createDpopProof(by, { method: 'GET', url: API, accessToken: provenFor }, now === undefined ? {} : { now }),
    ...rest
  }
}

const check = async (over: Parameters<typeof request>[0] = {}, claims: { cnf?: unknown } = { cnf: { jkt } }) =>
  checkTokenBinding(await request(over), claims, { replay })

describe('checkTokenBinding (FR-L10)', () => {
  test('accepts a bound token with its proof, and claims the proof for as long as it is fresh', async () => {
    expect(await check()).toEqual({ ok: true, jkt })
    expect(claimed.map(([, seconds]) => seconds)).toEqual([66])
  })

  test('accepts a plain token as a Bearer, and asks nothing of the replay store', async () => {
    expect(await check({ authorization: 'Bearer at', dpop: undefined }, {})).toEqual({ ok: true, jkt: undefined })
    expect(claimed).toEqual([])
  })

  test('refuses a bound token without its proof: the copied one', async () => {
    expect(await check({ authorization: 'Bearer at' })).toMatchObject({ ok: false, reason: 'invalid_token' })
    expect(await check({ dpop: undefined })).toMatchObject({ ok: false, reason: 'invalid_dpop_proof' })
  })

  test('refuses a proof by another key, for another token, method or URL', async () => {
    const refusals = await Promise.all([
      check({ by: await generateDpopKeys() }),
      check({ provenFor: 'another' }),
      check({ method: 'DELETE' }),
      check({ url: 'https://api.example.com/admin' }),
      check({ url: 'http://10.0.0.7:8080/orders' }),
      check({ url: '/orders' })
    ])
    for (const refusal of refusals) expect(refusal).toMatchObject({ ok: false, reason: 'invalid_dpop_proof' })
    expect(claimed).toEqual([])
  })

  test('refuses a proof used before, and two at once', async () => {
    const once = await request()
    expect((await checkTokenBinding(once, { cnf: { jkt } }, { replay })).ok).toBe(true)
    expect(await checkTokenBinding(once, { cnf: { jkt } }, { replay })).toMatchObject({ reason: 'invalid_dpop_proof' })
    const { dpop } = await request()
    expect(await check({ dpop: [dpop as string, dpop as string] })).toMatchObject({ reason: 'invalid_dpop_proof' })
  })

  test('refuses a proof too old or dated ahead', async () => {
    for (const seconds of [-70, 10]) {
      expect(await check({ now: Date.now() + seconds * 1000 })).toMatchObject({ reason: 'invalid_dpop_proof' })
    }
    const captured = await request()
    try {
      setSystemTime(new Date(Date.now() + 70_000))
      expect((await checkTokenBinding(captured, { cnf: { jkt } }, { replay })).ok).toBe(false)
    } finally {
      setSystemTime()
    }
  })

  test('takes an older proof where `maxAge` allows it, and claims it for as long', async () => {
    const aged = async (seconds: number, maxAge: number) =>
      checkTokenBinding(await request({ now: Date.now() - seconds * 1000 }), { cnf: { jkt } }, { replay, maxAge })

    expect(await aged(300, 600)).toEqual({ ok: true, jkt })
    expect(claimed.map(([, seconds]) => seconds)).toEqual([606])
    expect(await aged(610, 600)).toMatchObject({ reason: 'invalid_dpop_proof' })
    expect(await aged(30, 10)).toMatchObject({ reason: 'invalid_dpop_proof' })
    expect(await aged(0, Number.NaN)).toMatchObject({ reason: 'invalid_dpop_proof' })
  })

  test('refuses a proof used before under a longer `maxAge` too', async () => {
    const once = await request({ now: Date.now() - 300_000 })
    const options = { replay, maxAge: 600 }
    expect((await checkTokenBinding(once, { cnf: { jkt } }, options)).ok).toBe(true)
    expect(await checkTokenBinding(once, { cnf: { jkt } }, options)).toMatchObject({ reason: 'invalid_dpop_proof' })
  })

  test('refuses what it cannot check: a certificate binding, alone or beside a key, or a `cnf` it does not know', async () => {
    for (const cnf of [{ 'x5t#S256': 'thumb' }, { jkt, 'x5t#S256': 'thumb' }, {}, null, 'jkt', { jkt: 1 }]) {
      expect(await check({}, { cnf })).toMatchObject({ ok: false, reason: 'invalid_token' })
    }
  })

  test('refuses a plain token under the DPoP scheme, and a request without a token', async () => {
    expect(await check({}, {})).toMatchObject({ reason: 'invalid_token' })
    expect(await check({ authorization: undefined }, {})).toMatchObject({ reason: 'invalid_token' })
  })

  test('answers with a challenge a header can carry, whatever the proof said', async () => {
    const refusal = await check({ dpop: await createDpopProof(keys, { method: 'A"\r\nX: y', url: API, accessToken: 'at' }) })
    expect(refusal).toMatchObject({
      challenge: expect.stringMatching(/^DPoP error="invalid_dpop_proof", error_description="[^"\r\n\\]+"$/)
    })
    expect(() => new Headers({ 'www-authenticate': refusal.ok ? '' : refusal.challenge })).not.toThrow()
  })

  test('refuses a proof whose jwk is no key, or which is no JWT at all, rather than failing on it', async () => {
    const unusable = ['x', 1, true, null, [], {}, { kty: 'EC' }, { kty: 'oct' }, { kty: 'RSA', n: 1, e: {} }]
    const proofs = unusable.map(jwk =>
      new SignJWT({}).setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: jwk as never }).sign(keys.privateKey)
    )
    for (const dpop of [...(await Promise.all(proofs)), 'garbage', '..', 'e30.e30.e30']) {
      expect(await check({ dpop })).toMatchObject({ ok: false, reason: 'invalid_dpop_proof' })
    }
  })

  test('lets an outage of the replay store through as one, never as a verdict', async () => {
    const down = { claim: () => Promise.reject(new Error('redis is down')) }
    await expect(checkTokenBinding(await request(), { cnf: { jkt } }, { replay: down })).rejects.toThrow('redis is down')
  })
})

test('accessTokenOf reads either scheme and nothing else', () => {
  expect(accessTokenOf('bearer abc')).toEqual({ scheme: 'Bearer', token: 'abc' })
  expect(accessTokenOf('DPoP abc')).toEqual({ scheme: 'DPoP', token: 'abc' })
  for (const other of ['Basic abc', 'Bearer', 'Bearer a b', 'Bearer a, Bearer b', '', null, undefined, ['Bearer a']]) {
    expect(accessTokenOf(other)).toBeUndefined()
  }
})
