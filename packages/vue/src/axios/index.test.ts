import { afterAll, afterEach, beforeEach, describe, expect, test } from 'bun:test'
import { Readable } from 'node:stream'
import type { OAuthToken } from '@oidcraft/core'
import { createOAuth, type OAuth } from '@oidcraft/vue'
import axios, { type AxiosAdapter, AxiosError, AxiosHeaders } from 'axios'
import { axiosInterceptors, createAxiosClient } from './index'

type Seen = { method: string; body: string; proof: string | null; authorization: string | null }
let seen: Seen[]
let answer: (count: number) => Response
let asked: Array<[string | undefined, string | undefined]>
let answered: Array<[string | undefined, number]>
let ended: number
let replaced: boolean

const server = Bun.serve({
  port: 0,
  fetch: async request => {
    const { method, headers } = request
    seen.push({ method, body: await request.text(), proof: headers.get('dpop'), authorization: headers.get('authorization') })
    return answer(seen.length)
  }
})
afterAll(() => server.stop(true))

/** The instance's transport as the interceptors use it: a proof per call, and a 401 naming a nonce cured by the next one. */
const oauth = {
  authHeaders: async (url?: string, method?: string) => {
    asked.push([url, method?.toUpperCase()])
    return { Authorization: 'DPoP at', DPoP: `proof-${asked.length}` }
  },
  repeatHeadersFor: async (first, url, method) => {
    expect(first.DPoP).toBeTruthy()
    return replaced ? undefined : oauth.authHeaders(url, method)
  },
  needsNewProof: (url, { status, headers, proof }) => {
    answered.push([url, status])
    return status === 401 && !!headers.get('dpop-nonce') && !!proof
  },
  onUnauthorized: (_url, _body, headers) => {
    if (!headers?.get('dpop-nonce')) ended++
  }
} as Partial<OAuth> as OAuth

const http = () => createAxiosClient(oauth, { baseURL: `http://localhost:${server.port}`, adapter: 'fetch' })
const refusal = () => new Response('{}', { status: 401, headers: { 'dpop-nonce': 'n' } })

beforeEach(() => {
  seen = []
  asked = []
  answered = []
  ended = 0
  replaced = false
})

test('a refused proof is made again and the request repeated as it was (FR-L9)', async () => {
  answer = count => (count === 1 ? refusal() : Response.json({ ok: true }))

  const response = await http().post('/orders?page=1', { a: 1 })

  expect(response.data).toEqual({ ok: true })
  expect(asked).toEqual(Array(2).fill([`http://localhost:${server.port}/orders?page=1`, 'POST']))
  expect(seen.map(({ method, body, proof }) => [method, body, proof])).toEqual([
    ['POST', '{"a":1}', 'proof-1'],
    ['POST', '{"a":1}', 'proof-2']
  ])
  expect(ended).toBe(0)
})

test('a server that keeps refusing is given up on, and the session kept', async () => {
  answer = refusal
  await expect(http().get('/orders')).rejects.toMatchObject({ response: { status: 401 } })
  expect(seen).toHaveLength(3)
  expect(ended).toBe(0)
})

test('any other 401 ends the session, and any other failure is passed on', async () => {
  answer = () => new Response('{}', { status: 401 })
  await expect(http().get('/orders')).rejects.toMatchObject({ response: { status: 401 } })
  expect(ended).toBe(1)

  answer = () => new Response('{}', { status: 500 })
  await expect(http().get('/orders')).rejects.toMatchObject({ response: { status: 500 } })
  expect(seen).toHaveLength(2)
  expect(ended).toBe(1)
})

test('a request sent again answers through every interceptor of the host, once', async () => {
  answer = count => (count === 1 ? refusal() : Response.json({ ok: true }))
  const { authorizationInterceptor, unauthorizedInterceptor } = axiosInterceptors(oauth)
  const own = axios.create({ baseURL: `http://localhost:${server.port}`, adapter: 'fetch' })
  let unwrapped = 0
  own.interceptors.response.use(response => {
    unwrapped++
    return response.data
  })
  own.interceptors.request.use(authorizationInterceptor)
  own.interceptors.response.use(response => response, unauthorizedInterceptor)

  expect(await own.get('/orders')).toEqual({ ok: true } as never)
  expect(unwrapped).toBe(1)
})

test('gives up on the default axios too, and on a request a host sends again itself', async () => {
  answer = refusal
  const { authorizationInterceptor, unauthorizedInterceptor } = axiosInterceptors(oauth)
  const request = axios.interceptors.request.use(authorizationInterceptor)
  const response = axios.interceptors.response.use(answered => answered, unauthorizedInterceptor)
  try {
    const failure = await axios.get(`http://localhost:${server.port}/orders`, { adapter: 'fetch' }).catch(error => error)
    expect(seen).toHaveLength(3)
    await axios.request(failure.config).catch(() => undefined)
    expect(seen).toHaveLength(6)
  } finally {
    axios.interceptors.request.eject(request)
    axios.interceptors.response.eject(response)
  }
})

test('a stream is sent once, and its own refusal is what the caller gets', async () => {
  answer = refusal
  const upload = http().post('/upload', new Blob(['streamed']).stream(), { headers: { 'Content-Type': 'text/plain' } })
  await expect(upload).rejects.toMatchObject({ response: { status: 401 } })
  expect(seen).toHaveLength(1)
  expect(ended).toBe(0)
})

test('a client that takes a 401 for an answer still has it repeated, and a success read for its nonce', async () => {
  answer = count => (count === 1 ? refusal() : Response.json({ ok: true }))
  const response = await http().get('/orders', { validateStatus: () => true })
  expect(response.status).toBe(200)
  expect(response.config.url).toBe('/orders')
  expect(answered.map(([, status]) => status)).toEqual([401, 200])

  answer = refusal
  expect((await http().get('/orders', { validateStatus: () => true })).status).toBe(401)
})

test('a GET is repeated at the URL its redirect led to, anything else where it was sent', async () => {
  const sent: Array<string | undefined> = []
  const redirecting: AxiosAdapter = async config => {
    const url = axios.getUri(config)
    sent.push(url)
    const status = sent.length === 1 ? 401 : 200
    const headers = new AxiosHeaders(status === 401 ? { 'dpop-nonce': 'n' } : {})
    return { data: '{}', status, statusText: '', headers, config, request: { responseURL: 'https://api.example.com/items/?page=2' } }
  }
  const client = createAxiosClient(oauth, { baseURL: 'https://api.example.com', adapter: redirecting })

  await client.get('/items', { params: { page: 2 } })
  expect(sent).toEqual(['https://api.example.com/items?page=2', 'https://api.example.com/items/?page=2'])
  expect(asked.at(-1)).toEqual(['https://api.example.com/items/?page=2', 'GET'])

  sent.length = 0
  await client.post('/items', {})
  expect(sent).toEqual(['https://api.example.com/items', 'https://api.example.com/items'])
})

test('a refused proof is not made again for whoever signed in meanwhile (FR-L6)', async () => {
  answer = () => {
    replaced = true
    return refusal()
  }
  await expect(http().post('/orders', { a: 1 })).rejects.toMatchObject({ response: { status: 401 } })
  expect(seen.map(({ proof }) => proof)).toEqual(['proof-1'])
})

test('a request its host sends again is held to the session it then carries, not to its first (FR-L6)', async () => {
  const firsts: Array<string | undefined> = []
  const watched = {
    ...oauth,
    repeatHeadersFor: async (first: Record<string, string>) => {
      firsts.push(first.DPoP)
      return undefined
    }
  } as OAuth
  answer = refusal
  const client = createAxiosClient(watched, { baseURL: `http://localhost:${server.port}`, adapter: 'fetch' })
  const failure = await client.get('/orders').catch(error => error)
  await client.request(failure.config).catch(() => undefined)
  expect([...new Set(firsts)]).toEqual(['proof-1', 'proof-2'])
  expect(seen).toHaveLength(2)
})

test('a late 401 leaves a session refreshed meanwhile, and one about its own token ends it (FR-L6)', async () => {
  const origin = `http://localhost:${server.port}`
  const instance = createOAuth({ resourceOrigins: [origin], storageKey: 'late' })
  const client = createAxiosClient(instance, { baseURL: origin, adapter: 'fetch' })
  try {
    instance.token.value = { access_token: 'old', token_type: 'Bearer' }
    answer = () => {
      if (seen.length === 1) instance.token.value = { access_token: 'fresh', token_type: 'Bearer' }
      return Response.json({ error: 'invalid_token' }, { status: 401 })
    }
    await expect(client.post('/upload', 'file')).rejects.toMatchObject({ response: { status: 401 } })
    expect(instance.token.value.access_token).toBe('fresh')

    await expect(client.get('/orders')).rejects.toMatchObject({ response: { status: 401 } })
    expect(seen.map(({ authorization }) => authorization)).toEqual(['Bearer old', 'Bearer fresh'])
    expect(instance.token.value).toEqual({ error: 'invalid_token' })
  } finally {
    instance.dispose()
  }
})

test('a request its host sends again carries nothing of a session that is over, and keeps a header of its own (FR-L6)', async () => {
  const origin = `http://localhost:${server.port}`
  const instance = createOAuth({ resourceOrigins: [origin], storageKey: 'again' })
  const client = createAxiosClient(instance, { baseURL: origin, adapter: 'fetch' })
  answer = () => new Response('{}', { status: 503 })
  try {
    instance.token.value = { access_token: 'old', token_type: 'Bearer' }
    const failure = await client.get('/orders').catch(error => error)
    await client.request({ ...failure.config, baseURL: `http://127.0.0.1:${server.port}` }).catch(() => undefined)
    instance.token.value = {}
    await client.request(failure.config).catch(() => undefined)
    await client.get('/orders', { headers: { Authorization: 'Basic host' } }).catch(() => undefined)
    expect(seen.map(({ authorization }) => authorization)).toEqual(['Bearer old', null, null, 'Basic host'])
  } finally {
    instance.dispose()
  }
})

test('a request sent again once its session is no longer bound carries no proof of the old one (FR-L6)', async () => {
  let bound = true
  const changing = {
    ...oauth,
    authHeaders: async () => (bound ? { Authorization: 'DPoP at', DPoP: 'proof' } : { Authorization: 'Bearer hers' })
  } as Partial<OAuth> as OAuth
  const client = createAxiosClient(changing, { baseURL: `http://localhost:${server.port}`, adapter: 'fetch' })
  answer = () => new Response('{}', { status: 503 })
  const failure = await client.get('/orders').catch(error => error)
  bound = false
  const again = await client.request(failure.config).catch(error => error)
  expect(seen.map(({ authorization, proof }) => [authorization, proof])).toEqual([
    ['DPoP at', 'proof'],
    ['Bearer hers', null]
  ])
  expect(again.config.adapter).toBe('fetch')
})

test('a late 401 for a request sent signed out leaves whoever has signed in since (FR-L6)', async () => {
  const origin = `http://localhost:${server.port}`
  const instance = createOAuth({ resourceOrigins: [origin], storageKey: 'since' })
  const client = createAxiosClient(instance, { baseURL: origin, adapter: 'fetch' })
  const hers = { access_token: 'hers', token_type: 'Bearer' }
  try {
    instance.token.value = { access_token: 'old', token_type: 'Bearer' }
    answer = () => new Response('{}', { status: 503 })
    const failure = await client.get('/orders').catch(error => error)
    instance.token.value = {}
    answer = () => {
      instance.token.value = hers
      return Response.json({ error: 'invalid_token' }, { status: 401 })
    }
    await expect(client.request(failure.config)).rejects.toMatchObject({ response: { status: 401 } })
    expect(seen.map(({ authorization }) => authorization)).toEqual(['Bearer old', null])
    expect(instance.token.value).toMatchObject(hers)
  } finally {
    instance.dispose()
  }
})

test('a header the host set is its own, though it holds a token given out before, and headers may be a plain object', async () => {
  const origin = `http://localhost:${server.port}`
  const instance = createOAuth({ resourceOrigins: [origin], ignorePaths: [/legacy/], storageKey: 'own' })
  const client = createAxiosClient(instance, { baseURL: origin, adapter: 'fetch' })
  client.interceptors.request.use(config => ({ ...config, headers: { ...config.headers } as never }))
  answer = () => Response.json({})
  try {
    instance.token.value = { access_token: 'at', token_type: 'Bearer' }
    await client.get('/orders')
    await client.get('/legacy', { headers: { Authorization: 'Bearer at' } })
    await client.get('/legacy')
    expect(seen.map(({ authorization }) => authorization)).toEqual(['Bearer at', 'Bearer at', null])
  } finally {
    instance.dispose()
  }
})

test('a second instance on the same client leaves the proofs of the first to it (FR-L9)', async () => {
  answer = count => (count % 2 ? refusal() : Response.json({ ok: true }))
  const silent = { ...oauth, authHeaders: async () => ({}) } as Partial<OAuth> as OAuth
  for (const order of [
    [oauth, silent],
    [silent, oauth]
  ]) {
    const client = axios.create({ baseURL: `http://localhost:${server.port}`, adapter: 'fetch' })
    for (const one of order) client.interceptors.request.use(axiosInterceptors(one).authorizationInterceptor)
    expect((await client.get('/orders')).status).toBe(200)
  }
  expect(seen).toHaveLength(4)
})

test('what marks a request as given a token stays out of the JSON of its error', async () => {
  answer = () => new Response('{}', { status: 500 })
  const failure = await http()
    .get('/orders')
    .catch(error => error)
  expect(failure.config.oidcraft).toBeFunction()
  expect(JSON.parse(JSON.stringify(failure)).config).not.toHaveProperty('oidcraft')
})

test('a 401 ends the session though the host moved the token to a header of its own (FR-L6)', async () => {
  const origin = `http://localhost:${server.port}`
  const instance = createOAuth({ resourceOrigins: [origin], storageKey: 'moved' })
  const client = createAxiosClient(instance, {
    baseURL: origin,
    adapter: 'fetch',
    transformRequest: (data, headers) => {
      headers.set('X-Auth', headers.get('Authorization') as string)
      headers.delete('Authorization')
      return data
    }
  })
  answer = () => Response.json({ error: 'invalid_token' }, { status: 401 })
  try {
    instance.token.value = { access_token: 'at', token_type: 'Bearer' }
    await expect(client.get('/orders')).rejects.toMatchObject({ response: { status: 401 } })
    expect(seen.map(({ authorization }) => authorization)).toEqual([null])
    expect(instance.token.value).toEqual({ error: 'invalid_token' })
  } finally {
    instance.dispose()
  }
})

describe('answered 401 for a token that lapsed while the request was under way (FR-L6)', () => {
  const origin = `http://localhost:${server.port}`
  const idToken = (sub: string) => `e30.${btoa(JSON.stringify({ sub }))}.`
  const ada = { token_type: 'Bearer', id_token: idToken('ada'), refresh_token: 'r' }
  const old = { ...ada, access_token: 'old', expiresAt: Date.now() + 600_000 }
  const fresh = { ...ada, access_token: 'fresh', expiresAt: Date.now() + 1_800_000 }
  const lapse = () => void (instance.token.value = { ...old, expiresAt: Date.now() - 1 })
  let refreshed: () => Promise<OAuthToken>
  let refreshes: number
  let reported: number
  let instance: OAuth

  beforeEach(() => {
    refreshes = 0
    reported = 0
    refreshed = async () => ({ access_token: 'fresh', token_type: 'Bearer', expires_in: 600 })
    const refresh = () => {
      refreshes++
      return refreshed()
    }
    instance = createOAuth({
      config: { tokenPath: `${origin}/token`, clientId: 'c' },
      functions: { refresh },
      resourceOrigins: [origin],
      storageKey: 'lapsed'
    })
    instance.token.value = old
  })
  afterEach(() => {
    instance.token.value = {}
    instance.dispose()
  })

  const refusedOnce = (meanwhile: () => void, accepted = 'Bearer fresh') => {
    answer = () => {
      if (seen.length === 1) meanwhile()
      return seen.at(-1)?.authorization === accepted
        ? Response.json({ ok: true })
        : Response.json({ error: 'invalid_token' }, { status: 401 })
    }
  }
  const clientOf = (defaults: Parameters<typeof createAxiosClient>[1] = {}) => {
    const client = createAxiosClient(instance, { baseURL: origin, adapter: 'fetch', ...defaults })
    client.interceptors.response.use(undefined, error => {
      reported++
      return Promise.reject(error)
    })
    return client
  }
  /** The API as a buffering proxy leaves it: `meanwhile` is what happens before it looks at the first request's token. */
  const upload = async (meanwhile: () => void, accepted?: string) => {
    refusedOnce(meanwhile, accepted)
    const { status } = await clientOf()
      .post('/upload', new Blob(['file']))
      .catch(error => error.response ?? Promise.reject(error))
    return { status, sent: seen.map(({ authorization, body }) => [authorization, body]) }
  }

  test('sends it again, whole, with the token the session has by then, and no later interceptor sees the 401', async () => {
    expect(await upload(() => void (instance.token.value = fresh))).toEqual({
      status: 200,
      sent: [
        ['Bearer old', 'file'],
        ['Bearer fresh', 'file']
      ]
    })
    expect(reported).toBe(0)
    expect(refreshes).toBe(0)
  })

  test('refreshes first where nothing else has', async () => {
    const { status, sent } = await upload(lapse)
    expect(status).toBe(200)
    expect(sent).toHaveLength(2)
    expect(refreshes).toBe(1)
  })

  test('passes the 401 on where the refresh fails', async () => {
    refreshed = () => Promise.reject(new Error('offline'))
    const { status, sent } = await upload(lapse)
    expect(status).toBe(401)
    expect(sent).toHaveLength(1)
  })

  test("neither sends it under another person's token nor ends their session", async () => {
    const { status, sent } = await upload(() => void (instance.token.value = { ...fresh, id_token: idToken('grace') }))
    expect(status).toBe(401)
    expect(sent).toHaveLength(1)
    expect(instance.token.value.access_token).toBe('fresh')
  })

  test('sends it again once, and leaves the session when that is refused too', async () => {
    const { status, sent } = await upload(() => void (instance.token.value = fresh), 'Bearer other')
    expect(status).toBe(401)
    expect(sent.map(([authorization]) => authorization)).toEqual(['Bearer old', 'Bearer fresh'])
    expect(instance.token.value.access_token).toBe('fresh')
    expect(reported).toBe(1)
  })

  test('does not send again a token that is still the one, and ends its session', async () => {
    const { sent } = await upload(() => undefined)
    expect(sent).toHaveLength(1)
    expect(instance.token.value).toEqual({ error: 'invalid_token' })
  })

  test('leaves the session though the host put the old token elsewhere in the request', async () => {
    refusedOnce(() => void (instance.token.value = fresh), 'none')
    await expect(clientOf().get('/orders', { params: { access_token: 'old' } })).rejects.toMatchObject({ response: { status: 401 } })
    expect(instance.token.value.access_token).toBe('fresh')
  })

  test("runs the host's own transform once", async () => {
    refusedOnce(() => void (instance.token.value = fresh))
    await clientOf({ transformRequest: data => `<${data}>` }).post('/upload', 'file')
    expect(seen.map(({ body }) => body)).toEqual(['<file>', '<file>'])
  })

  test('sends the same headers again, one the host suppressed included, and gives its config back whole', async () => {
    const sent: unknown[] = []
    const adapter: AxiosAdapter = async config => {
      sent.push({ ...config.headers })
      const status = sent.length === 1 ? 401 : 503
      instance.token.value = fresh
      const response = { data: '{}', status, statusText: '', headers: {}, config }
      throw new AxiosError('refused', undefined, config, undefined, response)
    }
    const failure = await clientOf({ adapter })
      .post('/orders', { a: 1 }, { headers: { Accept: false } as never })
      .catch(error => error)
    expect(failure.response.status).toBe(503)
    expect(sent).toHaveLength(2)
    expect(sent[1]).toEqual({ ...(sent[0] as object), Authorization: 'Bearer fresh' })
    expect((sent[1] as { Accept: unknown }).Accept).toBe(false)
    expect(failure.config.transformRequest).toHaveLength(1)
  })

  test('passes the 401 on, and ends its session, where the host left plain headers on the error', async () => {
    refusedOnce(() => undefined)
    const client = axios.create({ baseURL: origin, adapter: 'fetch' })
    const own = createAxiosClient(instance)
    client.interceptors.request = own.interceptors.request
    client.interceptors.response.use(undefined, error => {
      error.config = { ...error.config, headers: { ...error.config.headers } }
      return Promise.reject(error)
    })
    const { unauthorizedInterceptor } = axiosInterceptors(instance)
    client.interceptors.response.use(undefined, unauthorizedInterceptor)
    await expect(client.get('/orders')).rejects.toMatchObject({ response: { status: 401 } })
    expect(instance.token.value).toEqual({ error: 'invalid_token' })
  })

  test('is cancelled at once while the refresh is under way, and is not sent again', async () => {
    refusedOnce(lapse)
    const cancelling = new AbortController()
    refreshed = () => {
      cancelling.abort()
      return new Promise(resolve => setTimeout(resolve, 300, { access_token: 'fresh', token_type: 'Bearer', expires_in: 600 }))
    }
    const started = performance.now()
    const failure = await clientOf()
      .post('/upload', 'file', { signal: cancelling.signal })
      .catch(error => error)
    expect(axios.isCancel(failure)).toBe(true)
    expect(performance.now() - started).toBeLessThan(250)
    await instance.checkToken()
    expect(seen).toHaveLength(1)
  })

  test('does not send twice what can be read once, and lets go of the stream of an answer nobody reads', async () => {
    let cancels = 0
    const sent: unknown[] = []
    const adapter: AxiosAdapter = async config => {
      sent.push(config.headers.get('Authorization'))
      if (instance.token.value.access_token === 'fresh') return { data: '{}', status: 200, statusText: '', headers: {}, config }
      instance.token.value = fresh
      const data = new ReadableStream({ cancel: () => void cancels++ })
      const response = { data, status: 401, statusText: '', headers: {}, config }
      throw new AxiosError('refused', undefined, config, undefined, response)
    }
    for (const data of [new Blob(['file']).stream(), Readable.from(['file'])]) {
      instance.token.value = old
      await expect(clientOf({ adapter }).post('/upload', data)).rejects.toMatchObject({ response: { status: 401 } })
      expect(instance.token.value.access_token).toBe('fresh')
    }
    expect(sent).toEqual(['Bearer old', 'Bearer old'])
    expect(cancels).toBe(0)

    instance.token.value = old
    expect((await clientOf({ adapter }).get('/export', { responseType: 'stream' })).status).toBe(200)
    expect(cancels).toBe(1)
  })
})

test('a request sent again with a plain token carries no proof of the bound one before it (FR-L6)', async () => {
  const unbound = { ...oauth, repeatHeadersFor: async () => ({ Authorization: 'Bearer hers' }) } as Partial<OAuth> as OAuth
  answer = count => (count === 1 ? new Response('{}', { status: 401 }) : Response.json({}))
  await createAxiosClient(unbound, { baseURL: `http://localhost:${server.port}`, adapter: 'fetch' }).get('/orders')
  expect(seen.map(({ authorization, proof }) => [authorization, proof])).toEqual([
    ['DPoP at', 'proof-1'],
    ['Bearer hers', null]
  ])
})

test('a request sent again with a bound token has its proof made again where that is refused (FR-L9)', async () => {
  let given = 0
  const binding = {
    ...oauth,
    authHeaders: async () => ({ Authorization: 'Bearer plain' }),
    repeatHeadersFor: async () => ({ Authorization: 'DPoP bound', DPoP: `proof-${++given}` })
  } as Partial<OAuth> as OAuth
  answer = count => (count === 1 ? new Response('{}', { status: 401 }) : count === 2 ? refusal() : Response.json({}))
  await createAxiosClient(binding, { baseURL: `http://localhost:${server.port}`, adapter: 'fetch' }).get('/orders')
  expect(seen.map(({ authorization, proof }) => [authorization, proof])).toEqual([
    ['Bearer plain', null],
    ['DPoP bound', 'proof-1'],
    ['DPoP bound', 'proof-2']
  ])
})
