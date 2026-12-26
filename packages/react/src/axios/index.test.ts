import { afterAll, beforeEach, expect, test } from 'bun:test'
import type { OAuth } from '@oidcraft/react/core'
import { createAxiosClient } from './index'

type Seen = { method: string; body: string; proof: string | null; authorization: string | null }
let seen: Seen[]
let answer: (count: number) => Response
let asked: Array<[string | undefined, string | undefined]>
let ended: number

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
  needsNewProof: (_url, { headers }) => !!headers.get('dpop-nonce'),
  onUnauthorized: () => {
    ended++
  }
} as Partial<OAuth> as OAuth

const http = () => createAxiosClient(oauth, { baseURL: `http://localhost:${server.port}`, adapter: 'fetch' })
const refusal = () => new Response('{}', { status: 401, headers: { 'dpop-nonce': 'n' } })

beforeEach(() => {
  seen = []
  asked = []
  ended = 0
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
