import { expect, test } from 'bun:test'
import type { Provider } from '@oidcraft/provider'
import { issuer } from './env'
import { ACCOUNT_CLIENT_ID, checkCaller } from './first-party'

test('a DPoP proof is checked against the public URL, not the one a proxy forwarded to (NFR-S6)', async () => {
  let checked: string | undefined
  const provider = {
    verifyAccessToken: async (_request, options) => {
      checked = options?.url
      return { ok: false }
    }
  } as Partial<Provider> as Provider

  await checkCaller(provider, new Request('http://10.0.0.7:8080/account/api/me?full=1'), ACCOUNT_CLIENT_ID)

  expect(checked).toBe(`${new URL(issuer()).origin}/account/api/me?full=1`)
})

test('a refused proof is answered as one, and any other refusal as the end of the sign-in (FR-L9)', async () => {
  const refusing = (reason: string) =>
    ({
      verifyAccessToken: async () => ({ ok: false, reason, response: Response.json({ error: reason }, { status: 401 }) })
    }) as unknown as Provider
  const bodyFor = async (reason: string) => {
    const checked = await checkCaller(refusing(reason), new Request('http://localhost/account/api/me'), ACCOUNT_CLIENT_ID)
    return checked.ok ? undefined : await checked.response.json()
  }

  expect(await bodyFor('invalid_dpop_proof')).toEqual({ error: 'invalid_dpop_proof' })
  expect(await bodyFor('use_dpop_nonce')).toEqual({ error: 'use_dpop_nonce' })
  expect(await bodyFor('invalid_request')).toMatchObject({ error: 'invalid_token' })
})
