import { expect, test } from 'bun:test'
import type { Provider } from '@oidcraft/provider'
import { issuer } from './env'
import { ACCOUNT_CLIENT_ID, callerTokenOf } from './first-party'

test('a DPoP proof is checked against the public URL, not the one a proxy forwarded to (NFR-S6)', async () => {
  let checked: string | undefined
  const provider = {
    verifyAccessToken: async (_request, options) => {
      checked = options?.url
      return { ok: false }
    }
  } as Partial<Provider> as Provider

  await callerTokenOf(provider, new Request('http://10.0.0.7:8080/account/api/me?full=1'), ACCOUNT_CLIENT_ID)

  expect(checked).toBe(`${new URL(issuer()).origin}/account/api/me?full=1`)
})
