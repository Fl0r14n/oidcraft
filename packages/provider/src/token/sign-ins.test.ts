/// <reference types="bun" />
import { beforeEach, describe, expect, test } from 'bun:test'
import { decodeJwt } from 'jose'
import type { AuditEvent, ClientSignIn, LogoutNotification } from '../index'
import { adapter, basic, build, client, drive, ISSUER, post, provider, tokensFor, useFlow } from '../test-flow'

useFlow()

let signIns: ClientSignIn[]
let delivered: LogoutNotification[]
let audit: AuditEvent[]

beforeEach(async () => {
  signIns = []
  delivered = []
  audit = []
  await adapter.clients.upsert?.(client({ backchannelLogoutUri: 'https://rp.example.com/logout' }))
  await adapter.clients.upsert?.(client({ clientId: 'mcp', backchannelLogoutUri: 'https://mcp.example.com/logout' }))
  drive(
    build({
      onClientSignIn: signIn => {
        signIns.push(signIn)
      },
      onLogout: notifications => {
        delivered = notifications
      },
      onAudit: event => {
        audit.push(event)
      }
    })
  )
})

const scope = 'openid profile offline_access'

// FR-I10: sign-ins are ordered by the millisecond they start in, so two in one have no order to keep.
const later = () => Bun.sleep(2)

const refresh = (refreshToken: string, clientId = 'rp') =>
  post('/token', { grant_type: 'refresh_token', refresh_token: refreshToken }, { authorization: basic(clientId) })

describe('onClientSignIn (FR-I10)', () => {
  test('reports a code redeemed, with the authorization and session it rests on; a refresh is not a sign-in', async () => {
    const issued = await tokensFor(provider, 'rp', undefined, { scope })
    expect(signIns).toHaveLength(1)
    const [signIn] = signIns as [ClientSignIn]
    expect(signIn.accountId).toBe('ada')
    expect(signIn.clientId).toBe('rp')
    expect(signIn.grantId).toBe((await adapter.grants.findByAccountAndClient('ada', 'rp'))?.id as string)
    expect(signIn.sessionId).toBe(decodeJwt(issued.id_token).sid as string)

    expect((await refresh(issued.refresh_token)).status).toBe(200)
    expect(signIns).toHaveLength(1)
  })

  test('a verified access token names the sign-in it descends from, a refreshed one too', async () => {
    const issued = await tokensFor(provider, 'rp', undefined, { scope })
    const refreshed = (await (await refresh(issued.refresh_token)).json()) as { access_token: string }
    for (const token of [issued.access_token, refreshed.access_token]) {
      const verified = await provider.verifyAccessToken(new Request(`${ISSUER}/me`, { headers: { authorization: `Bearer ${token}` } }))
      if (!verified.ok) throw new Error(verified.description)
      expect(verified.token.familyId).toBe((signIns[0] as ClientSignIn).familyId)
    }
  })

  test('a throwing host is reported, and the tokens stand', async () => {
    const errors: unknown[] = []
    drive(
      build({
        onClientSignIn: () => {
          throw new Error('host down')
        },
        onError: error => {
          errors.push(error)
        }
      })
    )
    expect((await tokensFor(provider, 'rp', undefined, { scope })).access_token).toBeString()
    expect(errors).toHaveLength(1)
  })
})

describe('management.grants.endOtherSignIns (FR-I10)', () => {
  test("ends the client's sign-in in another browser, not this one, nor another client's in either", async () => {
    const laptop = await tokensFor(provider, 'rp', undefined, { scope })
    const laptopMcp = await tokensFor(provider, 'mcp', undefined, { scope, session: laptop.secret })
    await later()
    const phone = await tokensFor(provider, 'rp', undefined, { scope })
    const [first, , latest] = signIns as [ClientSignIn, ClientSignIn, ClientSignIn]
    expect(latest.sessionId).not.toBe(first.sessionId)

    const notifications = await provider.management.grants.endOtherSignIns(latest)

    expect((await refresh(laptop.refresh_token)).status).toBe(400)
    expect((await refresh(phone.refresh_token)).status).toBe(200)
    expect((await refresh(laptopMcp.refresh_token, 'mcp')).status).toBe(200)
    // The person stays signed in on the laptop, where the other client still is.
    expect((await adapter.sessions.find(first.sessionId))?.clients).toContain('mcp')

    expect(notifications.map(sent => sent.clientId)).toEqual(['rp'])
    expect(decodeJwt(notifications[0]?.logoutToken as string).sid).toBe(first.sessionId)
    expect(delivered).toEqual(notifications)
    expect(audit.find(event => event.action === 'grant.endOtherSignIns')).toMatchObject({
      grantId: latest.grantId,
      clientId: 'rp',
      accountId: 'ada',
      detail: { familyId: latest.familyId, ended: [first.familyId] }
    })
  })

  test('a second sign-in in the same browser ends the first without logging that browser out', async () => {
    const first = await tokensFor(provider, 'rp', undefined, { scope })
    await later()
    await tokensFor(provider, 'rp', undefined, { scope, session: first.secret })
    expect(await provider.management.grants.endOtherSignIns(signIns[1] as ClientSignIn)).toEqual([])
    expect((await refresh(first.refresh_token)).status).toBe(400)
  })

  test('called from the event, the newest sign-in is the only one', async () => {
    drive(build({ onClientSignIn: signIn => provider.management.grants.endOtherSignIns(signIn).then(() => undefined) }))
    const before = await tokensFor(provider, 'rp', undefined, { scope })
    await later()
    const after = await tokensFor(provider, 'rp', undefined, { scope })
    expect((await refresh(before.refresh_token)).status).toBe(400)
    expect((await refresh(after.refresh_token)).status).toBe(200)
  })

  test('two sign-ins ending each other at once leave the newer standing', async () => {
    const before = await tokensFor(provider, 'rp', undefined, { scope })
    await later()
    const after = await tokensFor(provider, 'rp', undefined, { scope })
    const [first, latest] = signIns as [ClientSignIn, ClientSignIn]
    await Promise.all([provider.management.grants.endOtherSignIns(first), provider.management.grants.endOtherSignIns(latest)])
    expect((await refresh(before.refresh_token)).status).toBe(400)
    expect((await refresh(after.refresh_token)).status).toBe(200)
  })

  test('an older or already ended sign-in ends nothing', async () => {
    const before = await tokensFor(provider, 'rp', undefined, { scope })
    await later()
    const after = await tokensFor(provider, 'rp', undefined, { scope })
    const [first, latest] = signIns as [ClientSignIn, ClientSignIn]
    expect(await provider.management.grants.endOtherSignIns(first)).toEqual([])
    expect((await refresh(before.refresh_token)).status).toBe(200)
    await provider.management.grants.endOtherSignIns(latest)
    expect(await provider.management.grants.endOtherSignIns(first)).toEqual([])
    expect((await refresh(after.refresh_token)).status).toBe(200)
    expect(audit.at(-1)).toMatchObject({ action: 'grant.endOtherSignIns', detail: { familyId: first.familyId, ended: [], found: false } })
  })

  test('with nothing else signed in, it ends nothing', async () => {
    const only = await tokensFor(provider, 'rp', undefined, { scope })
    expect(await provider.management.grants.endOtherSignIns(signIns[0] as ClientSignIn)).toEqual([])
    expect((await refresh(only.refresh_token)).status).toBe(200)
  })

  test('refuses an adapter that cannot list a grant’s sign-ins', async () => {
    const { listByGrantId: _, ...artifacts } = adapter.artifacts
    const blind = build({ adapter: { ...adapter, artifacts } })
    await expect(blind.management.grants.endOtherSignIns({ grantId: 'g', familyId: 'f' })).rejects.toThrow(/listByGrantId/)
  })
})
