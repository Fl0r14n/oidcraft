import { audit } from '../audit'
import type { ClientSignIn, ResolvedConfig } from '../config'
import { settled } from '../hooks'
import type { Stored } from '../payloads'
import { type LogoutNotification, logoutTokens } from '../session/logout'
import { revokeFamily } from '../token/family'

const older = (family: Stored<'family'>, than: Stored<'family'>) =>
  family.payload.createdAt < than.payload.createdAt || (family.payload.createdAt === than.payload.createdAt && family.id < than.id)

export const grantManagement = (config: ResolvedConfig) => ({
  async listForAccount(accountId: string) {
    return config.adapter.grants.listForAccount(accountId)
  },

  /** Revoking consent must take the tokens with it, or "revoked" is a label on nothing. */
  async revoke(grantId: string) {
    // The grant goes first: a token written after the sweep finds it gone (`assertFamilyLive`).
    await config.adapter.grants.destroy(grantId)
    await config.adapter.artifacts.destroyByGrantId(grantId)
    await audit(config, 'grant.revoke', { grantId })
  },

  /**
   * Every sign-in of the same client for the same account that started before this one ends: its tokens revoked, and the
   * client sent a back-channel logout for each session it was granted in, unless it is this one's. A sign-in already ended
   * ends nothing. The person's sessions, and other clients' tokens, stay (FR-I10, FR-T3). Returns the notifications,
   * delivered through `onLogout` as well.
   */
  async endOtherSignIns(signIn: Pick<ClientSignIn, 'grantId' | 'familyId'>) {
    const { artifacts } = config.adapter
    if (!artifacts.listByGrantId) throw new Error('adapter.artifacts has no listByGrantId, which ending other sign-ins needs (FR-I10)')
    const families = (await artifacts.listByGrantId(signIn.grantId, 'family')) as Stored<'family'>[]
    const kept = families.find(family => family.id === signIn.familyId)
    // FR-I10: only what started before it, so of two sign-ins ending each other at once the newer stands.
    const ended = kept ? families.filter(family => older(family, kept)) : []
    for (const family of ended) await revokeFamily(config, family)

    const notifications: LogoutNotification[] = []
    const told = new Set(kept ? [kept.payload.sessionId] : [])
    for (const family of ended) {
      if (told.has(family.payload.sessionId)) continue
      told.add(family.payload.sessionId)
      const session = await config.adapter.sessions.find(family.payload.sessionId)
      if (session?.clients.includes(family.clientId))
        notifications.push(...(await logoutTokens(config, { ...session, clients: [family.clientId] })))
    }
    await settled([
      () =>
        audit(config, 'grant.endOtherSignIns', {
          grantId: signIn.grantId,
          ...(kept && { clientId: kept.clientId }),
          ...(kept?.accountId && { accountId: kept.accountId }),
          detail: { familyId: signIn.familyId, ended: ended.map(family => family.id), ...(!kept && { found: false }) }
        }),
      () => notifications.length && config.onLogout?.(notifications)
    ])
    return notifications
  }
})
