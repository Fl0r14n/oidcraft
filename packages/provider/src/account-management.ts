import { audit } from './audit'
import type { ResolvedConfig } from './config'
import { settled } from './hooks'
import { type LogoutNotification, logoutTokens } from './session/logout'

const endGrants = async ({ adapter }: ResolvedConfig, accountId: string) => {
  // The grant goes before its tokens: one written after the sweep finds it gone (`assertFamilyLive`).
  for (const grant of await adapter.grants.listForAccount(accountId)) {
    await adapter.grants.destroy(grant.id)
    // NFR-D6: a KV store indexes by account only what it wrote since it could.
    await adapter.artifacts.destroyBy('grantId', grant.id)
  }
  await adapter.artifacts.destroyBy('accountId', accountId)
}

export const accountManagement = (config: ResolvedConfig) => ({
  /**
   * Ends everything held for an account: its credential, passkeys and linked identities where the adapter holds them, then its
   * sessions, consents and tokens in every client (FR-T7). A host with its own `AccountStore` deletes its record first, so
   * nobody signs in meanwhile. Safe to call again after a failure. Returns the back-channel notifications, delivered through
   * `onLogout` as well.
   */
  async destroy(accountId: string) {
    const { adapter } = config
    // What signs in goes first: a session started after the sweep below would outlive the account.
    await adapter.credentials?.destroy(accountId)
    for (const passkey of (await adapter.passkeys?.listForAccount(accountId)) ?? []) await adapter.passkeys?.destroy(passkey.credentialId)
    for (const { upstream, subject } of (await adapter.identities?.listForAccount(accountId)) ?? [])
      await adapter.identities?.destroy(upstream, subject)

    const sessions = await adapter.sessions.listForAccount(accountId)
    // Signed before any session goes, so a failure to sign loses no client's notification to the next attempt.
    const notifications: LogoutNotification[] = []
    for (const session of sessions) notifications.push(...(await logoutTokens(config, session)))
    // Every step runs whatever fails before it: with the sessions gone, another attempt has nobody left to tell.
    await settled([
      ...sessions.map(session => () => adapter.sessions.destroy(session.id)),
      () => endGrants(config, accountId),
      () => audit(config, 'account.destroy', { accountId }),
      () => notifications.length && config.onLogout?.(notifications),
      ...sessions.map(session => () => config.onSessionEnd?.(session, 'management'))
    ])
    return notifications
  }
})
