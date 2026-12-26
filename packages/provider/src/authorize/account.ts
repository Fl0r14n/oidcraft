import type { ResolvedConfig } from '../config'
import { OAuthError } from '../errors'

/**
 * A session or consent for an account the `AccountStore` cannot find would issue tokens for nobody (FR-I2). Asked again after
 * a write, with what takes it back: a deletion meanwhile either shows here, or is still to sweep and finds the write (FR-T7).
 */
export const assertKnownAccount = async (config: ResolvedConfig, accountId: string, undo?: () => Promise<unknown>) => {
  if (await config.adapter.accounts.find(accountId)) return
  await undo?.()
  throw new OAuthError('invalid_request', {
    description: `login names account ${accountId}, which the AccountStore does not find`,
    spec: 'FR-I2'
  })
}
