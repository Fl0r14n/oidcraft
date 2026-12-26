import type { Adapter, FullAdapter } from '@oidcraft/adapter'
import { adapterChecks } from './adapter'
import { artifactChecks } from './artifacts'
import type { Check, ConformanceCheck, OptionalStore } from './check'
import { clientChecks } from './clients'
import { credentialChecks } from './credentials'
import { grantChecks } from './grants'
import { identityChecks } from './identities'
import { keyChecks } from './keys'
import { passkeyChecks } from './passkeys'
import { realmChecks } from './realms'
import { replayChecks } from './replay'
import { sessionChecks } from './sessions'

export { ConformanceError } from './assert'
export type { ConformanceCheck, OptionalStore } from './check'

export type ConformanceOptions = {
  /** The optional stores this adapter implements; each is then held to the same checks as the core. */
  implements?: OptionalStore[]
}

const CHECKS: Check[] = [
  ...adapterChecks,
  ...clientChecks,
  ...artifactChecks,
  ...sessionChecks,
  ...grantChecks,
  ...keyChecks,
  ...replayChecks,
  ...identityChecks,
  ...credentialChecks,
  ...passkeyChecks,
  ...realmChecks
]

/**
 * The storage guarantees the protocol relies on, as checks any test runner can run; passing them makes adapters interchangeable
 * (FR-A4, FR-A6). Each check builds a fresh adapter with `create`, so they may run in any order.
 *
 * ```ts
 * for (const check of adapterConformance(() => myAdapter(), { implements: ['identities'] })) test(check.name, check.run)
 * ```
 */
export const adapterConformance = (create: () => Adapter | Promise<Adapter>, options: ConformanceOptions = {}): ConformanceCheck[] => {
  const claimed = new Set(options.implements)
  return CHECKS.filter(({ needs }) => !needs || claimed.has(needs)).map(({ name, run }) => ({
    name,
    run: async () => run((await create()) as FullAdapter)
  }))
}
