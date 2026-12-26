import type { FullAdapter } from '@oidcraft/adapter'

/** The stores beyond the core seven; a check that needs one runs only when the adapter claims it. */
export type OptionalStore = 'identities' | 'credentials' | 'passkeys' | 'realms'

/** One guarantee. `run` resolves when the adapter keeps it and throws a `ConformanceError` when it does not. */
export type ConformanceCheck = {
  name: string
  run: () => Promise<void>
}

/** A check as this suite holds it: one that `needs` an optional store runs only for an adapter that claims it. */
export type Check = {
  name: string
  needs?: OptionalStore
  run: (adapter: FullAdapter) => Promise<void>
}
