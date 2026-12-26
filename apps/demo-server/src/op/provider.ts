/// <reference types="bun" />
import { generateKey, staticKeyStore } from '@oidcraft/adapter'
import { createProvider } from '@oidcraft/provider'
import { seedFapiDemoClient } from '../fapi/demo'
import { screens } from '../interaction/screens'
import { registrationPolicy } from '../mcp/registration'
import { mcpEnabled, mcpResources, resolveClientMetadata } from '../mcp/server'
import { accountStore, createDemoAccounts, seedDemoAccounts } from './accounts'
import { devSecret } from './dev-secrets'
import { issuer, optional } from './env'
import { seedFirstPartyClients } from './first-party'
import { forgettingConsent } from './forget-consent'
import { logoutDelivery } from './logout'
import { seedConformanceClients, seedDemoClient, seedFapiConformanceClients } from './seed'
import type { Site } from './site'
import { openStorage, storageLocation } from './storage'
import { upstreams } from './upstreams'

// Production supplies OIDCRAFT_JWKS and rotates by prepending (FR-C10, NFR-S7).
const keys = async () => {
  const raw = optional('OIDCRAFT_JWKS')
  if (raw) return staticKeyStore(JSON.parse(raw))
  if (Bun.env.NODE_ENV === 'production') throw new Error('OIDCRAFT_JWKS is required in production')
  console.warn('[oidcraft] no OIDCRAFT_JWKS: using development keys kept beside the data')
  return staticKeyStore(await devSecret('jwks.json', async () => [await generateKey('ES256'), await generateKey('RS256')]))
}

const { adapter: storage, emailTaken } = await openStorage({ keys: await keys() })

export const accounts = createDemoAccounts(storage, optional('OIDCRAFT_BRAND_NAME') ?? 'oidcraft', issuer())
await seedDemoAccounts(accounts, storage)

const forgetConsent = optional('OIDCRAFT_FORGET_CONSENT') === 'on'
if (forgetConsent && storageLocation() !== 'memory') {
  // A fresh consent writes a second grant for the pair, which the SQL schemas' unique index refuses.
  throw new Error('OIDCRAFT_FORGET_CONSENT=on needs OIDCRAFT_DB=memory: it is for the FAPI conformance run only')
}

const withAccounts = { ...storage, accounts: accountStore(storage, accounts) }
const adapter = forgetConsent ? forgettingConsent(withAccounts) : withAccounts

// Expired rows are never served (FR-T5); sweeping them only reclaims the space, in bounded batches (NFR-P3).
const sweep = async () => {
  const now = Date.now()
  await adapter.artifacts.prune?.(now, 1000)
  await adapter.sessions.prune?.(now, 1000)
  await adapter.replay.prune?.(now, 1000)
}
setInterval(() => void sweep().catch(error => console.error('[prune]', error)), 10 * 60_000).unref()

await seedDemoClient(adapter)
await seedFirstPartyClients(adapter, issuer())
await seedConformanceClients(adapter)
await seedFapiConformanceClients(adapter)
await seedFapiDemoClient(adapter, issuer())

// OIDCRAFT_PROFILE=fapi2 puts every client under FAPI 2.0 for its conformance plan; off, only the FAPI demo client (FR-C21).
const profile = optional('OIDCRAFT_PROFILE')

export const provider = createProvider({
  issuer: issuer(),
  adapter,
  ...(profile && { profile: profile as 'fapi2' }),
  interactionUrl: `${issuer()}/interaction`,
  // What the demo's sign-in reports: a password alone, or with a second factor (FR-C23).
  acrValues: ['pwd', 'mfa'],
  // Descriptors only: the admin API lists these, and an upstream's client secret is not for it.
  upstreams: upstreams.map(({ id, label, domains }) => ({ id, ...(label && { label }), ...(domains && { domains }) })),
  features: { deviceFlow: true, pushedAuthorizationRequests: true, dpop: true, dynamicRegistration: mcpEnabled },
  // Both logouts, delivered: back-channel tokens POSTed, front-channel URLs loaded by the browser (FR-C11).
  ...logoutDelivery,
  // An MCP client registers itself, or names a metadata document it serves (FR-C9, FR-C20).
  ...(mcpEnabled && { resources: mcpResources(), resolveClientMetadata, registrationPolicy })
})

/** With realms on, the control plane the operator signs in through. */
export const control: Site = { provider, accounts, screens, brokering: upstreams.length > 0, emailTaken }

export { adapter as controlAdapter }
