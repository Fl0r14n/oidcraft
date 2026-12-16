import type { RegistrationDecision } from '@oidcraft/provider'

const CURSOR_LOOPBACK = 'http://localhost:8787/callback'
const CURSOR_REDIRECTS: unknown[] = ['https://www.cursor.com/agents/mcp/oauth/callback', CURSOR_LOOPBACK]

/** The pair, then the loopback alone, which its CLI retries with. The name is not checked: anyone can send one. */
const isCursor = (body: unknown) => {
  const uris = (body as { redirect_uris?: unknown } | null | undefined)?.redirect_uris
  return Array.isArray(uris) && uris.includes(CURSOR_LOOPBACK) && uris.every(uri => CURSOR_REDIRECTS.includes(uri))
}

/**
 * Cursor, now Grok Build, and grok 2.x register without the `application_type` MCP 2026-07-28 requires, so they would be
 * `web` and refused (FR-C9). Remove it once they send one: https://forum.cursor.com/t/167608
 */
export const registrationPolicy = async (request: Request): Promise<RegistrationDecision | undefined> =>
  isCursor(await request.json().catch(() => undefined)) ? { applicationType: 'native' } : undefined
