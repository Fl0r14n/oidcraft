import type { ReplayGuard } from '@oidcraft/adapter'
import type { Database } from '../database'

/** MySQL's replay key: a claimed value is often a client's jti, whose length the client chooses, and a key's is fixed (NFR-S5). */
const digest = async (value: string) =>
  btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')

export const createReplayGuard = (db: Database): ReplayGuard => ({
  async claim(namespace, value, ttl) {
    const expires_at = Date.now() + ttl * 1000
    if (db.mysql) {
      const key = await digest(value)
      // Only a lapsed claim is cleared, so the insert is what decides between racing claimers.
      await db.destroy('oidc_replay', { namespace, value: key, expires_at: { lte: Date.now() } })
      return db.insertIfAbsent('oidc_replay', { namespace, value: key, expires_at })
    }
    // One statement: a fresh row is inserted, a lapsed one is taken over, a live one is left alone.
    const query = db
      .insert('oidc_replay', { namespace, value, expires_at })
      .text(' on conflict (')
      .list(['namespace', 'value'])
      .text(') do update set ')
      .assignments({ expires_at })
      .text(' where ')
      .column('oidc_replay')
      .text('.')
      .column('expires_at')
      .text(' <= ')
      .value(Date.now())
    return (await db.count(query, 'value')) === 1
  }
})
