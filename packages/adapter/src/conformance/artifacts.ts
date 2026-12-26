import type { Artifact, ArtifactKey } from '@oidcraft/adapter'
import { isInstant, parallel, same, winners } from './assert'
import type { Check } from './check'
import { artifact, past } from './samples'

export const artifactChecks: Check[] = [
  {
    name: 'an artifact round-trips with its dates intact',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact())
      const found = await adapter.artifacts.find('authorization_code', 'a1')
      same(found?.id, 'a1', 'id')
      isInstant(found?.expiresAt, 'expiresAt')
    }
  },
  {
    name: 'an artifact of no client round-trips without one',
    run: async adapter => {
      const { clientId: _, ...clientless } = artifact({ id: 'reset', kind: 'password_reset' })
      await adapter.artifacts.upsert(clientless)
      const found = await adapter.artifacts.find('password_reset', 'reset')
      same(found?.id, 'reset', 'id')
      same(found?.clientId, undefined, 'the client of an artifact written without one')
    }
  },
  {
    name: 'kind is part of the identity, so two kinds may share an id',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ id: 'same', kind: 'authorization_code' }))
      await adapter.artifacts.upsert(artifact({ id: 'same', kind: 'refresh_token' }))
      same((await adapter.artifacts.find('authorization_code', 'same'))?.kind, 'authorization_code', 'the code')
      same((await adapter.artifacts.find('refresh_token', 'same'))?.kind, 'refresh_token', 'the refresh token')
    }
  },
  {
    // FR-T5: storage enforces expiry, so a missed prune still cannot serve a dead token.
    name: 'an expired artifact is never served',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ expiresAt: past() }))
      same(await adapter.artifacts.find('authorization_code', 'a1'), undefined, 'an expired artifact')
    }
  },
  {
    // FR-T4: consuming marks it; replaying a consumed code is what revokes the family.
    name: 'consume marks the artifact without destroying it',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact())
      await adapter.artifacts.consume('authorization_code', 'a1')
      isInstant((await adapter.artifacts.find('authorization_code', 'a1'))?.consumedAt, 'consumedAt')
    }
  },
  {
    // NFR-S4: the race a check-then-write loses — two redemptions in flight at once.
    name: 'of parallel consumes, exactly one wins',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact())
      same(winners(await parallel(8, () => adapter.artifacts.consume('authorization_code', 'a1'))), 1, 'consumes that won')
    }
  },
  {
    name: 'consume refuses what is unknown or expired',
    run: async adapter => {
      same(await adapter.artifacts.consume('authorization_code', 'missing'), false, 'consume of an unknown artifact')
      await adapter.artifacts.upsert(artifact({ expiresAt: past() }))
      same(await adapter.artifacts.consume('authorization_code', 'a1'), false, 'consume of an expired artifact')
    }
  },
  {
    name: 'an upsert never revives a consumed artifact',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact())
      const stale = await adapter.artifacts.find('authorization_code', 'a1')
      same(await adapter.artifacts.consume('authorization_code', 'a1'), true, 'the first consume')
      await adapter.artifacts.upsert({ ...(stale as Artifact), payload: { polled: true } })
      isInstant((await adapter.artifacts.find('authorization_code', 'a1'))?.consumedAt, 'consumedAt after a stale upsert')
      same(await adapter.artifacts.consume('authorization_code', 'a1'), false, 'a second consume after a stale upsert')
    }
  },
  {
    name: 'destroy removes the artifact',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact())
      await adapter.artifacts.destroy('authorization_code', 'a1')
      same(await adapter.artifacts.find('authorization_code', 'a1'), undefined, 'a destroyed artifact')
    }
  },
  {
    // FR-A5: the query the protocol needs most.
    name: 'destroyBy grantId removes every artifact of that grant and nothing else',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ id: 'a1', kind: 'authorization_code', grantId: 'g1' }))
      await adapter.artifacts.upsert(artifact({ id: 'a2', kind: 'refresh_token', grantId: 'g1' }))
      await adapter.artifacts.upsert(artifact({ id: 'a3', kind: 'refresh_token', grantId: 'g2' }))
      await adapter.artifacts.destroyBy('grantId', 'g1')
      same(await adapter.artifacts.find('authorization_code', 'a1'), undefined, "the revoked grant's code")
      same(await adapter.artifacts.find('refresh_token', 'a2'), undefined, "the revoked grant's refresh token")
      same((await adapter.artifacts.find('refresh_token', 'a3'))?.id, 'a3', "another grant's refresh token")
    }
  },
  {
    // FR-T3: a replay on one device ends that device's tokens, not the grant's on another.
    name: 'destroyBy familyId removes every artifact of that family and nothing else',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ id: 'f1', kind: 'access_token', grantId: 'g1', familyId: 'phone' }))
      await adapter.artifacts.upsert(artifact({ id: 'f2', kind: 'refresh_token', grantId: 'g1', familyId: 'phone' }))
      await adapter.artifacts.upsert(artifact({ id: 'f3', kind: 'refresh_token', grantId: 'g1', familyId: 'laptop' }))
      await adapter.artifacts.destroyBy('familyId', 'phone')
      same(await adapter.artifacts.find('access_token', 'f1'), undefined, "the revoked family's access token")
      same(await adapter.artifacts.find('refresh_token', 'f2'), undefined, "the revoked family's refresh token")
      same((await adapter.artifacts.find('refresh_token', 'f3'))?.id, 'f3', "the same grant's other family")
      same((await adapter.artifacts.find('refresh_token', 'f3'))?.familyId, 'laptop', 'the family id, read back')
    }
  },
  {
    // FR-I10: a client's sign-ins for one account are found by its grant, never by reading every artifact.
    name: 'listBy lists the live artifacts of one kind under that grant and nothing else',
    run: async adapter => {
      await adapter.artifacts.upsert(
        artifact({ id: 'phone', kind: 'family', grantId: 'g1', familyId: 'phone', payload: { sessionId: 's1' } })
      )
      await adapter.artifacts.upsert(artifact({ id: 'laptop', kind: 'family', grantId: 'g1', familyId: 'laptop' }))
      await adapter.artifacts.upsert(artifact({ id: 'gone', kind: 'family', grantId: 'g1', familyId: 'gone', expiresAt: past() }))
      await adapter.artifacts.upsert(artifact({ id: 'tablet', kind: 'family', grantId: 'g2', familyId: 'tablet' }))
      await adapter.artifacts.upsert(artifact({ id: 'r1', kind: 'refresh_token', grantId: 'g1', familyId: 'phone' }))
      const listed = await adapter.artifacts.listBy('grantId', 'g1', 'family')
      same(listed.map(found => found.id).sort(), ['laptop', 'phone'], "the grant's live families")
      same(listed.find(found => found.id === 'phone')?.payload, { sessionId: 's1' }, 'a listed payload, read back')
      same(await adapter.artifacts.listBy('grantId', 'g3', 'family'), [], 'the families of a grant that has none')
      await adapter.artifacts.destroyBy('familyId', 'laptop')
      same(
        (await adapter.artifacts.listBy('grantId', 'g1', 'family')).map(found => found.id),
        ['phone'],
        'the families left after one was ended'
      )
    }
  },
  {
    // FR-T7: deleting a client takes what it holds, client_credentials tokens included, which no grant reaches.
    name: 'destroyBy clientId removes every artifact of that client and nothing else',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ id: 'c1', kind: 'access_token', clientId: 'gone' }))
      await adapter.artifacts.upsert(artifact({ id: 'c2', kind: 'refresh_token', clientId: 'gone', grantId: 'g1' }))
      await adapter.artifacts.upsert(artifact({ id: 'c3', kind: 'access_token', clientId: 'kept' }))
      await adapter.artifacts.destroyBy('clientId', 'gone')
      same(await adapter.artifacts.find('access_token', 'c1'), undefined, "the deleted client's access token")
      same(await adapter.artifacts.find('refresh_token', 'c2'), undefined, "the deleted client's refresh token")
      same((await adapter.artifacts.find('access_token', 'c3'))?.id, 'c3', "another client's access token")
    }
  },
  {
    // FR-T7: deleting an account takes what it holds in every client, a token no grant reaches included.
    name: 'destroyBy accountId removes every artifact of that account and nothing else',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ id: 'a1', kind: 'access_token', accountId: 'org/gone' }))
      await adapter.artifacts.upsert(artifact({ id: 'a2', kind: 'refresh_token', accountId: 'org/gone', clientId: 'other', grantId: 'g1' }))
      await adapter.artifacts.upsert(artifact({ id: 'a3', kind: 'access_token', accountId: 'org' }))
      await adapter.artifacts.upsert(artifact({ id: 'a4', kind: 'access_token' }))
      await adapter.artifacts.destroyBy('accountId', 'org/gone')
      same(await adapter.artifacts.find('access_token', 'a1'), undefined, "the deleted account's access token")
      same(await adapter.artifacts.find('refresh_token', 'a2'), undefined, "the deleted account's refresh token at another client")
      await adapter.artifacts.destroyBy('accountId', 'org/')
      same((await adapter.artifacts.find('access_token', 'a3'))?.id, 'a3', "another account's access token")
      same((await adapter.artifacts.find('access_token', 'a4'))?.id, 'a4', 'a token of no account')
    }
  },
  {
    // FR-T7: a password reset ends the account's tokens and leaves the sign-in that waits on it.
    name: 'listBy finds one kind under each key, and nothing of another id or kind',
    run: async adapter => {
      const held = { grantId: 'g1', familyId: 'f1', clientId: 'https://rp.example.com/client', accountId: 'org/u1' }
      await adapter.artifacts.upsert(artifact({ id: 'k1', kind: 'access_token', ...held }))
      await adapter.artifacts.upsert(artifact({ id: 'k2', kind: 'interaction', ...held }))
      await adapter.artifacts.upsert(
        artifact({ id: 'k3', kind: 'access_token', grantId: 'g2', familyId: 'f2', clientId: 'https://rp.example.com', accountId: 'org' })
      )
      for (const [key, id] of Object.entries(held) as [ArtifactKey, string][]) {
        const listed = await adapter.artifacts.listBy(key, id, 'access_token')
        same(
          listed.map(found => found.id),
          ['k1'],
          `the access tokens under ${key}`
        )
      }
    }
  }
]
