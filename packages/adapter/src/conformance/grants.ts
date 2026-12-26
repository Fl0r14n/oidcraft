import { same } from './assert'
import type { Check } from './check'
import { grant, past, soon } from './samples'

export const grantChecks: Check[] = [
  {
    name: 'destroyByClientId removes every grant of that client and nothing else',
    run: async adapter => {
      await adapter.grants.merge(grant({ id: 'gc1', clientId: 'gone' }))
      await adapter.grants.merge(grant({ id: 'gc2', clientId: 'gone', accountId: 'u2' }))
      await adapter.grants.merge(grant({ id: 'gc3', clientId: 'kept' }))
      await adapter.grants.destroyByClientId('gone')
      same(await adapter.grants.find('gc1'), undefined, "the deleted client's grant")
      same(await adapter.grants.find('gc2'), undefined, "the deleted client's other grant")
      same((await adapter.grants.find('gc3'))?.id, 'gc3', "another client's grant")
    }
  },
  {
    // FR-T5: a grant may expire, and storage enforces it as it does an artifact's expiry.
    name: 'an expired grant is not served',
    run: async adapter => {
      await adapter.grants.merge(grant({ expiresAt: past() }))
      same(await adapter.grants.find('g1'), undefined, 'an expired grant by id')
      same(await adapter.grants.findByAccountAndClient('u1', 'c1'), undefined, 'an expired grant by its pair')
      same(await adapter.grants.listForAccount('u1'), [], "u1's grants")
      await adapter.grants.merge(grant({ id: 'g2', scopes: ['openid', 'email'], expiresAt: soon() }))
      same(
        (await adapter.grants.findByAccountAndClient('u1', 'c1'))?.scopes,
        ['openid', 'email'],
        'a live grant written over the expired one'
      )
    }
  },
  {
    name: 'two first grants for one pair at once leave one grant',
    run: async adapter => {
      await Promise.all(['g1', 'g2', 'g3', 'g4'].map(id => adapter.grants.merge(grant({ id }))))
      const grants = await adapter.grants.listForAccount('u1')
      same(grants.length, 1, "u1's grants")
      same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, grants[0]?.id, 'the grant by its pair')
    }
  },
  {
    // FR-I4: every consent to one pair lands, however many arrive at once; a replacing write would lose all but one.
    name: 'consents merged into one grant at once all land',
    run: async adapter => {
      await adapter.grants.merge(grant({ createdAt: 1_000 }))
      const scopes = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']
      await Promise.all(scopes.map((scope, i) => adapter.grants.merge(grant({ id: `m${i}`, scopes: [scope], claims: [`claim-${scope}`] }))))
      const found = await adapter.grants.findByAccountAndClient('u1', 'c1')
      same(found?.id, 'g1', 'the first grant, kept')
      same(found?.createdAt, 1_000, 'its createdAt')
      same(found?.scopes.toSorted(), ['openid', ...scopes].toSorted(), 'every scope consented to')
      same(found?.claims.toSorted(), scopes.map(scope => `claim-${scope}`).toSorted(), 'every claim consented to')
      same((await adapter.grants.listForAccount('u1')).length, 1, "u1's grants")
    }
  },
  {
    // FR-I4: a store that counts only changed rows reports none for a consent adding nothing, which is not a lost race.
    name: 'a consent that adds nothing returns the grant as it is',
    run: async adapter => {
      await adapter.grants.merge(grant({ createdAt: 1_000 }))
      const again = await adapter.grants.merge(grant({ id: 'g2', createdAt: 2_000 }))
      same(again.id, 'g1', 'the grant returned')
      same(again.scopes, ['openid'], 'its scopes')
      same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, 'g1', 'the grant stored')
    }
  },
  {
    // FR-T5: tokens name their grant by id, so a consent after expiry must not bring the old id, and its tokens, back.
    name: 'a consent after a grant expired starts a new grant',
    run: async adapter => {
      await adapter.grants.merge(grant({ expiresAt: past() }))
      const merged = await adapter.grants.merge(grant({ id: 'g2', scopes: ['openid', 'email'] }))
      same(merged.id, 'g2', 'the merge result')
      same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, 'g2', 'the grant by its pair')
      same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.scopes, ['openid', 'email'], 'only the new consent')
      same(await adapter.grants.find('g1'), undefined, 'the expired grant')
    }
  },
  {
    name: 'a grant is reachable by account and client',
    run: async adapter => {
      await adapter.grants.merge(grant())
      same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, 'g1', 'the grant by account and client')
      same(await adapter.grants.findByAccountAndClient('u1', 'other'), undefined, 'a grant for another client')
      same(
        (await adapter.grants.listForAccount('u1')).map(found => found.id),
        ['g1'],
        "u1's grants"
      )
    }
  }
]
