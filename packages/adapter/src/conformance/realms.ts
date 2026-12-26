import { parallel, same, winners } from './assert'
import type { Check } from './check'
import { realm } from './samples'

export const realmChecks: Check[] = [
  {
    // FR-M4: two operators creating one realm must not both provision it.
    name: 'a realm is created once, atomically',
    needs: 'realms',
    run: async adapter => {
      same(winners(await parallel(8, () => adapter.realms.create(realm('acme')))), 1, 'creates that won')
      same(await adapter.realms.create(realm('acme')), false, 'a second create')
    }
  },
  {
    name: 'a realm round-trips, lists and is removed',
    needs: 'realms',
    run: async adapter => {
      await adapter.realms.create(realm('acme'))
      const { displayName: _, ...globex } = { ...realm('globex'), enabled: false }
      await adapter.realms.create(globex)
      same(await adapter.realms.find('acme'), realm('acme'), 'acme')
      same(await adapter.realms.find('globex'), globex, 'globex, which has no displayName')
      same((await adapter.realms.list()).map(found => found.id).sort(), ['acme', 'globex'], 'the realms listed')
      // FR-M4: a rename that read the realm before it was disabled must not enable it again.
      await Promise.all([
        adapter.realms.update('acme', { enabled: false, updatedAt: 3_000 }),
        adapter.realms.update('acme', { displayName: 'ACME', settings: { plan: 'pro' } })
      ])
      same(
        await adapter.realms.find('acme'),
        { ...realm('acme'), enabled: false, updatedAt: 3_000, displayName: 'ACME', settings: { plan: 'pro' } },
        'acme after two updates at once'
      )
      await adapter.realms.update('acme', { displayName: undefined })
      same((await adapter.realms.find('acme'))?.displayName, undefined, 'a cleared displayName')
      await adapter.realms.destroy('acme')
      same(await adapter.realms.find('acme'), undefined, 'a destroyed realm')
      same(await adapter.realms.update('acme', { enabled: true }), false, 'an update of a realm that is gone')
      same(await adapter.realms.find('acme'), undefined, 'the realm after that update')
      same(
        (await adapter.realms.list()).map(found => found.id),
        ['globex'],
        'the realms left'
      )
    }
  }
]
