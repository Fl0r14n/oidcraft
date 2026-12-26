import { parallel, same, winners } from './assert'
import type { Check } from './check'
import { passkey } from './samples'

export const passkeyChecks: Check[] = [
  {
    name: 'a passkey updates in place and stays its account’s',
    needs: 'passkeys',
    run: async adapter => {
      await adapter.passkeys.create(passkey('k1', 'a1'))
      const lastUsedAt = 7_000
      same(await adapter.passkeys.update('k1', { counter: 5, lastUsedAt }), true, 'an update of a passkey')
      const found = await adapter.passkeys.find('k1')
      same(found?.counter, 5, 'counter')
      same(found?.lastUsedAt, 7_000, 'lastUsedAt')
      same(found?.name, 'Laptop', 'the name no update named')
      same((await adapter.passkeys.listForAccount('a1')).length, 1, "a1's passkeys")
      same(await adapter.passkeys.update('k2', { counter: 1 }), false, 'an update of an unknown passkey')
      same(await adapter.passkeys.find('k2'), undefined, 'a passkey an update would have made')
    }
  },
  {
    // FR-I8: the authenticator picks the credential id, so a second registration of one must never take it from its account.
    name: 'a passkey is created once per credential id, atomically',
    needs: 'passkeys',
    run: async adapter => {
      same(winners(await parallel(8, index => adapter.passkeys.create(passkey('cred-1', `a${index}`)))), 1, 'creates that won')
      const owner = (await adapter.passkeys.find('cred-1'))?.accountId as string
      same(await adapter.passkeys.create(passkey('cred-1', 'someone-else')), false, 'a second create of the same credential id')
      same((await adapter.passkeys.find('cred-1'))?.accountId, owner, 'the owner after a refused create')
      same(await adapter.passkeys.listForAccount('someone-else'), [], 'the refused account’s passkeys')
    }
  },
  {
    name: 'a passkey round-trips, lists by account and is removed',
    needs: 'passkeys',
    run: async adapter => {
      same(await adapter.passkeys.find('nope'), undefined, 'an unknown credential id')
      await adapter.passkeys.create(passkey('cred-1', 'a1'))
      await adapter.passkeys.create(passkey('cred/2+x', 'a1'))
      await adapter.passkeys.create(passkey('cred-3', 'a2'))
      same(await adapter.passkeys.find('cred-1'), passkey('cred-1', 'a1'), 'the passkey, without a last use')
      same((await adapter.passkeys.listForAccount('a1')).map(found => found.credentialId).sort(), ['cred-1', 'cred/2+x'], 'a1’s passkeys')
      const used = { counter: 4_294_967_295, name: 'Work laptop', lastUsedAt: 5_000 }
      await adapter.passkeys.update('cred-1', used)
      same(await adapter.passkeys.find('cred-1'), { ...passkey('cred-1', 'a1'), ...used }, 'the passkey after an update')
      await adapter.passkeys.destroy('cred/2+x')
      same(await adapter.passkeys.find('cred/2+x'), undefined, 'a destroyed passkey')
      same(
        (await adapter.passkeys.listForAccount('a1')).map(found => found.credentialId),
        ['cred-1'],
        'a1’s passkeys left'
      )
      same(
        (await adapter.passkeys.listForAccount('a2')).map(found => found.credentialId),
        ['cred-3'],
        'a2’s passkeys'
      )
    }
  }
]
