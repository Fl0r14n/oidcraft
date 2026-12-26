import { parallel, same, winners } from './assert'
import type { Check } from './check'
import { credential } from './samples'

export const credentialChecks: Check[] = [
  {
    // A7: two writers changing different fields of one credential both land, as two upserts of what each read would not.
    name: 'credential updates write only their fields, concurrently, and never create one',
    needs: 'credentials',
    run: async adapter => {
      await adapter.credentials.create(credential('a1', 'ada'))
      const lock = { expiresAt: 9_000_000_000_000 }
      const answers = await Promise.all([
        adapter.credentials.update('a1', { lock }),
        adapter.credentials.update('a1', { claims: { name: 'Ada Lovelace' } }),
        adapter.credentials.update('a1', { recoveryCodes: ['h1'] })
      ])
      same(answers, [true, true, true], 'the updates')
      const found = await adapter.credentials.find('a1')
      same(found?.lock, lock, 'lock')
      same(found?.claims, { name: 'Ada Lovelace' }, 'claims')
      same(found?.recoveryCodes, ['h1'], 'recoveryCodes')
      same(found?.passwordHash, '$argon2id$stub', 'the password hash no update named')
      same(found?.username, 'ada', 'the username')
      same(await adapter.credentials.update('a2', { failedAttempts: 1 }), false, 'an update of an unknown account')
      same(await adapter.credentials.find('a2'), undefined, 'a credential an update would have made')
    }
  },
  {
    // FR-I7: a username belongs to one account, even when two sign-ups race for it.
    name: 'a credential is created once per account and per username, atomically',
    needs: 'credentials',
    run: async adapter => {
      same(winners(await parallel(8, index => adapter.credentials.create(credential(`a${index}`, 'ada')))), 1, 'creates that won')
      const winner = (await adapter.credentials.findByUsername('ada'))?.accountId as string
      same(await adapter.credentials.create(credential(winner, 'grace')), false, 'a second credential for the same account')
      same(await adapter.credentials.findByUsername('grace'), undefined, 'the refused username')
    }
  },
  {
    // FR-I7: a username moves with its account, and one another account holds is refused, never written over.
    name: 'an update moves a username, and never takes one another account holds',
    needs: 'credentials',
    run: async adapter => {
      await adapter.credentials.create(credential('a1', 'ada'))
      await adapter.credentials.create(credential('a2', 'grace'))
      const refused = await adapter.credentials.update('a2', { username: 'ada', passwordHash: '$argon2id$taken' }).then(
        () => false,
        () => true
      )
      same(refused, true, 'the update refused')
      same(await adapter.credentials.findByUsername('ada'), credential('a1', 'ada'), 'ada, untouched')
      same(await adapter.credentials.find('a2'), credential('a2', 'grace'), 'a2, untouched')

      same(await adapter.credentials.update('a2', { username: 'hopper' }), true, 'the update to a free username')
      same((await adapter.credentials.findByUsername('hopper'))?.accountId, 'a2', 'the account by its new username')
      same(await adapter.credentials.findByUsername('grace'), undefined, 'the account by its old username')
      same(await adapter.credentials.create(credential('a3', 'grace')), true, 'a sign-up under the freed username')
    }
  },
  {
    name: 'a credential round-trips, by account and by username',
    needs: 'credentials',
    run: async adapter => {
      same(await adapter.credentials.create(credential('a1', 'ada')), true, 'the first create')
      const totp = { secret: 'v1.iv.ct', confirmedAt: 3_000 }
      const stored = { ...credential('a1', 'ada'), totp, recoveryCodes: ['h1', 'h2'], failedAttempts: 2, lock: { expiresAt: 4_000 } }
      const { accountId: _, username: __, ...fields } = stored
      same(await adapter.credentials.update('a1', fields), true, 'the update')
      same(await adapter.credentials.findByUsername('ada'), stored, 'the credential by username')
      same((await adapter.credentials.find('a1'))?.username, 'ada', 'the credential by account')
      await adapter.credentials.destroy('a1')
      same(await adapter.credentials.find('a1'), undefined, 'a destroyed credential by account')
      same(await adapter.credentials.findByUsername('ada'), undefined, 'a destroyed credential by username')
      same(await adapter.credentials.create(credential('a2', 'ada')), true, 'reusing a freed username')
    }
  },
  {
    // FR-I8: an account that signs in with passkeys alone has no password, and must not come back with one.
    name: 'a credential without a password round-trips, and gains one',
    needs: 'credentials',
    run: async adapter => {
      const { passwordHash: _, ...passwordless } = { ...credential('a1', 'ada'), recoveryCodes: ['h1'] }
      same(await adapter.credentials.create(passwordless), true, 'the create')
      same(await adapter.credentials.findByUsername('ada'), passwordless, 'read back without a password')
      await adapter.credentials.update('a1', { passwordHash: '$argon2id$set' })
      same((await adapter.credentials.find('a1'))?.passwordHash, '$argon2id$set', 'the password set later')
    }
  }
]
