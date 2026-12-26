import type { Client } from '@oidcraft/adapter'
import { holds, isInstant, same } from './assert'
import type { Check } from './check'
import { client } from './samples'

export const clientChecks: Check[] = [
  {
    name: 'a client round-trips',
    run: async adapter => {
      await adapter.clients.upsert?.(client('c1'))
      const found = await adapter.clients.find('c1')
      same(found?.clientId, 'c1', 'clientId')
      same(found?.redirectUris, ['https://rp.example.com/c1'], 'redirectUris')
      isInstant(found?.createdAt, 'createdAt')
    }
  },
  {
    name: 'destroying a client removes it',
    run: async adapter => {
      await adapter.clients.upsert?.(client('c1'))
      await adapter.clients.destroy?.('c1')
      same(await adapter.clients.find('c1'), undefined, 'a destroyed client')
    }
  },
  {
    name: 'clients list in pages, when the store lists at all',
    run: async adapter => {
      if (!adapter.clients.list || !adapter.clients.upsert) return
      for (const id of ['page-b', 'page-a', 'page-c']) await adapter.clients.upsert(client(id))
      const mine = (clients: Client[]) => clients.map(found => found.clientId).filter(id => id.startsWith('page-'))
      same(mine((await adapter.clients.list()).clients).sort(), ['page-a', 'page-b', 'page-c'], 'every client without a limit')

      const seen: string[] = []
      let cursor: string | undefined
      for (let page = 0; page < 10; page++) {
        const listed = await adapter.clients.list(cursor, 2)
        holds(listed.clients.length <= 2, 'a page held more clients than its limit')
        seen.push(...listed.clients.map(found => found.clientId))
        cursor = listed.cursor
        if (cursor === undefined) break
      }
      same(cursor, undefined, 'the last page carries no cursor')
      same(
        seen.filter(id => id.startsWith('page-')),
        ['page-a', 'page-b', 'page-c'],
        'each client once, in client id order'
      )
      same(new Set(seen).size, seen.length, 'no client listed twice')
    }
  }
]
