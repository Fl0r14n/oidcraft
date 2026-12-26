import type { RealmStore } from '../adapter'
import type { Realm } from '../types'
import type { Access } from './access'
import { part } from './encoding'

const realmKey = (id: string) => `realm/${id}`
const realmLock = (id: string) => `realm-lock/${part(id)}`

export const createRealmStore = ({ records, locked }: Access): RealmStore => {
  const find = (id: string) => records.find<Realm>(realmKey(id))

  return {
    find,

    list: () => records.list<Realm>('realm/'),

    create: realm => records.create(realmKey(realm.id), realm),

    update: (id, changes) =>
      locked(realmLock(id), async () => {
        const realm = await find(id)
        if (!realm) return false
        await records.upsert(realmKey(id), { ...realm, ...changes, id })
        return true
      }),

    destroy: id => locked(realmLock(id), () => records.destroy(realmKey(id)))
  }
}
