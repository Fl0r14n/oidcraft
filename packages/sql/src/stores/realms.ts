import type { Realm, RealmStore } from '@oidcraft/adapter'
import { changedColumns, type ColumnsOf } from '../columns'
import type { Database } from '../database'
import { json, parse } from '../encoding'
import type { Read, RealmRow } from '../rows'

const toRow = (realm: Realm): RealmRow => ({
  id: realm.id,
  display_name: realm.displayName ?? null,
  enabled: realm.enabled ? 1 : 0,
  settings: json(realm.settings),
  created_at: realm.createdAt,
  updated_at: realm.updatedAt
})

const toRealm = (row: Read<RealmRow>): Realm => ({
  id: row.id,
  ...(row.display_name && { displayName: row.display_name }),
  enabled: Boolean(Number(row.enabled)),
  settings: parse<Record<string, unknown>>(row.settings),
  createdAt: Number(row.created_at),
  updatedAt: Number(row.updated_at)
})

const BLANK: Realm = { id: '', enabled: false, settings: {}, createdAt: 0, updatedAt: 0 }

const COLUMNS: ColumnsOf<Realm, RealmRow> = {
  displayName: ['display_name'],
  enabled: ['enabled'],
  settings: ['settings'],
  createdAt: ['created_at'],
  updatedAt: ['updated_at']
}

export const createRealmStore = (db: Database): RealmStore => ({
  async find(id) {
    const row = await db.one('oidc_realms', { id })
    return row && toRealm(row)
  },

  list: async () => (await db.many('oidc_realms', {})).map(toRealm),

  create: realm => db.insertIfAbsent('oidc_realms', toRow(realm)),

  update: (id, changes) => db.update('oidc_realms', { id }, changedColumns(toRow, BLANK, COLUMNS, changes)),

  destroy: id => db.destroy('oidc_realms', { id })
})
