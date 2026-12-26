import type { EpochMillis } from '@oidcraft/adapter'
import type { Read, Table, Tables } from './rows'
import { Builder, type Condition, type Statement } from './statement'

/** One dialect per server family; MySQL and MariaDB are one (FR-A4). */
export type Dialect = 'sqlite' | 'postgres' | 'mysql'

/** `affected` is the driver's count of rows a write touched; it is read only on MySQL, which has no `RETURNING`. */
export type Executed = { rows: Record<string, unknown>[]; affected: number }

/** All an ORM supplies: a statement run as its driver runs one. */
export type Execute = (statement: Statement) => Promise<Executed>

type Column<T extends Table> = keyof Tables[T] & string

type Where<T extends Table> = { [C in Column<T>]?: Condition }

type Row<T extends Table> = Read<Tables[T]>

/** ER_DUP_ENTRY, the same on MySQL and MariaDB, however deep an ORM wraps the driver's error. */
const duplicateKey = (error: unknown): boolean =>
  typeof error === 'object' &&
  error !== null &&
  ((error as { errno?: unknown }).errno === 1062 ||
    duplicateKey((error as { cause?: unknown }).cause) ||
    duplicateKey((error as { driverError?: unknown }).driverError))

const firstOf = (columns: object) => Object.keys(columns)[0] as string

export const live = () => ({ gt: Date.now() })

/** The statements every store is made of, each written once for all three dialects. */
export const createDatabase = (dialect: Dialect, execute: Execute) => {
  const mysql = dialect === 'mysql'
  const statement = () => new Builder(name => (mysql ? `\`${name}\`` : `"${name}"`))

  /** The first matching row, as the driver reads it back. */
  const one = async <T extends Table>(table: T, where: Where<T>) => {
    const { rows } = await execute(statement().text('select * from ').table(table).where(where).text(' limit 1').build())
    return rows[0] as Row<T> | undefined
  }

  const many = async <T extends Table>(table: T, where: Where<T>, order?: { by: Column<T>; limit?: number | undefined }) => {
    const query = statement().text('select * from ').table(table).where(where)
    if (order) query.text(' order by ').column(order.by)
    if (order?.limit !== undefined) query.text(' limit ').value(order.limit)
    return (await execute(query.build())).rows as Row<T>[]
  }

  /** What a write touched: `RETURNING` where there is one, the driver's count on MySQL. */
  const count = async (query: Builder, column: string) => {
    if (!mysql) query.text(' returning ').column(column)
    const { rows, affected } = await execute(query.build())
    return mysql ? affected : rows.length
  }

  const insert = <T extends Table>(table: T, row: Tables[T]) =>
    statement().text('insert into ').table(table).text(' (').list(Object.keys(row)).text(') values (').values(Object.values(row)).text(')')

  /** Atomic: true for exactly one of racing writers, false on a clash on any unique key (FR-A3). */
  const insertIfAbsent = async <T extends Table>(table: T, row: Tables[T]) => {
    if (!mysql) return (await count(insert(table, row).text(' on conflict do nothing'), firstOf(row))) === 1
    try {
      await execute(insert(table, row).build())
      return true
    } catch (error) {
      if (duplicateKey(error)) return false
      throw error
    }
  }

  /** On MySQL a clash on any unique key updates, so only a table whose one unique key is `conflict` may use this. */
  const upsert = async <T extends Table>(table: T, row: Tables[T], conflict: Column<T>[], set: Partial<Tables[T]>) => {
    const query = insert(table, row)
    if (mysql) query.text(' on duplicate key update ')
    else query.text(' on conflict (').list(conflict).text(') do update set ')
    await execute(query.assignments(set).build())
  }

  const write = <T extends Table>(table: T, where: Where<T>, set: Partial<Tables[T]>) =>
    count(statement().text('update ').table(table).text(' set ').assignments(set).where(where), firstOf(where))

  /**
   * Whether this write is the one that found the row as `where` says. On MySQL a connection may count a matched row whose values
   * did not change (CLIENT_FOUND_ROWS, mysql2's default) or may not, so no caller swaps in values it has not checked differ.
   */
  const swap = async <T extends Table>(table: T, where: Where<T>, set: Partial<Tables[T]>) => (await write(table, where, set)) === 1

  /** Whether the record exists, the given columns written: on MySQL an update that changes nothing may count no row. */
  const update = async <T extends Table>(table: T, where: Where<T>, set: Partial<Tables[T]>) => {
    const changes = Object.keys(set).length > 0
    if (changes && (await write(table, where, set))) return true
    return (mysql || !changes) && Boolean(await one(table, where))
  }

  const destroy = async <T extends Table>(table: T, where: Where<T>) => {
    await execute(statement().text('delete from ').table(table).where(where).build())
  }

  /** One bounded statement, expired still at the delete: a row rewritten since the select is live again (NFR-P3). */
  const prune = async <T extends 'oidc_artifacts' | 'oidc_sessions' | 'oidc_replay'>(
    table: T,
    key: [Column<T>, ...Column<T>[]],
    before: EpochMillis,
    limit: number
  ) => {
    const expired = { expires_at: { lte: before } } as Where<T>
    const query = statement().text('delete from ').table(table)
    // MySQL refuses a `LIMIT` in an `IN` subquery on the table being deleted from, and has `DELETE … LIMIT` instead.
    if (mysql) return count(query.where(expired).text(' order by ').column('expires_at').text(' limit ').value(limit), key[0])
    query.text(' where (').list(key).text(') in (select ').list(key).text(' from ').table(table).where(expired).text(' limit ').value(limit)
    query.text(') and ').column('expires_at').text(' <= ').value(before)
    return count(query, key[0])
  }

  return { mysql, one, many, count, insert, insertIfAbsent, upsert, update, swap, destroy, prune }
}

export type Database = ReturnType<typeof createDatabase>
