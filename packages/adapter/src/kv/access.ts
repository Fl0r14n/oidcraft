import type { Seconds } from '../types'
import { decode, encode } from './encoding'
import type { KvStore } from './store'

/** How many entries of one index are read or removed at a time (NFR-P1). */
const AT_ONCE = 100

const LOCK_TTL: Seconds = 5
const LOCK_RETRY_MS = 25
const LOCK_WAITS = (LOCK_TTL * 1000) / LOCK_RETRY_MS + 1

/** What the stores share over one `KvStore`: records as JSON, pointers as the bare text an index entry holds, and a lock. */
export const createAccess = (kv: KvStore) => {
  const entry = (key: string, value: string, ttl?: Seconds) => ({ key, value, ...(ttl !== undefined && { ttl }) })

  const records = {
    async find<T>(key: string) {
      const found = await kv.find(key)
      return found && decode<T>(found.value)
    },
    list: <T>(prefix: string) => Array.fromAsync(kv.scan(prefix), ({ value }) => decode<T>(value)),
    upsert: (key: string, record: unknown, ttl?: Seconds) => kv.upsert(entry(key, encode(record), ttl)),
    create: (key: string, record: unknown, ttl?: Seconds) => kv.create(entry(key, encode(record), ttl)),
    destroy: (key: string) => kv.destroy(key)
  }

  const pointers = {
    find: async (key: string) => (await kv.find(key))?.value,
    /** Each entry under a prefix, with `rest` what its key adds to it. */
    async *scan(prefix: string) {
      for await (const { key, value } of kv.scan(prefix)) yield { key, value, rest: key.slice(prefix.length) }
    },
    /** `run` for each entry under a prefix, many at a time: an index may hold thousands, and one by one each is a round trip. */
    async forEach(prefix: string, run: (entry: { key: string; rest: string }) => Promise<unknown>) {
      const entries = await Array.fromAsync(kv.scan(prefix), ({ key }) => ({ key, rest: key.slice(prefix.length) }))
      for (let from = 0; from < entries.length; from += AT_ONCE) await Promise.all(entries.slice(from, from + AT_ONCE).map(run))
    },
    values: (prefix: string) => Array.fromAsync(kv.scan(prefix), ({ value }) => value),
    /** The ids an index is made of, each the escaped end of its key. */
    ids: (prefix: string) => Array.fromAsync(kv.scan(prefix), ({ key }) => decodeURIComponent(key.slice(prefix.length))),
    upsert: (key: string, value = '', ttl?: Seconds) => kv.upsert(entry(key, value, ttl)),
    create: (key: string, value: string, ttl?: Seconds) => kv.create(entry(key, value, ttl)),
    destroy: (key: string) => kv.destroy(key),
    destroyIf: (key: string, value: string) => kv.destroyIf(key, value)
  }

  /** A store with no compare-and-swap serializes writers to one record by an atomic create, released when done. */
  const locked = async <T>(lock: string, run: () => Promise<T>) => {
    const owner = crypto.randomUUID()
    for (let wait = 0; wait < LOCK_WAITS; wait++) {
      if (await pointers.create(lock, owner, LOCK_TTL)) {
        try {
          return await run()
        } finally {
          // Past LOCK_TTL the lock may be the next writer's, so only this one's own is released.
          await pointers.destroyIf(lock, owner)
        }
      }
      await new Promise(resolve => setTimeout(resolve, LOCK_RETRY_MS))
    }
    throw new Error(`${lock} stayed locked`)
  }

  return { records, pointers, locked }
}

export type Access = ReturnType<typeof createAccess>
