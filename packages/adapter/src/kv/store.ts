import type { Seconds } from '../types'

export type KvEntry = { key: string; value: string; ttl?: Seconds }

/** The minimum a new backend has to implement; `fromKv` builds a full `Adapter` over it. */
export type KvStore = {
  find(key: string): Promise<KvEntry | undefined>
  /** Every live entry under a prefix; it must cost what it matches, not the store's size, as requests use it (NFR-P1). */
  scan(prefix: string): AsyncIterable<KvEntry>
  upsert(entry: KvEntry): Promise<void>
  /**
   * Writes only when the key holds no live entry, atomically, and resolves whether it wrote. Single use rests on it,
   * so an eventually consistent store cannot back a provider (FR-A3).
   */
  create(entry: KvEntry): Promise<boolean>
  destroy(key: string): Promise<void>
  /** Deletes the entry only while it holds this value, atomically, and resolves whether it deleted: a lock's release rests on it. */
  destroyIf(key: string, value: string): Promise<boolean>
}
