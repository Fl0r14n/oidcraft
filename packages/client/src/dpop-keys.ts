import type { Created, DpopKeys } from '@oidcraft/core'
import { answeredWithin, ELAPSED } from './patience'

// IndexedDB, because `localStorage` holds only text: a key kept there would have to be extractable (FR-L9).
const DATABASE = 'oidcraft'
const STORE = 'dpop-keys'

// FR-L5: a refresh reads its key under the lock every tab waits on, and a request IndexedDB never answers must not hold it.
const PATIENCE = 5_000

/** A key as this origin keeps it, with the storage key of the session it was made for. */
export type DpopKeyRecord = Created & { jkt: string; storageKey: string; keys: DpopKeys }

const settled = <T>(request: IDBRequest<T>) =>
  new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })

const open = () => {
  const request = indexedDB.open(DATABASE, 1)
  request.onupgradeneeded = () => {
    request.result.createObjectStore(STORE, { keyPath: 'jkt' }).createIndex('storageKey', 'storageKey')
  }
  return settled(request)
}

const transact = async <T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>) => {
  const database = await open()
  try {
    const transaction = database.transaction(STORE, mode)
    const committed = new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve()
      transaction.onabort = () => reject(transaction.error)
    })
    const [result] = await Promise.all([settled(run(transaction.objectStore(STORE))), committed])
    return result
  } finally {
    database.close()
  }
}

const within = async <T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>) => {
  const answer = await answeredWithin(PATIENCE, transact(mode, run))
  if (answer === ELAPSED) throw new Error('IndexedDB did not answer')
  return answer as T
}

/** Every call rejects when the browser's storage fails, which says nothing about whether a key is there. */
export const dpopKeys = {
  find: (jkt: string) => within<DpopKeyRecord | undefined>('readonly', store => store.get(jkt)),
  listByStorageKey: (storageKey: string) => within<DpopKeyRecord[]>('readonly', store => store.index('storageKey').getAll(storageKey)),
  upsert: async (record: DpopKeyRecord) => {
    await within('readwrite', store => store.put(record))
  },
  destroy: async (jkt: string) => {
    await within('readwrite', store => store.delete(jkt))
  }
}
