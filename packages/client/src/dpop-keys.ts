import type { Created, DpopKeys } from '@oidcraft/core'

// IndexedDB, because `localStorage` holds only text: a key kept there would have to be extractable (FR-L9).
const DATABASE = 'oidcraft'
const STORE = 'dpop-keys'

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

const within = async <T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>) => {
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

export const createDpopKey = async (record: DpopKeyRecord) => {
  await within('readwrite', store => store.add(record))
}

export const findDpopKey = async (jkt: string) => ((await within('readonly', store => store.get(jkt))) as DpopKeyRecord | undefined)?.keys

export const listDpopKeys = (storageKey: string): Promise<DpopKeyRecord[]> =>
  within('readonly', store => store.index('storageKey').getAll(storageKey))

export const destroyDpopKey = async (jkt: string) => {
  await within('readwrite', store => store.delete(jkt))
}
