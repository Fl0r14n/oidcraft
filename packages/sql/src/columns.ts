/** The columns each field is kept in; a field left out identifies the record, and no `update` writes it. */
export type ColumnsOf<T, R> = Partial<Record<keyof T, (keyof R)[]>>

/** The columns `changes` sets, encoded by the full record's own mapper, which `blank` completes; `undefined` clears a field. */
export const changedColumns = <T extends object, R>(
  toRow: (record: T) => R,
  blank: T,
  columns: ColumnsOf<T, R>,
  changes: { [Field in keyof T]?: T[Field] | undefined }
) => {
  const row = toRow({ ...blank, ...changes } as T)
  const set: Partial<R> = {}
  for (const field of Object.keys(changes) as (keyof T)[]) for (const column of columns[field] ?? []) set[column] = row[column]
  return set
}
