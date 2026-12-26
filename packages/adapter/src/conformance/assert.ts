export class ConformanceError extends Error {
  override name = 'ConformanceError'
}

const comparable = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(comparable)
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([, field]) => field !== undefined)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, field]) => [key, comparable(field)])
    )
  }
  return value
}

const show = (value: unknown) => (value === undefined ? 'undefined' : JSON.stringify(comparable(value)))

export const same = (actual: unknown, expected: unknown, what: string) => {
  if (show(actual) !== show(expected)) throw new ConformanceError(`${what}: expected ${show(expected)}, got ${show(actual)}`)
}

export const holds = (condition: boolean, what: string) => {
  if (!condition) throw new ConformanceError(what)
}

export const isInstant = (value: unknown, what: string) => holds(Number.isSafeInteger(value), `${what} is not epoch milliseconds`)

export const parallel = <T>(count: number, task: (index: number) => Promise<T>) =>
  Promise.all(Array.from({ length: count }, (_, index) => task(index)))

export const winners = (results: unknown[]) => results.filter(Boolean).length
