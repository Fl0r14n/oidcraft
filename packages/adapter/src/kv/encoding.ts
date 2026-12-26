import type { EpochMillis } from '../types'

const INSTANTS = new Set(['createdAt', 'updatedAt', 'expiresAt', 'authTime', 'lastUsedAt', 'confirmedAt', 'consumedAt', 'lockedUntil'])
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/

// NFR-D6: a record 0.3 wrote holds each instant as the ISO string `Date` serialized to; read as one, it is milliseconds.
const instant = (key: string, value: unknown) =>
  typeof value === 'string' && INSTANTS.has(key) && ISO_INSTANT.test(value) ? Date.parse(value) : value

export const encode = (record: unknown) => JSON.stringify(record)

export const decode = <T>(raw: string) => JSON.parse(raw, instant) as T

/** An id may hold a slash — a client id is a URL — and a slash is what ends a prefix. */
export const part = (id: string) => encodeURIComponent(id)

export const secondsUntil = (expiresAt: EpochMillis) => Math.max(1, Math.ceil((expiresAt - Date.now()) / 1000))

export const present = <T>(values: (T | undefined)[]) => values.filter((value): value is T => value !== undefined)
