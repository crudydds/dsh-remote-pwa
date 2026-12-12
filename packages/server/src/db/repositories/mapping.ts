/**
 * Driver-value -> row-shape mapping helpers shared by the repositories.
 */

import { readBytes, readDate, readId } from '../queryable.js'

/** Map a `timestamptz` column to an ISO-8601 string. */
export function mapTimestamp(value: unknown): string {
  const date = readDate(value)
  return date ? date.toISOString() : new Date(0).toISOString()
}

/** Map a nullable `timestamptz` column to an ISO-8601 string or `null`. */
export function mapNullableTimestamp(value: unknown): string | null {
  const date = readDate(value)
  return date ? date.toISOString() : null
}

/** Map a `uuid` column to a string. */
export function mapId(value: unknown): string {
  return readId(value) ?? ''
}

/** Map a nullable `uuid` column to a string or `null`. */
export function mapNullableId(value: unknown): string | null {
  return readId(value)
}

/** Map a `bytea` column to a `Uint8Array`. */
export function mapBytes(value: unknown): Uint8Array {
  return readBytes(value) ?? new Uint8Array()
}

/** Map a `text[]` column to a string array. */
export function mapTextArray(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter((item): item is string => typeof item === 'string')
  if (typeof value === 'string') {
    // Postgres array literal: `{a,b}`
    const trimmed = value.replace(/^\{|\}$/g, '')
    if (trimmed === '') return []
    return trimmed.split(',').map((item) => item.replace(/^"|"$/g, ''))
  }
  return []
}

/** Map a `bigint` column to a number. */
export function mapBigInt(value: unknown): number {
  if (typeof value === 'number') return value
  if (typeof value === 'bigint') return Number(value)
  if (typeof value === 'string') return Number(value)
  return 0
}

/** Map a `jsonb` column to a parsed value (string columns are parsed as JSON). */
export function mapJson<T = unknown>(value: unknown): T | null {
  if (value === null || value === undefined) return null
  if (typeof value === 'string') {
    try {
      return JSON.parse(value) as T
    } catch {
      return null
    }
  }
  return value as T
}
