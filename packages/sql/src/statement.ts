import type { Table } from './rows'

/** A slot in a statement: a bound value, or a table, which each ORM names with the schema or database it was given (G-6). */
export type Slot = { value: unknown } | { table: Table }

/** Text around slots, as a tagged template holds it, so each ORM binds values with its own placeholders. */
export type Statement = { strings: readonly string[]; slots: Slot[] }

/** What a column must hold: that value exactly, or one of these. */
export type Condition = string | number | { absent: true } | { gt: number | string } | { lte: number } | { absentOrGt: number }

/** A statement as it is written, a slot for each value and table. */
export class Builder {
  readonly strings: string[] = ['']
  readonly slots: Slot[] = []
  readonly quote: (name: string) => string

  constructor(quote: (name: string) => string) {
    this.quote = quote
  }

  text(text: string) {
    this.strings[this.strings.length - 1] += text
    return this
  }

  slot(slot: Slot) {
    this.slots.push(slot)
    this.strings.push('')
    return this
  }

  value(value: unknown) {
    return this.slot({ value })
  }

  table(table: Table) {
    return this.slot({ table })
  }

  column(name: string) {
    return this.text(this.quote(name))
  }

  list(names: string[]) {
    return this.text(names.map(this.quote).join(', '))
  }

  values(values: unknown[]) {
    values.forEach((value, index) => {
      if (index) this.text(', ')
      this.value(value)
    })
    return this
  }

  assignments(set: Record<string, unknown>) {
    Object.entries(set).forEach(([name, value], index) => {
      if (index) this.text(', ')
      this.column(name).text(' = ').value(value)
    })
    return this
  }

  where(where: Record<string, Condition | null | undefined>) {
    const conditions = Object.entries(where)
    if (!conditions.length) return this
    this.text(' where ')
    conditions.forEach(([name, condition], index) => {
      // FR-A6: a missing value must never become a condition that matches every row, or none, as a lookup or a delete.
      if (condition === undefined || condition === null) throw new TypeError(`the ${name} to look up by is ${condition}`)
      if (index) this.text(' and ')
      if (typeof condition !== 'object') this.column(name).text(' = ').value(condition)
      else if ('absent' in condition) this.column(name).text(' is null')
      else if ('gt' in condition) this.column(name).text(' > ').value(condition.gt)
      else if ('lte' in condition) this.column(name).text(' <= ').value(condition.lte)
      else this.text('(').column(name).text(' is null or ').column(name).text(' > ').value(condition.absentOrGt).text(')')
    })
    return this
  }

  build(): Statement {
    return { strings: this.strings, slots: this.slots }
  }
}
