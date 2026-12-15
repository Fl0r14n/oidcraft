/// <reference types="bun" />
import { expect, test } from 'bun:test'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { patched } from './bun-plugin'

const dist = dirname(fileURLToPath(import.meta.resolve('@vuetify/v0')))
const files = await Array.fromAsync(new Bun.Glob('**/*.mjs').scan({ cwd: dist, absolute: true }))
const transpiler = new Bun.Transpiler({ loader: 'js' })

const importsOf = (path: string, source: string) =>
  transpiler
    .scanImports(source)
    .filter(({ kind, path: specifier }) => kind === 'import-statement' && specifier.startsWith('.'))
    .map(({ path: specifier }) => join(dirname(path), specifier))

const cyclic = async (read: (path: string) => Promise<string>) => {
  const left = new Map(await Promise.all(files.map(async path => [path, importsOf(path, await read(path))] as const)))
  for (let size = 0; size !== left.size; ) {
    size = left.size
    for (const [path, imports] of left) if (!imports.some(target => left.has(target))) left.delete(path)
  }
  return left
}

test('@vuetify/v0 still imports in cycles, so the plugin is still needed', async () => {
  expect((await cyclic(path => Bun.file(path).text())).size).toBeGreaterThan(0)
})

test('no import cycle is left in @vuetify/v0 for the dev bundler to hand over as null', async () => {
  const left = await cyclic(patched)
  expect([...left.keys()].map(path => path.slice(dist.length + 1))).toEqual([])
})
