/// <reference types="bun" />
import { dirname, join } from 'node:path'
import type { BunPlugin } from 'bun'

const INSTANCE = /[\\/]@vuetify[\\/]v0[\\/]dist[\\/]utilities[\\/]instance\.mjs$/
const GLOBALS = /[\\/]@vuetify[\\/]v0[\\/]dist[\\/]constants[\\/]globals\.mjs$/
const CHILD = /[\\/]@vuetify[\\/]v0[\\/]dist[\\/]components[\\/]\w+[\\/]\w+(?:HiddenInput|Announcer)\.mjs$/

const HELPERS_IMPORT = 'import { isArray, isNull, isNullOrUndefined } from "./helpers.mjs";'

const HELPERS = [
  'const isArray = Array.isArray;',
  'const isNull = value => value === null;',
  'const isNullOrUndefined = value => value === null || value === undefined;'
].join('\n')

const LOGGER_FLAG = 'process.env.VITE_LOGGER_ENABLED'

const CONTEXT_IMPORT = /^import \{ (?:\w+ as )?(\w+) \} from "\.\/(\w+\.mjs)";$/m

const changed = (path: string) => new Error(`@vuetify/v0 changed ${path}: check whether the oidcraft-vuetify-v0 patch is still needed`)

const replaced = (path: string, source: string, from: string, to: string) => {
  if (!source.includes(from)) throw changed(path)
  return source.replaceAll(from, to)
}

// v0 keys a context by a string built at the call, so a second `createContext` with the same options reaches the same one.
const withOwnContext = async (path: string, source: string) => {
  const [statement, use, parent] = source.match(CONTEXT_IMPORT) ?? []
  if (!statement || !use || !parent) throw changed(path)
  const root = await Bun.file(join(dirname(path), parent)).text()
  const options = root.match(new RegExp(`^const \\[${use}, \\w+\\] = .*createContext\\((.*)\\);$`, 'm'))?.[1]
  if (options === undefined) throw changed(path)
  return source.replace(
    statement,
    `import { createContext } from "../../composables/createContext/index.mjs";\nconst [${use}] = createContext(${options});`
  )
}

/** `@vuetify/v0` as only Vite bundles it: Bun hands a cyclic import still evaluating over as `null`, and replaces no `process.env.VITE_*` (ARCHITECTURE.md §8.1). */
export const patched = async (path: string) => {
  const source = await Bun.file(path).text()
  if (INSTANCE.test(path)) return replaced(path, source, HELPERS_IMPORT, HELPERS)
  if (GLOBALS.test(path)) return replaced(path, source, LOGGER_FLAG, 'undefined')
  return CHILD.test(path) ? withOwnContext(path, source) : source
}

export const vuetifyV0 = {
  name: 'oidcraft-vuetify-v0',
  setup(build) {
    for (const filter of [INSTANCE, GLOBALS, CHILD]) {
      build.onLoad({ filter }, async ({ path }) => ({ contents: await patched(path), loader: 'js' }))
    }
  }
} satisfies BunPlugin

export default vuetifyV0
