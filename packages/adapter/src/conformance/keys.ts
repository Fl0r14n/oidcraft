import { holds } from './assert'
import type { Check } from './check'

export const keyChecks: Check[] = [
  {
    name: 'keys are available and carry an algorithm',
    run: async adapter => {
      const keys = await adapter.keys.list()
      holds(keys.length > 0, 'keys.list() returned no keys')
      holds(Boolean(keys[0]?.alg), 'the active key has no alg')
      holds(Boolean(keys[0]?.kid), 'the active key has no kid')
    }
  }
]
