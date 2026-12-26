import { parallel, same, winners } from './assert'
import type { Check } from './check'

export const replayChecks: Check[] = [
  {
    // NFR-S5: the guard is what makes a jti or a DPoP proof one-shot.
    name: 'the replay guard admits a value once',
    run: async adapter => {
      same(await adapter.replay.claim('jti', 'abc', 60), true, 'the first claim')
      same(await adapter.replay.claim('jti', 'abc', 60), false, 'a second claim of the same value')
      same(await adapter.replay.claim('dpop', 'abc', 60), true, 'the same value in another namespace')
    }
  },
  {
    name: 'of parallel claims, exactly one wins',
    run: async adapter => {
      same(winners(await parallel(8, () => adapter.replay.claim('jti', 'race', 60))), 1, 'claims that won')
    }
  },
  {
    name: 'a lapsed claim can be made again',
    run: async adapter => {
      same(await adapter.replay.claim('jti', 'short', 0), true, 'a claim that lapses at once')
      same(await adapter.replay.claim('jti', 'short', 60), true, 'the same claim after it lapsed')
    }
  }
]
