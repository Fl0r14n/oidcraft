import type { ReplayGuard } from '../adapter'
import type { Access } from './access'

export const createReplayGuard = ({ pointers }: Access): ReplayGuard => ({
  claim: (namespace, value, ttl) => pointers.create(`replay/${namespace}/${value}`, '1', ttl)
})
