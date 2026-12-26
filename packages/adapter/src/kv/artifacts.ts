import type { ArtifactKey, ArtifactStore } from '../adapter'
import type { Artifact, ArtifactKind } from '../types'
import type { Access } from './access'
import { part, secondsUntil } from './encoding'

const artifactKey = (kind: string, id: string) => `artifact/${kind}/${id}`

// Kept apart from the artifact so an upsert cannot overwrite it (FR-T3, NFR-S4).
const consumedKey = (kind: string, id: string) => `consumed/${kind}/${id}`

// NFR-D6: the prefixes live entries are indexed under already.
const INDEXES: Record<ArtifactKey, (id: string) => string> = {
  grantId: id => `grant-index/${id}/`,
  familyId: id => `family-index/${id}/`,
  clientId: id => `client-artifact/${part(id)}/`,
  accountId: id => `account-artifact/${part(id)}/`
}

const indexesOf = (artifact: Artifact) =>
  (Object.keys(INDEXES) as ArtifactKey[]).flatMap(key => {
    const id = artifact[key]
    return id ? [`${INDEXES[key](id)}${artifact.kind}/${artifact.id}`] : []
  })

export const createArtifactStore = ({ records, pointers }: Access): ArtifactStore => {
  // FR-T5: an expiry the store missed must still not be served.
  const findLive = async (kind: ArtifactKind, id: string) => {
    const artifact = await records.find<Artifact>(artifactKey(kind, id))
    return artifact && artifact.expiresAt > Date.now() ? artifact : undefined
  }

  const consumedAt = async (kind: ArtifactKind, id: string) => {
    const marked = await pointers.find(consumedKey(kind, id))
    if (!marked) return undefined
    // NFR-D6: 0.3 marked it with the ISO string of the moment.
    const at = Number(marked)
    return Number.isNaN(at) ? Date.parse(marked) : at
  }

  const find = async (kind: ArtifactKind, id: string) => {
    const [artifact, at] = await Promise.all([findLive(kind, id), consumedAt(kind, id)])
    if (!artifact) return undefined
    const { consumedAt: _, ...rest } = artifact
    return at === undefined ? rest : { ...rest, consumedAt: at }
  }

  return {
    find,

    async listBy(key, id, kind) {
      const found: Artifact[] = []
      for await (const entry of pointers.scan(`${INDEXES[key](id)}${kind}/`)) {
        const artifact = await find(kind, entry.rest)
        // NFR-P1: an index entry outlives an artifact ended before its expiry, so the listing that finds it gone removes it.
        if (artifact) found.push(artifact)
        else await pointers.destroy(entry.key)
      }
      return found
    },

    async upsert(artifact) {
      const { consumedAt: _, ...stored } = artifact
      const ttl = secondsUntil(artifact.expiresAt)
      await records.upsert(artifactKey(artifact.kind, artifact.id), stored, ttl)
      // After the record, never beside it: a listing that finds an entry without its record removes the entry (NFR-P1).
      await Promise.all(indexesOf(artifact).map(key => pointers.upsert(key, '', ttl)))
    },

    async consume(kind, id) {
      const artifact = await findLive(kind, id)
      if (!artifact) return false
      const won = await pointers.create(consumedKey(kind, id), String(Date.now()), secondsUntil(artifact.expiresAt))
      // Deleted between the read and the create, it is revoked, not redeemed (NFR-S4).
      return won && (await records.find(artifactKey(kind, id))) !== undefined
    },

    destroy: (kind, id) => records.destroy(artifactKey(kind, id)),

    // R-1: a registered client may delete itself (RFC 7592), so this reads one index, never every artifact (NFR-P1).
    async destroyBy(key, id) {
      for await (const entry of pointers.scan(INDEXES[key](id))) {
        const [kind, artifactId] = entry.rest.split('/')
        if (kind && artifactId) await records.destroy(artifactKey(kind, artifactId))
        await pointers.destroy(entry.key)
      }
    }
  }
}
