import type { Artifact, Client, Credential, Grant, Passkey, Realm, Session } from '@oidcraft/adapter'

export const soon = (seconds = 60) => Date.now() + seconds * 1000
export const past = () => Date.now() - 1000

export const client = (clientId: string): Client => ({
  clientId,
  redirectUris: [`https://rp.example.com/${clientId}`],
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  scopes: ['openid'],
  tokenEndpointAuthMethod: 'none',
  createdAt: Date.now(),
  updatedAt: Date.now()
})

export const artifact = (over: Partial<Artifact> = {}): Artifact => ({
  id: 'a1',
  kind: 'authorization_code',
  clientId: 'c1',
  payload: {},
  expiresAt: soon(),
  ...over
})

export const session = (over: Partial<Session> = {}): Session => ({
  id: 's1',
  accountId: 'u1',
  authTime: Date.now(),
  clients: ['c1'],
  expiresAt: soon(),
  ...over
})

export const grant = (over: Partial<Grant> = {}): Grant => ({
  id: 'g1',
  accountId: 'u1',
  clientId: 'c1',
  scopes: ['openid'],
  claims: [],
  resources: {},
  createdAt: Date.now(),
  ...over
})

export const credential = (accountId: string, username: string): Credential => ({
  accountId,
  username,
  passwordHash: '$argon2id$stub',
  claims: { name: 'Ada' },
  failedAttempts: 0,
  createdAt: 1_000,
  updatedAt: 2_000
})

export const passkey = (credentialId: string, accountId: string): Passkey => ({
  credentialId,
  accountId,
  publicKey: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
  algorithm: -7,
  counter: 0,
  transports: ['internal', 'hybrid'],
  name: 'Laptop',
  createdAt: 1_000
})

export const realm = (id: string): Realm => ({
  id,
  displayName: 'Acme',
  enabled: true,
  settings: { brand: { accent: '#123456' }, upstreams: ['google'] },
  createdAt: 1_000,
  updatedAt: 2_000
})
