import { generateKeyPairSync, type KeyObject, randomBytes, sign } from 'node:crypto'

// X.509 v3 (RFC 5280) as far as a test handshake needs it: keys made per run, so none is committed.
const der = (tag: number, ...parts: Uint8Array[]) => {
  const body = Buffer.concat(parts)
  const size = body.length
  const length = size < 0x80 ? [size] : size < 0x100 ? [0x81, size] : [0x82, size >> 8, size & 0xff]
  return Buffer.concat([Buffer.from([tag, ...length]), body])
}
const sequence = (...parts: Uint8Array[]) => der(0x30, ...parts)
const oid = (hex: string) => der(0x06, Buffer.from(hex, 'hex'))
const integer = (value: Uint8Array) => der(0x02, value)
const time = (at: number) => der(0x17, Buffer.from(`${new Date(at).toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`))
const nameOf = (commonName: string) => sequence(der(0x31, sequence(oid('550403'), der(0x0c, Buffer.from(commonName)))))
const extension = (id: string, value: Uint8Array) => sequence(oid(id), der(0x04, value))

const ECDSA_SHA256 = sequence(oid('2a8648ce3d040302'))
const DAY = 86_400_000

type Issuer = { commonName: string; key: KeyObject }
export type Identity = Issuer & { cert: string; keyPem: string }

const pem = (body: Buffer) =>
  `-----BEGIN CERTIFICATE-----\n${body.toString('base64').replace(/.{64}(?=.)/g, '$&\n')}\n-----END CERTIFICATE-----\n`

/** A P-256 certificate: signed by `issuer`, or self-signed and a CA without one. `days` below zero has already expired. */
export const mint = (
  commonName: string,
  { issuer, dnsNames = [], days = 1 }: { issuer?: Issuer; dnsNames?: string[]; days?: number } = {}
): Identity => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const signer = issuer ?? { commonName, key: privateKey }
  const extensions = [
    ...(issuer ? [] : [extension('551d13', sequence(der(0x01, Buffer.from([0xff]))))]),
    ...(dnsNames.length ? [extension('551d11', sequence(...dnsNames.map(dns => der(0x82, Buffer.from(dns)))))] : [])
  ]
  const tbs = sequence(
    der(0xa0, integer(Buffer.from([2]))),
    integer(Buffer.concat([Buffer.from([1]), randomBytes(8)])),
    ECDSA_SHA256,
    nameOf(signer.commonName),
    sequence(time(Date.now() - 30 * DAY), time(Date.now() + days * DAY)),
    nameOf(commonName),
    publicKey.export({ type: 'spki', format: 'der' }),
    ...(extensions.length ? [der(0xa3, sequence(...extensions))] : [])
  )
  const signature = der(0x03, Buffer.from([0]), sign('sha256', tbs, signer.key))
  return {
    commonName,
    key: privateKey,
    cert: pem(sequence(tbs, ECDSA_SHA256, signature)),
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string
  }
}
