/** An ECDSA signature arrives DER-encoded, from an authenticator (WebAuthn §6.5.6) or a KMS; a verifier takes the fixed-width r ‖ s. */
export const derToRaw = (der: Uint8Array, size = 32) => {
  let offset = 0
  const next = () => der[offset++]
  if (next() !== 0x30) return undefined
  const short = next()
  // P-521's sequence is past 127 bytes, where DER spells the length in a byte of its own.
  const length = short === 0x81 ? next() : short
  if (length !== der.length - offset) return undefined
  const integer = () => {
    if (next() !== 0x02) return undefined
    const length = next() ?? 0
    let value = der.slice(offset, offset + length)
    offset += length
    if (value.length !== length || !length) return undefined
    while (value.length > 1 && value[0] === 0) value = value.slice(1)
    if (value.length > size) return undefined
    const padded = new Uint8Array(size)
    padded.set(value, size - value.length)
    return padded
  }
  const r = integer()
  const s = integer()
  if (!r || !s || offset !== der.length) return undefined
  const raw = new Uint8Array(size * 2)
  raw.set(r)
  raw.set(s, size)
  return raw
}
