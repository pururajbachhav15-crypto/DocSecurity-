```typescript
export type KdfParams = {
  alg: 'argon2id'
  mem: number
  iter: number
  par: number
}

export const DEFAULT_KDF: KdfParams = {
  alg: 'argon2id',
  mem: 65536,
  iter: 3,
  par: 1,
}

export const DSB_MAGIC = new Uint8Array([0x44, 0x53, 0x42, 0x31]) // "DSB1"
export const DSB_VERSION = 1
export const MAX_DSB_HEADER_BYTES = 1024 * 1024 // 1 MiB
export const MAX_PDF_BYTES = 20 * 1024 * 1024 // 20 MB
export const MAX_DOC_BYTES = 20 * 1024 * 1024 // 20 MB

export type AllowedDocType = {
  mime: 'application/pdf' | 'image/jpeg' | 'image/png' | 'image/webp'
  ext: '.pdf' | '.jpg' | '.png' | '.webp'
  label: 'PDF' | 'image'
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype'])
const COMMON_WEAK = [
  'password',
  'passphrase',
  '123456',
  '12345678',
  'qwerty',
  'letmein',
  'admin',
  'welcome',
  'iloveyou',
  'docsecurity',
]

export function isSafeObjectKey(key: string): boolean {
  return !FORBIDDEN_KEYS.has(key)
}

export function safeJsonParse<T = unknown>(
  text: string,
  reviver?: (key: string, value: unknown) => unknown,
): T {
  return JSON.parse(text, (key, value) => {
    if (!isSafeObjectKey(key)) return undefined
    return reviver ? reviver(key, value) : value
  }) as T
}

export function validateKdfParams(value: unknown): value is KdfParams {
  if (!value || typeof value !== 'object') return false
  const k = value as Record<string, unknown>
  if (k.alg !== 'argon2id') return false
  if (typeof k.mem !== 'number' || !Number.isInteger(k.mem) || k.mem < 16384 || k.mem > 1048576) {
    return false
  }
  if (typeof k.iter !== 'number' || !Number.isInteger(k.iter) || k.iter < 1 || k.iter > 20) {
    return false
  }
  if (typeof k.par !== 'number' || !Number.isInteger(k.par) || k.par < 1 || k.par > 16) {
    return false
  }
  return true
}

export function isPdfBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 5 &&
    bytes[0] === 0x25 && // %
    bytes[1] === 0x50 && // P
    bytes[2] === 0x44 && // D
    bytes[3] === 0x46 && // F
    bytes[4] === 0x2d    // -
  )
}

export function detectDocumentType(bytes: Uint8Array): AllowedDocType | null {
  if (isPdfBytes(bytes)) {
    return { mime: 'application/pdf', ext: '.pdf', label: 'PDF' }
  }
  // JPEG: FF D8 FF
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { mime: 'image/jpeg', ext: '.jpg', label: 'image' }
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return { mime: 'image/png', ext: '.png', label: 'image' }
  }
  // WebP: "RIFF"...."WEBP"
  if (
    bytes.byteLength >= 12 &&
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
  ) {
    return { mime: 'image/webp', ext: '.webp', label: 'image' }
  }
  // SVG and all other formats are intentionally rejected (XSS risk).
  return null
}

export function sanitizeDocumentFilename(name: string, ext: AllowedDocType['ext'] = '.pdf'): string {
  const base = name.replace(/[/\\]/g, '_').replace(/[\u0000-\u001f\u007f]/g, '').trim()
  const cleaned = base.replace(/^\.+/, '').replace(/[^a-zA-Z0-9._ -]/g, '_').slice(0, 115)
  const fallback = ext === '.pdf' ? 'document.pdf' : `photo${ext}`
  if (!cleaned) return fallback
  const withoutOldExt = cleaned.replace(/\.(pdf|jpe?g|png|webp)$/i, '')
  return `${withoutOldExt || (ext === '.pdf' ? 'document' : 'photo')}${ext}`
}

export function sanitizePdfFilename(name: string): string {
  return sanitizeDocumentFilename(name, '.pdf')
}

export type PasswordCheck = {
  ok: boolean
  score: 0 | 1 | 2 | 3 | 4
  label: 'Too weak' | 'Weak' | 'Fair' | 'Strong' | 'Very strong'
  issues: string[]
}

export function evaluatePassword(pw: string): PasswordCheck {
  const issues: string[] = []
  const normalized = pw.normalize('NFKC')

  if (normalized.length < 12) {
    issues.push('Use at least 12 characters.')
  }

  const lower = normalized.toLowerCase()
  if (COMMON_WEAK.some(word => lower.includes(word))) {
    issues.push('Avoid common words or keyboard patterns.')
  }
  if (/(.)\1{3,}/.test(normalized)) {
    issues.push('Avoid repeating the same character 4+ times.')
  }

  let pool = 0
  if (/[a-z]/.test(normalized)) pool += 26
  if (/[A-Z]/.test(normalized)) pool += 26
  if (/\d/.test(normalized)) pool += 10
  if (/[^a-zA-Z0-9]/.test(normalized)) pool += 32

  const entropy = pool > 0 ? normalized.length * Math.log2(pool) : 0
  if (normalized.length >= 12 && pool < 36) {
    issues.push('Mix letters, numbers, or symbols (or use a longer passphrase).')
  }

  let score: 0 | 1 | 2 | 3 | 4 = 0
  if (entropy >= 90 && issues.length === 0) score = 4
  else if (entropy >= 70 && issues.length === 0) score = 3
  else if (entropy >= 55 && normalized.length >= 12) score = 2
  else if (normalized.length >= 8) score = 1
  else score = 0

  const labels: PasswordCheck['label'][] = ['Too weak', 'Weak', 'Fair', 'Strong', 'Very strong']
  const ok = normalized.length >= 12 && score >= 2 && issues.length === 0
  return { ok, score, label: labels[score], issues }
}

/**
 * Packs a JSON metadata header + raw binary blobs into a DSB1 binary container:
 * [4B magic "DSB1"][1B version=1][4B headerLen BE][UTF-8 JSON header][raw blobs...]
 */
export function packDsbBinary(header: Record<string, unknown>, blobs: Uint8Array[]): Uint8Array {
  const enc = new TextEncoder()
  const headerBytes = enc.encode(JSON.stringify(header))
  if (headerBytes.byteLength > MAX_DSB_HEADER_BYTES) {
    throw new Error('Backup header exceeds allowed size.')
  }
  const blobTotal = blobs.reduce((sum, b) => sum + b.byteLength, 0)
  const out = new Uint8Array(4 + 1 + 4 + headerBytes.byteLength + blobTotal)
  out.set(DSB_MAGIC, 0)
  out[4] = DSB_VERSION
  new DataView(out.buffer).setUint32(5, headerBytes.byteLength, false)
  out.set(headerBytes, 9)

  let offset = 9 + headerBytes.byteLength
  for (const b of blobs) {
    out.set(b, offset)
    offset += b.byteLength
  }
  return out
}

export function isDsbBinary(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 9) return false
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== DSB_MAGIC[i]) return false
  }
  return true
}

export function unpackDsbBinary<H extends Record<string, unknown>>(
  bytes: Uint8Array,
): { header: H; payload: Uint8Array } {
  if (!isDsbBinary(bytes)) {
    throw new Error('Invalid backup magic header.')
  }
  if (bytes[4] !== DSB_VERSION) {
    throw new Error(`Unsupported backup version: ${bytes[4]}.`)
  }
  const headerLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(5, false)
  if (headerLen === 0 || headerLen > MAX_DSB_HEADER_BYTES) {
    throw new Error('Invalid backup header length.')
  }
  if (9 + headerLen > bytes.byteLength) {
    throw new Error('Backup file is truncated.')
  }
  const dec = new TextDecoder('utf-8', { fatal: true })
  const headerText = dec.decode(bytes.subarray(9, 9 + headerLen))
  const header = safeJsonParse<H>(headerText)
  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    throw new Error('Invalid backup header JSON.')
  }
  return { header, payload: bytes.subarray(9 + headerLen) }
}
```
