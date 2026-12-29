```typescript
import { argon2id } from 'hash-wasm'
import {
  DEFAULT_KDF,
  detectDocumentType,
  isDsbBinary,
  packDsbBinary,
  safeJsonParse,
  unpackDsbBinary,
  validateKdfParams,
  type AllowedDocType,
  type KdfParams,
} from './security'

export type Item = {
  id: string
  kind: 'password' | 'pin' | 'bank' | 'file'
  folder: 'Personal' | 'Office'
  title: string
  fields: Record<string, string>
  fileName?: string
  mimeType?: AllowedDocType['mime']
  deletedAt?: number
}

export type Box = { iv: Uint8Array; ct: Uint8Array }
type Rec = { id: string; key: Box; data: Box; file?: Box }
export type PasskeyWrap = { credentialId: Uint8Array; salt: Uint8Array; wrapped: Box }
type Meta = {
  id: 'm'
  v?: number
  kdf?: KdfParams
  salt: Uint8Array
  wrapped: Box
  fails: number
  until: number
  passkey?: PasskeyWrap
}

export type Keys = { items: CryptoKey; backup: CryptoKey; v: number }

const VAULT_VERSION = 1
const HKDF_SALT_V1 = new TextEncoder().encode('docSecurity:hkdf:v1')
const enc = new TextEncoder()
const dec = new TextDecoder('utf-8', { fatal: true })

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n))
const toBytes = (u: Uint8Array) => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer

const aes = (raw: BufferSource) =>
  crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])

async function seal(k: CryptoKey, d: BufferSource, aad: string): Promise<Box> {
  const iv = rand(12)
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, k, d),
  )
  return { iv, ct }
}

const open = async (k: CryptoKey, b: Box, aad: string) =>
  new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toBytes(b.iv), additionalData: enc.encode(aad) },
      k,
      toBytes(b.ct),
    ),
  )

let dbp: Promise<IDBDatabase> | undefined
const db = () =>
  (dbp ??= new Promise((ok, no) => {
    const r = indexedDB.open('docSecurity', 1)
    r.onupgradeneeded = () => {
      r.result.createObjectStore('meta', { keyPath: 'id' })
      r.result.createObjectStore('items', { keyPath: 'id' })
    }
    r.onsuccess = () => ok(r.result)
    r.onerror = () => no(r.error)
  }))

async function run<T>(store: string, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await db()
  return new Promise((ok, no) => {
    const t = d.transaction(store, 'readwrite')
    const r = fn(t.objectStore(store))
    t.oncomplete = () => ok(r.result)
    t.onerror = t.onabort = () => no(t.error)
  })
}

const meta = () => run<Meta | undefined>('meta', s => s.get('m'))
export const exists = async () => !!(await meta())
export const hasPasskey = async () => !!(await meta())?.passkey
export const getPasskeyMeta = async (): Promise<PasskeyWrap | undefined> => (await meta())?.passkey

const kek = async (pw: string, salt: Uint8Array, kdf: KdfParams = DEFAULT_KDF) => {
  const raw = await argon2id({
    password: pw.normalize('NFKC'),
    salt,
    parallelism: kdf.par,
    iterations: kdf.iter,
    memorySize: kdf.mem,
    hashLength: 32,
    outputType: 'binary',
  })
  try {
    return await aes(toBytes(raw))
  } finally {
    raw.fill(0)
  }
}

async function hkdfKeyFromRaw(raw: Uint8Array, info: string, v: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', toBytes(raw), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: v >= 1 ? HKDF_SALT_V1 : new Uint8Array(),
      info: enc.encode(info),
    },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

async function subKeys(dk: Uint8Array, v = VAULT_VERSION): Promise<Keys> {
  try {
    const items = await hkdfKeyFromRaw(dk, 'items', v)
    const backup = await hkdfKeyFromRaw(dk, 'backup', v)
    return { items, backup, v }
  } finally {
    dk.fill(0)
  }
}

function isBox(x: unknown): x is Box {
  if (!x || typeof x !== 'object') return false
  const b = x as Record<string, unknown>
  return b.iv instanceof Uint8Array && b.iv.byteLength === 12 && b.ct instanceof Uint8Array && b.ct.byteLength >= 16
}

function validateRecord(r: unknown): r is Rec {
  if (!r || typeof r !== 'object') return false
  const o = r as Record<string, unknown>
  if (typeof o.id !== 'string' || !o.id || o.id.length > 128) return false
  if (!isBox(o.key) || !isBox(o.data)) return false
  if (o.file !== undefined && !isBox(o.file)) return false
  return true
}

export async function create(pw: string): Promise<Keys> {
  if (await exists()) throw new Error('A vault already exists.')
  const salt = rand(16)
  const dk = rand(32)
  const k = await kek(pw, salt, DEFAULT_KDF)
  const wrapped = await seal(k, dk, 'dk')
  await run('meta', s =>
    s.put({ id: 'm', v: VAULT_VERSION, kdf: DEFAULT_KDF, salt, wrapped, fails: 0, until: 0 }),
  )
  return subKeys(dk, VAULT_VERSION)
}

async function verifyAndUnwrapDk(pw: string): Promise<{ m: Meta; dk: Uint8Array }> {
  const m = await meta()
  if (!m) throw new Error('No vault found.')
  const wait = Math.ceil((m.until - Date.now()) / 1000)
  if (wait > 0) throw new Error(`Wait ${wait} seconds, then try again.`)
  const kdf = m.kdf && validateKdfParams(m.kdf) ? m.kdf : DEFAULT_KDF
  try {
    const k = await kek(pw, m.salt, kdf)
    const dk = await open(k, m.wrapped, 'dk')
    await run('meta', s => s.put({ ...m, fails: 0, until: 0 }))
    return { m, dk }
  } catch {
    const fails = m.fails + 1
    await run('meta', s =>
      s.put({
        ...m,
        fails,
        until: fails < 3 ? 0 : Date.now() + Math.min(2 ** fails, 300) * 1000,
      }),
    )
    throw new Error('Wrong master password.')
  }
}

export async function unlock(pw: string): Promise<Keys> {
  const { m, dk } = await verifyAndUnwrapDk(pw)
  return subKeys(dk, m.v ?? 0)
}

export async function changePassword(currentPw: string, newPw: string): Promise<Keys> {
  const { m, dk } = await verifyAndUnwrapDk(currentPw)
  try {
    const newSalt = rand(16)
    const newKek = await kek(newPw, newSalt, DEFAULT_KDF)
    const wrapped = await seal(newKek, toBytes(dk), 'dk')
    await run('meta', s =>
      s.put({
        ...m,
        v: m.v ?? 0,
        kdf: DEFAULT_KDF,
        salt: newSalt,
        wrapped,
        fails: 0,
        until: 0,
      }),
    )
    return await subKeys(dk.slice(), m.v ?? 0)
  } finally {
    dk.fill(0)
  }
}

export async function savePasskeyWrap(
  pw: string,
  credentialId: Uint8Array,
  prfSalt: Uint8Array,
  prfSecret: Uint8Array,
) {
  const { m, dk } = await verifyAndUnwrapDk(pw)
  try {
    const wrapKey = await hkdfKeyFromRaw(prfSecret, 'docSecurity:passkey:v1', 1)
    const wrapped = await seal(wrapKey, toBytes(dk), 'passkey-dk')
    await run('meta', s =>
      s.put({ ...m, passkey: { credentialId, salt: prfSalt, wrapped } }),
    )
  } finally {
    dk.fill(0)
    prfSecret.fill(0)
  }
}

export async function unlockWithPasskeySecret(prfSecret: Uint8Array): Promise<Keys> {
  const m = await meta()
  if (!m?.passkey) throw new Error('No passkey enrolled for this vault.')
  try {
    const wrapKey = await hkdfKeyFromRaw(prfSecret, 'docSecurity:passkey:v1', 1)
    const dk = await open(wrapKey, m.passkey.wrapped, 'passkey-dk')
    return await subKeys(dk, m.v ?? 0)
  } finally {
    prfSecret.fill(0)
  }
}

export async function removePasskey() {
  const m = await meta()
  if (!m) return
  const { passkey: _removed, ...rest } = m
  await run('meta', s => s.put(rest))
}

const itemKey = async (k: Keys, r: Rec) => {
  const raw = await open(k.items, r.key, 'key:' + r.id)
  try {
    return await aes(toBytes(raw))
  } finally {
    raw.fill(0)
  }
}

export async function save(k: Keys, item: Item, file?: ArrayBuffer) {
  const old = await run<Rec | undefined>('items', s => s.get(item.id))
  let key = old?.key
  let fk: CryptoKey
  if (old) {
    fk = await itemKey(k, old)
  } else {
    const raw = rand(32)
    try {
      key = await seal(k.items, raw, 'key:' + item.id)
      fk = await aes(raw)
    } finally {
      raw.fill(0)
    }
  }
  const data = await seal(fk, enc.encode(JSON.stringify(item)), 'data:' + item.id)
  const f = file ? await seal(fk, file, 'file:' + item.id) : old?.file
  await run('items', s => s.put({ id: item.id, key, data, file: f }))
}

export const remove = (id: string) => run('items', s => s.delete(id))

export async function list(k: Keys): Promise<Item[]> {
  const out: Item[] = []
  for (const r of await run<Rec[]>('items', s => s.getAll())) {
    const item: Item = safeJsonParse<Item>(
      dec.decode(await open(await itemKey(k, r), r.data, 'data:' + r.id)),
    )
    if (item.deletedAt && Date.now() - item.deletedAt > 30 * 864e5) await remove(r.id)
    else out.push(item)
  }
  return out
}

export async function readFile(k: Keys, id: string): Promise<{ bytes: Uint8Array; docType: AllowedDocType }> {
  const r = await run<Rec>('items', s => s.get(id))
  if (!r?.file) throw new Error('File not found in vault.')
  const bytes = await open(await itemKey(k, r), r.file, 'file:' + id)
  const docType = detectDocumentType(bytes)
  if (!docType) throw new Error('Decrypted file failed PDF/image integrity check.')
  return { bytes, docType }
}

type DsbBoxDesc = { iv: number; ct: number }
type DsbRecDesc = { id: string; key: DsbBoxDesc; data: DsbBoxDesc; file?: DsbBoxDesc }
type DsbHeader = {
  v: number
  kdf: KdfParams
  saltLen: number
  wrapped: DsbBoxDesc
  body: DsbBoxDesc
}

export async function backup(k: Keys): Promise<Blob> {
  const m = (await meta())!
  const recs = await run<Rec[]>('items', s => s.getAll())
  const innerBlobs: Uint8Array[] = []
  const recDescs: DsbRecDesc[] = recs.map(r => {
    const pushBox = (b: Box): DsbBoxDesc => {
      innerBlobs.push(b.iv, b.ct)
      return { iv: b.iv.byteLength, ct: b.ct.byteLength }
    }
    const desc: DsbRecDesc = { id: r.id, key: pushBox(r.key), data: pushBox(r.data) }
    if (r.file) desc.file = pushBox(r.file)
    return desc
  })

  const innerHeader = enc.encode(JSON.stringify(recDescs))
  const innerLen = new Uint8Array(4)
  new DataView(innerLen.buffer).setUint32(0, innerHeader.byteLength, false)
  const innerTotal = 4 + innerHeader.byteLength + innerBlobs.reduce((s, b) => s + b.byteLength, 0)
  const plaintext = new Uint8Array(innerTotal)
  plaintext.set(innerLen, 0)
  plaintext.set(innerHeader, 4)
  let off = 4 + innerHeader.byteLength
  for (const b of innerBlobs) {
    plaintext.set(b, off)
    off += b.byteLength
  }

  const body = await seal(k.backup, plaintext, 'backup')
  plaintext.fill(0)

  const header: DsbHeader = {
    v: k.v,
    kdf: m.kdf && validateKdfParams(m.kdf) ? m.kdf : DEFAULT_KDF,
    saltLen: m.salt.byteLength,
    wrapped: { iv: m.wrapped.iv.byteLength, ct: m.wrapped.ct.byteLength },
    body: { iv: body.iv.byteLength, ct: body.ct.byteLength },
  }
  const binary = packDsbBinary(header, [m.salt, m.wrapped.iv, m.wrapped.ct, body.iv, body.ct])
  return new Blob([toBytes(binary)], { type: 'application/octet-stream' })
}

const unpackLegacy = (_: string, v: unknown) => {
  if (v && typeof v === 'object' && 'b64' in v && typeof (v as { b64: unknown }).b64 === 'string') {
    const bin = atob((v as { b64: string }).b64)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  }
  return v
}

function readSlice(buf: Uint8Array, state: { pos: number }, len: number): Uint8Array {
  if (!Number.isInteger(len) || len < 0 || state.pos + len > buf.byteLength) {
    throw new Error('Backup file is malformed or truncated.')
  }
  const slice = buf.slice(state.pos, state.pos + len)
  state.pos += len
  return slice
}

function isBoxDesc(x: unknown): x is DsbBoxDesc {
  if (!x || typeof x !== 'object') return false
  const o = x as Record<string, unknown>
  return o.iv === 12 && typeof o.ct === 'number' && Number.isInteger(o.ct) && o.ct >= 16
}

export async function restore(input: ArrayBuffer | string, pw: string) {
  const bytes = typeof input === 'string' ? enc.encode(input) : new Uint8Array(input)

  let v: number
  let kdf: KdfParams
  let salt: Uint8Array
  let wrapped: Box
  let recs: Rec[]

  if (isDsbBinary(bytes)) {
    const { header, payload } = unpackDsbBinary<DsbHeader>(bytes)
    if (header.v !== 0 && header.v !== 1) throw new Error('Unsupported backup vault version.')
    if (!validateKdfParams(header.kdf)) throw new Error('Invalid KDF parameters in backup.')
    if (header.saltLen !== 16) throw new Error('Invalid salt length in backup.')
    if (!isBoxDesc(header.wrapped) || !isBoxDesc(header.body)) {
      throw new Error('Invalid backup encryption envelope.')
    }
    v = header.v
    kdf = header.kdf
    const st = { pos: 0 }
    salt = readSlice(payload, st, header.saltLen)
    wrapped = {
      iv: readSlice(payload, st, header.wrapped.iv),
      ct: readSlice(payload, st, header.wrapped.ct),
    }
    const bodyBox: Box = {
      iv: readSlice(payload, st, header.body.iv),
      ct: readSlice(payload, st, header.body.ct),
    }
    if (st.pos !== payload.byteLength) throw new Error('Unexpected trailing bytes in backup.')

    const k = await subKeys(await open(await kek(pw, salt, kdf), wrapped, 'dk'), v)
    const pt = await open(k.backup, bodyBox, 'backup')
    if (pt.byteLength < 4) throw new Error('Corrupted backup payload.')
    const innerHeaderLen = new DataView(pt.buffer, pt.byteOffset, pt.byteLength).getUint32(0, false)
    if (4 + innerHeaderLen > pt.byteLength) throw new Error('Corrupted backup record index.')
    const descs = safeJsonParse<DsbRecDesc[]>(dec.decode(pt.subarray(4, 4 + innerHeaderLen)))
    if (!Array.isArray(descs)) throw new Error('Invalid backup record list.')

    const ist = { pos: 4 + innerHeaderLen }
    recs = descs.map(d => {
      if (!d || typeof d.id !== 'string' || !d.id || d.id.length > 128) {
        throw new Error('Invalid record ID in backup.')
      }
      if (!isBoxDesc(d.key) || !isBoxDesc(d.data)) throw new Error('Invalid record box in backup.')
      const rec: Rec = {
        id: d.id,
        key: { iv: readSlice(pt, ist, d.key.iv), ct: readSlice(pt, ist, d.key.ct) },
        data: { iv: readSlice(pt, ist, d.data.iv), ct: readSlice(pt, ist, d.data.ct) },
      }
      if (d.file !== undefined) {
        if (!isBoxDesc(d.file)) throw new Error('Invalid file box in backup.')
        rec.file = { iv: readSlice(pt, ist, d.file.iv), ct: readSlice(pt, ist, d.file.ct) }
      }
      return rec
    })
    if (ist.pos !== pt.byteLength) throw new Error('Corrupted backup payload size.')
    pt.fill(0)
  } else {
    const text = typeof input === 'string' ? input : dec.decode(bytes)
    const b = safeJsonParse<Record<string, unknown>>(text, unpackLegacy)
    if (!b || !(b.salt instanceof Uint8Array) || b.salt.byteLength !== 16) {
      throw new Error('Invalid legacy backup salt.')
    }
    if (!isBox(b.wrapped) || !isBox(b.body)) {
      throw new Error('Invalid legacy backup structure.')
    }
    v = 0
    kdf = DEFAULT_KDF
    salt = b.salt
    wrapped = b.wrapped
    const k = await subKeys(await open(await kek(pw, salt, kdf), wrapped, 'dk'), v)
    const parsedRecs = safeJsonParse<unknown>(
      dec.decode(await open(k.backup, b.body, 'backup')),
      unpackLegacy,
    )
    if (!Array.isArray(parsedRecs) || !parsedRecs.every(validateRecord)) {
      throw new Error('Invalid records in legacy backup.')
    }
    recs = parsedRecs
  }

  const d = await db()
  await new Promise<void>((ok, no) => {
    const t = d.transaction(['meta', 'items'], 'readwrite')
    t.objectStore('items').clear()
    recs.forEach(r => t.objectStore('items').put(r))
    t.objectStore('meta').put({ id: 'm', v, kdf, salt, wrapped, fails: 0, until: 0 })
    t.oncomplete = () => ok()
    t.onerror = t.onabort = () => no(t.error)
  })
}

export async function wipe() {
  await run('items', s => s.clear())
  await run('meta', s => s.clear())
}
```
