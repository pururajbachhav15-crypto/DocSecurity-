```react
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import * as V from './vault'
import {
  detectDocumentType,
  evaluatePassword,
  MAX_DOC_BYTES,
  sanitizeDocumentFilename,
} from './security'
import { getPasskeyPrfSecret, isWebAuthnSupported, registerPasskeyForVault } from './webauthn'
import './style.css'

const FIELDS = {
  password: ['Website or email', 'Username', 'Password'],
  pin: ['Used for', 'PIN'],
  bank: ['Bank', 'Account number', 'IFSC', 'Notes'],
  file: [] as string[],
}

const IDLE_LOCK_MS = 60_000
const HIDDEN_LOCK_MS = 15_000
const CLIPBOARD_CLEAR_MS = 20_000

const download = (blob: Blob, name: string) => {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000)
}

function App() {
  const [keys, setKeys] = useState<V.Keys | null>(null)
  const [has, setHas] = useState<boolean | null>(null)
  const [passkeyOn, setPasskeyOn] = useState(false)
  const [items, setItems] = useState<V.Item[]>([])
  const [edit, setEdit] = useState<V.Item | null>(null)
  const [view, setView] = useState<'vault' | 'trash' | 'security'>('vault')
  const [q, setQ] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [pw, setPw] = useState('')
  const [pw2, setPw2] = useState('')
  const [newPw, setNewPw] = useState('')
  const [newPw2, setNewPw2] = useState('')
  const clipTimer = useRef<number | undefined>(undefined)
  const hiddenTimer = useRef<number | undefined>(undefined)
  const pickingFile = useRef(false)

  const lock = () => {
    setKeys(null)
    setItems([])
    setEdit(null)
    setQ('')
    setPw('')
    setPw2('')
    setNewPw('')
    setNewPw2('')
    setView('vault')
  }

  const startFilePick = () => {
    pickingFile.current = true
    if (hiddenTimer.current) {
      clearTimeout(hiddenTimer.current)
      hiddenTimer.current = undefined
    }
  }

  const endFilePickSoon = () => {
    window.setTimeout(() => {
      pickingFile.current = false
    }, 1500)
  }

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setMsg('')
    try {
      await fn()
    } catch (e) {
      setMsg(
        e instanceof Error && e.message
          ? e.message
          : 'That did not work. Check the password and file.',
      )
    } finally {
      setBusy(false)
    }
  }

  const refresh = async (k = keys!) => setItems(await V.list(k))

  useEffect(() => {
    V.exists().then(setHas)
    V.hasPasskey().then(setPasskeyOn)
  }, [])

  // Auto-lock on inactivity or after tab is hidden (without locking during mobile file pickers)
  useEffect(() => {
    if (!keys) return
    let last = Date.now()
    const touch = () => {
      if (pickingFile.current) {
        last = Date.now()
        return
      }
      if (Date.now() - last > IDLE_LOCK_MS) lock()
      else last = Date.now()
    }
    const onHidden = () => {
      if (document.hidden) {
        if (pickingFile.current) return
        if (hiddenTimer.current) clearTimeout(hiddenTimer.current)
        hiddenTimer.current = window.setTimeout(() => {
          if (!pickingFile.current && document.hidden) lock()
        }, HIDDEN_LOCK_MS)
      } else {
        if (hiddenTimer.current) {
          clearTimeout(hiddenTimer.current)
          hiddenTimer.current = undefined
        }
        last = Date.now()
      }
    }
    const onFocus = () => {
      if (pickingFile.current) endFilePickSoon()
    }
    const onPageHide = () => {
      if (!pickingFile.current) lock()
    }
    const ev = ['pointerdown', 'keydown', 'scroll']
    ev.forEach(e => addEventListener(e, touch))
    document.addEventListener('visibilitychange', onHidden)
    addEventListener('focus', onFocus)
    addEventListener('pagehide', onPageHide)
    const t = setInterval(() => {
      if (!pickingFile.current && Date.now() - last > IDLE_LOCK_MS) lock()
    }, 1000)
    return () => {
      clearInterval(t)
      if (hiddenTimer.current) clearTimeout(hiddenTimer.current)
      ev.forEach(e => removeEventListener(e, touch))
      document.removeEventListener('visibilitychange', onHidden)
      removeEventListener('focus', onFocus)
      removeEventListener('pagehide', onPageHide)
    }
  }, [keys])

  const copySecret = (value: string, label: string) => {
    if (!value) return
    navigator.clipboard.writeText(value).then(
      () => {
        setMsg(`${label} copied. Clipboard clears in 20 seconds.`)
        if (clipTimer.current) clearTimeout(clipTimer.current)
        clipTimer.current = window.setTimeout(async () => {
          try {
            const current = await navigator.clipboard.readText()
            if (current === value) await navigator.clipboard.writeText('')
          } catch {
            // Browser may block readText when unfocused; ignore silently.
          }
        }, CLIPBOARD_CLEAR_MS)
      },
      () => setMsg('Could not copy to clipboard.'),
    )
  }

  const pwCheck = evaluatePassword(pw)
  const newPwCheck = evaluatePassword(newPw)

  const enter = (e: FormEvent) => {
    e.preventDefault()
    act(async () => {
      try {
        if (!has) {
          if (!pwCheck.ok) throw new Error(pwCheck.issues[0] ?? 'Choose a stronger password.')
          if (pw !== pw2) throw new Error('Type the master password the same twice.')
        }
        const k = has ? await V.unlock(pw) : await V.create(pw)
        await refresh(k)
        setKeys(k)
        setHas(true)
        setPasskeyOn(await V.hasPasskey())
      } finally {
        setPw('')
        setPw2('')
      }
    })
  }

  const unlockPasskey = () =>
    act(async () => {
      const meta = await V.getPasskeyMeta()
      if (!meta) throw new Error('No passkey enrolled.')
      const secret = await getPasskeyPrfSecret(meta.credentialId, meta.salt)
      const k = await V.unlockWithPasskeySecret(secret)
      await refresh(k)
      setKeys(k)
      setHas(true)
    })

  const restore = (f?: File) => {
    endFilePickSoon()
    return (
      f &&
      act(async () => {
        try {
          if (!pw) throw new Error("Type the backup's master password first, then choose the file.")
          if (has && !confirm('Replace this vault with the backup?')) return
          await V.restore(await f.arrayBuffer(), pw)
          lock()
          setHas(true)
          setPasskeyOn(false)
          setMsg('Backup restored. Unlock to continue.')
        } finally {
          setPw('')
        }
      })
    )
  }

  const handleChangePassword = (e: FormEvent) => {
    e.preventDefault()
    act(async () => {
      try {
        if (!newPwCheck.ok) throw new Error(newPwCheck.issues[0] ?? 'Choose a stronger new password.')
        if (newPw !== newPw2) throw new Error('Type the new password the same twice.')
        const k = await V.changePassword(pw, newPw)
        setKeys(k)
        setMsg('Master password updated.')
      } finally {
        setPw('')
        setNewPw('')
        setNewPw2('')
      }
    })
  }

  const enrollPasskey = () =>
    act(async () => {
      try {
        if (!pw) throw new Error('Enter your current master password first.')
        const prfSalt = crypto.getRandomValues(new Uint8Array(16))
        const { credentialId, prfSecret } = await registerPasskeyForVault(prfSalt)
        await V.savePasskeyWrap(pw, credentialId, prfSalt, prfSecret)
        setPasskeyOn(true)
        setMsg('Passkey unlock enabled for this device.')
      } finally {
        setPw('')
      }
    })

  const disablePasskey = () =>
    act(async () => {
      await V.removePasskey()
      setPasskeyOn(false)
      setMsg('Passkey unlock removed.')
    })

  const blank = (kind: V.Item['kind']): V.Item => ({
    id: crypto.randomUUID(),
    kind,
    folder: 'Personal',
    title: '',
    fields: {},
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    act(async () => {
      await V.save(keys!, edit!)
      setEdit(null)
      await refresh()
    })
  }

  const addDocument = (f?: File, expectedLabel?: 'PDF' | 'image') => {
    endFilePickSoon()
    return (
      f &&
      act(async () => {
        if (f.size > MAX_DOC_BYTES) throw new Error('Choose a file smaller than 20 MB.')
        const buf = await f.arrayBuffer()
        const docType = detectDocumentType(new Uint8Array(buf))
        if (!docType) {
          throw new Error('Only valid PDF, JPG, PNG, or WebP files are allowed.')
        }
        if (expectedLabel && docType.label !== expectedLabel) {
          throw new Error(`Choose a valid ${expectedLabel} file.`)
        }
        const safeName = sanitizeDocumentFilename(f.name, docType.ext)
        await V.save(
          keys!,
          { ...blank('file'), title: safeName, fileName: safeName, mimeType: docType.mime },
          buf,
        )
        await refresh()
        setMsg(`${docType.label === 'PDF' ? 'PDF' : 'Image'} encrypted and saved.`)
      })
    )
  }

  const downloadDocument = (i: V.Item) =>
    act(async () => {
      const label = i.mimeType?.startsWith('image/') ? 'image' : 'PDF'
      if (!confirm(`Downloaded ${label} files are saved unencrypted on your device. Continue?`)) return
      const { bytes, docType } = await V.readFile(keys!, i.id)
      const safeName = sanitizeDocumentFilename(i.fileName ?? i.title, docType.ext)
      const copy = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
      download(new Blob([copy], { type: docType.mime }), safeName)
    })

  const mark = (i: V.Item, deletedAt?: number) =>
    act(async () => {
      await V.save(keys!, { ...i, deletedAt })
      await refresh()
    })

  const destroy = (i: V.Item) =>
    act(async () => {
      try {
        await V.unlock(pw)
        if (confirm(`Permanently delete "${i.title}"?`)) {
          await V.remove(i.id)
          await refresh()
        }
      } finally {
        setPw('')
      }
    })

  const wipeAll = () =>
    act(async () => {
      try {
        await V.unlock(pw)
        if (
          confirm('Delete the entire vault?') &&
          confirm('Last warning: this cannot be undone. Delete everything?')
        ) {
          await V.wipe()
          lock()
          setHas(false)
          setPasskeyOn(false)
        }
      } finally {
        setPw('')
      }
    })

  const trash = view === 'trash'
  const shown = items.filter(
    i =>
      !!i.deletedAt === trash &&
      [i.title, i.folder, ...Object.values(i.fields)].join(' ').toLowerCase().includes(q.toLowerCase()),
  )

  return (
    <main>
      <header>
        <h1>docSecurity</h1>
        {keys && <button onClick={lock}>Lock</button>}
      </header>
      <p role="status">{busy ? 'Working…' : msg}</p>

      {has === null ? null : !keys ? (
        <form onSubmit={enter}>
          <h2>{has ? 'Unlock your vault' : 'Create your master password'}</h2>
          {!has && <p>If you forget it, your data cannot be recovered.</p>}
          <label>
            Master password
            <input
              type="password"
              autoComplete={has ? 'current-password' : 'new-password'}
              value={pw}
              onChange={e => setPw(e.target.value)}
              required
            />
          </label>
          {!has && pw && (
            <p className={`strength s${pwCheck.score}`}>
              Strength: <strong>{pwCheck.label}</strong>
              {pwCheck.issues.length > 0 ? ` — ${pwCheck.issues[0]}` : ''}
            </p>
          )}
          {!has && (
            <label>
              Type it again
              <input
                type="password"
                autoComplete="new-password"
                value={pw2}
                onChange={e => setPw2(e.target.value)}
                required
              />
            </label>
          )}
          <button disabled={busy}>{has ? 'Unlock' : 'Create vault'}</button>
          {has && passkeyOn && isWebAuthnSupported() && (
            <button type="button" disabled={busy} onClick={unlockPasskey}>
              Unlock with passkey
            </button>
          )}
          <label>
            Restore a backup (.dsb)
            <input
              type="file"
              accept=".dsb"
              onClick={startFilePick}
              onChange={e => {
                restore(e.target.files?.[0])
                e.target.value = ''
              }}
            />
          </label>
        </form>
      ) : edit ? (
        <form onSubmit={submit}>
          <label>
            Title
            <input
              value={edit.title}
              autoComplete="off"
              onChange={e => setEdit({ ...edit, title: e.target.value })}
              required
            />
          </label>
          <label>
            Folder
            <select
              value={edit.folder}
              onChange={e => setEdit({ ...edit, folder: e.target.value as V.Item['folder'] })}
            >
              <option>Personal</option>
              <option>Office</option>
            </select>
          </label>
          {FIELDS[edit.kind].map(f => {
            const secret = /Password|PIN/.test(f)
            return (
              <div key={f} className="field-row">
                <label>
                  {f}
                  <input
                    type={secret ? 'password' : 'text'}
                    autoComplete="off"
                    value={edit.fields[f] ?? ''}
                    onChange={e => setEdit({ ...edit, fields: { ...edit.fields, [f]: e.target.value } })}
                  />
                </label>
                {secret && edit.fields[f] && (
                  <button type="button" onClick={() => copySecret(edit.fields[f], f)}>
                    Copy
                  </button>
                )}
              </div>
            )
          })}
          <button disabled={busy}>Save</button>
          <button type="button" onClick={() => setEdit(null)}>
            Cancel
          </button>
        </form>
      ) : view === 'security' ? (
        <section>
          <nav>
            <button onClick={() => { setView('vault'); setPw(''); setNewPw(''); setNewPw2('') }}>
              Back to vault
            </button>
          </nav>
          <h2>Security settings</h2>
          <form onSubmit={handleChangePassword}>
            <h3>Change master password</h3>
            <label>
              Current master password
              <input
                type="password"
                autoComplete="current-password"
                value={pw}
                onChange={e => setPw(e.target.value)}
                required
              />
            </label>
            <label>
              New master password
              <input
                type="password"
                autoComplete="new-password"
                value={newPw}
                onChange={e => setNewPw(e.target.value)}
                required
              />
            </label>
            {newPw && (
              <p className={`strength s${newPwCheck.score}`}>
                Strength: <strong>{newPwCheck.label}</strong>
                {newPwCheck.issues.length > 0 ? ` — ${newPwCheck.issues[0]}` : ''}
              </p>
            )}
            <label>
              Repeat new master password
              <input
                type="password"
                autoComplete="new-password"
                value={newPw2}
                onChange={e => setNewPw2(e.target.value)}
                required
              />
            </label>
            <button disabled={busy}>Update password</button>
          </form>

          <h3>Passkey unlock (WebAuthn PRF)</h3>
          {isWebAuthnSupported() ? (
            passkeyOn ? (
              <button type="button" disabled={busy} onClick={disablePasskey}>
                Remove passkey unlock
              </button>
            ) : (
              <p>
                Enter your current master password above, then:{' '}
                <button type="button" disabled={busy} onClick={enrollPasskey}>
                  Enable passkey unlock
                </button>
              </p>
            )
          ) : (
            <p>Passkeys are not supported in this browser.</p>
          )}
        </section>
      ) : (
        <>
          <nav>
            <button onClick={() => setEdit(blank('password'))}>Add password</button>
            <button onClick={() => setEdit(blank('pin'))}>Add PIN</button>
            <button onClick={() => setEdit(blank('bank'))}>Add bank details</button>
            <button onClick={() => { setView(trash ? 'vault' : 'trash'); setPw('') }}>
              {trash ? 'Back to vault' : 'Open Trash'}
            </button>
            <button onClick={() => { setView('security'); setPw('') }}>Security</button>
            <button onClick={() => act(async () => download(await V.backup(keys), 'docsecurity-backup.dsb'))}>
              Export backup
            </button>
          </nav>
          <label>
            Import a PDF
            <input
              type="file"
              accept="application/pdf"
              onClick={startFilePick}
              onChange={e => {
                addDocument(e.target.files?.[0], 'PDF')
                e.target.value = ''
              }}
            />
          </label>
          <label>
            Import a photo or image (JPG, PNG, WebP)
            <input
              type="file"
              accept="image/jpeg,image/png,image/webp"
              onClick={startFilePick}
              onChange={e => {
                addDocument(e.target.files?.[0], 'image')
                e.target.value = ''
              }}
            />
          </label>
          <label>
            Search
            <input value={q} autoComplete="off" onChange={e => setQ(e.target.value)} />
          </label>
          {trash && (
            <label>
              Master password (needed to delete for good)
              <input
                type="password"
                autoComplete="current-password"
                value={pw}
                onChange={e => setPw(e.target.value)}
              />
            </label>
          )}
          <ul>
            {shown.map(i => (
              <li key={i.id}>
                <strong>{i.title}</strong>
                <span>{i.folder}</span>
                {trash ? (
                  <>
                    <button onClick={() => mark(i)}>Restore</button>
                    <button onClick={() => destroy(i)}>Delete for good</button>
                  </>
                ) : (
                  <>
                    <button onClick={() => setEdit(i)}>
                      {i.kind === 'file' ? 'Edit' : 'View or edit'}
                    </button>
                    {i.kind === 'file' && (
                      <button onClick={() => downloadDocument(i)}>
                        {i.mimeType?.startsWith('image/') ? 'Download image' : 'Download PDF'}
                      </button>
                    )}
                    <button onClick={() => mark(i, Date.now())}>Move to Trash</button>
                  </>
                )}
              </li>
            ))}
          </ul>
          {!shown.length && (
            <p>{trash ? 'Trash is empty.' : 'Nothing here yet. Add an item, PDF, or photo.'}</p>
          )}
          {trash && <button onClick={wipeAll}>Delete entire vault</button>}
        </>
      )}
    </main>
  )
}

createRoot(document.getElementById('root')!).render(<App />)
```
