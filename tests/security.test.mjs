
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const root = resolve(import.meta.dirname ?? new URL('.', import.meta.url).pathname, '..')
const headers = readFileSync(resolve(root, 'public/_headers'), 'utf8')
const securityYml = readFileSync(resolve(root, '.github/workflows/security.yml'), 'utf8')
const pagesYml = readFileSync(resolve(root, '.github/workflows/pages.yml'), 'utf8')
const vaultTs = readFileSync(resolve(root, 'src/vault.ts'), 'utf8')
const appTsx = readFileSync(resolve(root, 'src/App.tsx'), 'utf8')
const securityTs = readFileSync(resolve(root, 'src/security.ts'), 'utf8')
const viteCfg = readFileSync(resolve(root, 'vite.config.ts'), 'utf8')

test('public/_headers includes hardened security headers', () => {
  for (const required of [
    'Content-Security-Policy:',
    "frame-ancestors 'none'",
    "default-src 'none'",
    'Strict-Transport-Security:',
    'includeSubDomains',
    'X-Content-Type-Options: nosniff',
    'X-Frame-Options: DENY',
    'Referrer-Policy: no-referrer',
    'Permissions-Policy:',
    'Cross-Origin-Opener-Policy: same-origin',
    'Cross-Origin-Resource-Policy: same-origin',
  ]) {
    assert.ok(headers.includes(required), `Missing header directive: ${required}`)
  }
})

test('vite.config.ts enables SHA-384 SRI and relative base', () => {
  assert.ok(viteCfg.includes('sha384-'), 'SRI plugin must generate sha384 hashes')
  assert.ok(viteCfg.includes("base: './'"), 'base should be relative for Pages deployment')
})

test('GitHub workflows follow least privilege and avoid @main actions', () => {
  assert.ok(securityYml.includes('permissions:\n  contents: read'))
  assert.ok(!securityYml.includes('@main'), 'Actions must not track @main')
  assert.ok(securityYml.includes('npm audit --audit-level=high'))
  assert.ok(securityYml.includes('github/codeql-action'))
  assert.ok(pagesYml.includes('actions/deploy-pages@v4'))
})

test('vault.ts enforces DSB1 binary backups, KDF metadata, zeroing, HKDF salt, and document magic checks', () => {
  assert.ok(vaultTs.includes('packDsbBinary'))
  assert.ok(vaultTs.includes('unpackDsbBinary'))
  assert.ok(vaultTs.includes('validateKdfParams'))
  assert.ok(vaultTs.includes('safeJsonParse'))
  assert.ok(vaultTs.includes('changePassword'))
  assert.ok(vaultTs.includes('docSecurity:hkdf:v1'))
  assert.ok(vaultTs.includes('detectDocumentType'))
  assert.ok(vaultTs.includes('finally {'))
  assert.ok(vaultTs.includes('dk.fill(0)'))
})

test('App.tsx guards mobile file pickers and supports PDF and image uploads', () => {
  assert.ok(appTsx.includes('pickingFile'))
  assert.ok(appTsx.includes('visibilitychange'))
  assert.ok(appTsx.includes('pagehide'))
  assert.ok(appTsx.includes('evaluatePassword'))
  assert.ok(appTsx.includes('sanitizeDocumentFilename'))
  assert.ok(appTsx.includes('detectDocumentType'))
  assert.ok(appTsx.includes('image/jpeg,image/png,image/webp'))
  assert.ok(!appTsx.includes('image/svg'), 'SVG uploads must not be allowed')
  assert.ok(appTsx.includes('copySecret'))
  assert.ok(appTsx.includes('unlockPasskey'))
})

test('security.ts guards prototype pollution and validates PDF and image magic bytes', () => {
  assert.ok(securityTs.includes("'__proto__'"))
  assert.ok(securityTs.includes("'constructor'"))
  assert.ok(securityTs.includes("'prototype'"))
  assert.ok(securityTs.includes('DSB_MAGIC'))
  assert.ok(securityTs.includes('0x25'))
  assert.ok(securityTs.includes('image/jpeg'))
  assert.ok(securityTs.includes('image/png'))
  assert.ok(securityTs.includes('image/webp'))
})
```
