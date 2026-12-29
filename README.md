# docSecurity

Client-side encrypted vault (Argon2id + HKDF-SHA256 + AES-256-GCM) with versioned binary backups (`.dsb`), strict CSP/SRI, and optional WebAuthn PRF passkey unlock.

## Run Locally
```bash
npm install
npm test
npm run dev
```

## Build & Deploy
- **Cloudflare Pages (Recommended for full HTTP security headers):** Run `npm run build` and deploy `dist/` (reads `public/_headers` automatically).
- **GitHub Pages (Clean `main` branch):** Go to **Settings -> Pages -> Source -> GitHub Actions**. `.github/workflows/pages.yml` builds and deploys `dist/` automatically without committing `dist/` or `/docs` to `main`.
  - *Note:* GitHub Pages ignores `public/_headers`, so `frame-ancestors 'none'`, `X-Frame-Options`, `Permissions-Policy`, COOP/CORP, and HSTS headers are only enforced on Cloudflare Pages.

## Security Features Included
- **Vault & Backup Hardening:** Versioned KDF metadata (`v: 1`), `DSB1` binary backup container (with validated legacy JSON fallback), strict restore schema validation, prototype-pollution protection, domain-separated HKDF salt, raw key zeroization in `finally` blocks, and master password rotation (`Security -> Change master password`).
- **Runtime Protection:** 60s idle auto-lock, immediate lock on tab hide/page hide, password strength enforcement, 20s clipboard auto-clear for copied secrets, `%PDF-` magic-byte verification, sanitized PDF filenames, and explicit warning before downloading unencrypted PDFs.
- **Headers & Integrity:** Hardened `public/_headers` plus build-time SHA-384 Subresource Integrity (`vite.config.ts`).
- **CI/CD & Testing:** Least-privilege `.github/workflows/security.yml` (Gitleaks, `npm audit`, Node tests, CodeQL, ZAP), `.github/dependabot.yml`, and `SECURITY.md`.
- **Advanced Layer:** Optional WebAuthn PRF passkey unlock on supported browsers/authenticators.

## Limits
See `SECURITY.md`. Not third-party audited. Clearing browser data erases the vault, so keep `.dsb` backups offline. Downloaded PDFs are not encrypted.
