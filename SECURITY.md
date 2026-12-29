# Security Policy

## Reporting a Vulnerability
Do **not** open a public GitHub issue for security vulnerabilities.
Use GitHub's **Private vulnerability reporting** (Security tab -> Advisories -> Report a vulnerability) or contact the repository owner privately.

Include:
- Steps to reproduce or a proof of concept
- Affected file(s) and browser/OS version
- Expected vs. actual security impact

## Threat Model & Limits
- `docSecurity` is a client-side encrypted vault running in your browser. It has **not** undergone a third-party cryptographic audit.
- **Hosting headers matter:** `public/_headers` (HSTS, `frame-ancestors 'none'`, `X-Frame-Options`, `Permissions-Policy`, COOP/CORP) is enforced by **Cloudflare Pages** (and Netlify), **not** GitHub Pages. For strongest browser protection, deploy via Cloudflare Pages.
- **Compromised device / browser extensions:** Malware, malicious browser extensions, or a compromised host serving modified JS can read secrets while the vault is unlocked.
- **Unencrypted downloads:** Exported PDFs are saved in plaintext on your device.
- **Backups:** Clearing browser storage erases the local vault. Keep encrypted `.dsb` backups stored safely offline.
