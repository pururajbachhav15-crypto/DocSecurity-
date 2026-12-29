import { createHash } from 'node:crypto'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'

const csp =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'"

function sriPlugin(): Plugin {
  return {
    name: 'sri-sha384',
    apply: 'build',
    enforce: 'post',
    transformIndexHtml(html, ctx) {
      const bundle = ctx.bundle
      if (!bundle) return html
      const hashes = new Map<string, string>()
      for (const [fileName, chunk] of Object.entries(bundle)) {
        const raw =
          chunk.type === 'chunk'
            ? chunk.code
            : typeof chunk.source === 'string'
              ? chunk.source
              : chunk.source
        const digest = createHash('sha384').update(raw).digest('base64')
        hashes.set(fileName, `sha384-${digest}`)
      }
      return html.replace(
        /<(script|link)\b([^>]*?)\b(src|href)="(\.?\/)?([^"]+)"([^>]*)>/gi,
        (match, tag, before, attr, prefix, path, after) => {
          const integrity = hashes.get(path)
          if (!integrity || /\bintegrity=/i.test(match)) return match
          const cross = /\bcrossorigin=/i.test(match) ? '' : ' crossorigin="anonymous"'
          return `<${tag}${before}${attr}="${prefix ?? ''}${path}" integrity="${integrity}"${cross}${after}>`
        },
      )
    },
  }
}

export default defineConfig({
  base: './',
  plugins: [
    react(),
    {
      name: 'csp',
      apply: 'build',
      transformIndexHtml: () => [
        {
          tag: 'meta',
          attrs: { 'http-equiv': 'Content-Security-Policy', content: csp },
          injectTo: 'head-prepend',
        },
      ],
    },
    sriPlugin(),
  ],
})
