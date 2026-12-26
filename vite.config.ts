/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import type { Plugin } from 'vite'

// Origin of the optional TLS backend (set VITE_API_URL at build time).
const apiOrigin = (() => {
  try {
    return process.env.VITE_API_URL ? new URL(process.env.VITE_API_URL).origin : ''
  } catch {
    return ''
  }
})()

// Strict CSP, injected only into production builds (the dev server needs inline scripts).
const CSP = [
  "default-src 'self'",
  "script-src 'self' https://gc.zgo.at",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://brevitech.goatcounter.com",
  "font-src 'self'",
  `connect-src 'self' https://api.github.com https://raw.githubusercontent.com https://api.securityscorecards.dev https://api.deps.dev https://api.osv.dev https://huggingface.co https://*.hf.co https://brevitech.goatcounter.com${apiOrigin ? ' ' + apiOrigin : ''}`,
  "worker-src 'self' blob:",
  "frame-src 'self' about:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'none'",
].join('; ')

const cspPlugin = (): Plugin => ({
  name: 'inject-csp',
  apply: 'build',
  transformIndexHtml: (html) =>
    html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`),
})

// Relative base so the build works on any GitHub Pages path (or a custom domain).
export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss(), cspPlugin()],
  worker: { format: 'es' },
  build: { target: 'es2022', sourcemap: false },
  test: { environment: 'node', include: ['tests/**/*.test.ts'] },
})
