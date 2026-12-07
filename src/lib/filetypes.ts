// Which files the scanner reads. Everything else is skipped with a reason.
const CODE_EXT = [
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte',
  'py', 'pyi', 'java', 'kt', 'kts', 'scala', 'groovy', 'go', 'rs', 'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'hh', 'hxx',
  'cs', 'fs', 'vb', 'rb', 'php', 'swift', 'm', 'mm', 'dart', 'ex', 'exs', 'erl', 'clj', 'lua', 'pl', 'pm', 'r', 'jl',
  'sh', 'bash', 'zsh', 'ps1', 'psm1', 'sol', 'zig', 'nim', 'hs', 'ml',
]
const CONFIG_EXT = [
  'json', 'yaml', 'yml', 'toml', 'xml', 'ini', 'cfg', 'conf', 'cnf', 'properties', 'gradle', 'tf', 'hcl', 'nix',
  'pem', 'crt', 'cer', 'pub', 'csr', 'lock', 'mod', 'sum', 'txt',
]
const NAMES = new Set([
  'dockerfile', 'containerfile', 'makefile', 'cmakelists.txt', 'nginx.conf', 'httpd.conf', 'ssl.conf', 'openssl.cnf',
  'sshd_config', 'ssh_config', 'gemfile', 'pipfile', 'requirements.txt', 'go.mod', 'cargo.toml', 'package.json', 'pom.xml',
  'build.gradle', 'haproxy.cfg', 'caddyfile', 'envoy.yaml', 'authorized_keys', 'known_hosts',
])
const SUPPORTED = new Set([...CODE_EXT, ...CONFIG_EXT])

// Directories skipped by default (vendored code, build output, VCS internals).
export const DEFAULT_SKIP_DIRS = [
  'node_modules', '.git', 'dist', 'build', 'out', 'target', 'vendor', '.venv', 'venv', '__pycache__', '.next',
  '.nuxt', 'coverage', '.idea', '.vscode', 'bower_components', '.gradle', 'Pods', '.terraform',
]
// Lock files and minified bundles add noise and huge volume.
const SKIP_NAMES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'cargo.lock', 'poetry.lock', 'composer.lock', 'go.sum', 'gemfile.lock'])

export const LIMITS = {
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 200 * 1024 * 1024,
  maxFiles: 25_000,
  maxZipBytes: 100 * 1024 * 1024,
  maxZipRatio: 100,
  maxLineLength: 4000,
  githubMaxFiles: 3000,
  githubMaxBytes: 60 * 1024 * 1024,
}

export function skipReason(path: string, size: number, includeVendor = false): string | null {
  const parts = path.split('/').filter(Boolean)
  const name = (parts[parts.length - 1] ?? '').toLowerCase()
  if (!includeVendor && parts.slice(0, -1).some((d) => DEFAULT_SKIP_DIRS.includes(d))) return 'vendored or build directory'
  if (name.startsWith('.env')) return 'environment file (never read)'
  if (SKIP_NAMES.has(name)) return 'lock file'
  if (/\.min\.(js|css)$/.test(name)) return 'minified bundle'
  const ext = name.includes('.') ? name.slice(name.lastIndexOf('.') + 1) : ''
  if (!NAMES.has(name) && !SUPPORTED.has(ext)) return 'unsupported file type'
  if (size > LIMITS.maxFileBytes) return 'file larger than 2 MB'
  return null
}

export function isZip(name: string) {
  return /\.zip$/i.test(name)
}
