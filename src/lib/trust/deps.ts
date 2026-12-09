// Extract pinned dependencies from manifests and lock files, for OSV lookups.
export interface Dep {
  ecosystem: 'npm' | 'PyPI' | 'Go' | 'crates.io'
  name: string
  version: string
  file: string
}

const MAX_DEPS = 1000

export function isManifest(path: string) {
  const n = (path.split('/').pop() ?? '').toLowerCase()
  return n === 'package-lock.json' || n === 'package.json' || n === 'go.mod' || n === 'cargo.lock' || /^requirements[\w.-]*\.txt$/.test(n)
}

function parseNpmLock(text: string, file: string): Dep[] {
  const j = JSON.parse(text)
  const out: Dep[] = []
  if (j.packages) {
    for (const [k, v] of Object.entries(j.packages as Record<string, { version?: string; link?: boolean }>)) {
      if (!k || v.link || !v.version) continue
      const name = k.slice(k.lastIndexOf('node_modules/') + 'node_modules/'.length)
      out.push({ ecosystem: 'npm', name, version: v.version, file })
    }
  } else if (j.dependencies) {
    const walk = (deps: Record<string, { version?: string; dependencies?: Record<string, unknown> }>) => {
      for (const [name, v] of Object.entries(deps)) {
        if (v.version && /^\d/.test(v.version)) out.push({ ecosystem: 'npm', name, version: v.version, file })
        if (v.dependencies) walk(v.dependencies as never)
      }
    }
    walk(j.dependencies)
  }
  return out
}

function parsePackageJson(text: string, file: string): Dep[] {
  const j = JSON.parse(text)
  const out: Dep[] = []
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, spec] of Object.entries((j[key] ?? {}) as Record<string, string>)) {
      // Only exact or caret/tilde versions; use the floor as an approximation.
      const m = typeof spec === 'string' && /^[~^=]?\s*(\d+\.\d+\.\d+(?:-[\w.]+)?)$/.exec(spec.trim())
      if (m) out.push({ ecosystem: 'npm', name, version: m[1], file })
    }
  }
  return out
}

function parseRequirements(text: string, file: string): Dep[] {
  const out: Dep[] = []
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+_-]+)/.exec(line)
    if (m) out.push({ ecosystem: 'PyPI', name: m[1], version: m[2], file })
  }
  return out
}

function parseGoMod(text: string, file: string): Dep[] {
  const out: Dep[] = []
  let inBlock = false
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\/\/.*$/, '').trim()
    if (/^require\s*\($/.test(line)) inBlock = true
    else if (inBlock && line === ')') inBlock = false
    else {
      const m = (inBlock ? /^(\S+)\s+(v\S+)/ : /^require\s+(\S+)\s+(v\S+)/).exec(line)
      if (m) out.push({ ecosystem: 'Go', name: m[1], version: m[2], file })
    }
  }
  return out
}

function parseCargoLock(text: string, file: string): Dep[] {
  const out: Dep[] = []
  for (const block of text.split('[[package]]').slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1]
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1]
    const local = !/^source\s*=/m.test(block)
    if (name && version && !local) out.push({ ecosystem: 'crates.io', name, version, file })
  }
  return out
}

/** Collect dependencies. A package.json is used only when no lock file sits beside it. */
export function collectDeps(files: { path: string; text: string }[]): Dep[] {
  const locks = new Set(files.filter((f) => /package-lock\.json$/i.test(f.path)).map((f) => f.path.replace(/package-lock\.json$/i, '')))
  const out: Dep[] = []
  for (const f of files) {
    const n = (f.path.split('/').pop() ?? '').toLowerCase()
    if (/(^|\/)node_modules\//.test(f.path)) continue
    try {
      if (n === 'package-lock.json') out.push(...parseNpmLock(f.text, f.path))
      else if (n === 'package.json' && !locks.has(f.path.slice(0, -'package.json'.length))) out.push(...parsePackageJson(f.text, f.path))
      else if (/^requirements[\w.-]*\.txt$/.test(n)) out.push(...parseRequirements(f.text, f.path))
      else if (n === 'go.mod') out.push(...parseGoMod(f.text, f.path))
      else if (n === 'cargo.lock') out.push(...parseCargoLock(f.text, f.path))
    } catch {
      /* malformed manifest: skip */
    }
  }
  const seen = new Set<string>()
  return out.filter((d) => {
    const k = `${d.ecosystem}:${d.name}@${d.version}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  }).slice(0, MAX_DEPS)
}
