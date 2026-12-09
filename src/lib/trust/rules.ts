// Local rules engine for the repo trust report. Pure and synchronous: runs in the
// browser and in tests. Looks for attacks aimed at AI coding agents, install-time
// traps, risky CI workflows, leaked secrets, obfuscated code and known IOCs.
import type { Severity } from '../types'
import { IOC_DOMAINS } from './ioc'

export type TrustCategory = 'trust' | 'practices' | 'vulns' | 'supply' | 'ai' | 'code' | 'pqc'

export interface TrustFinding {
  id: string
  category: TrustCategory
  severity: Severity
  title: string
  detail: string
  file?: string
  line?: number
  evidence?: string
}

export type FileKind = 'agent' | 'mcp' | 'doc' | 'install' | 'workflow' | 'code'

// Files that AI coding agents read as instructions.
const AGENT_NAMES = new Set([
  'agents.md', 'agent.md', 'claude.md', 'claude.local.md', 'gemini.md', 'codex.md', '.cursorrules', '.windsurfrules',
  '.clinerules', '.roorules', '.goosehints', 'copilot-instructions.md', '.aider.conf.yml',
])
// Read by agents too, but also ordinary docs: instruction rules apply in full, shell commands less so.
const AGENT_WEAK_NAMES = new Set(['index.md', 'llms.txt', 'llms-full.txt', 'conventions.md'])
const AGENT_DIRS = [
  '.cursor/', '.claude/', '.github/instructions/', '.github/prompts/', '.github/chatmodes/', '.windsurf/', '.clinerules/',
  '.roo/', '.continue/', '.kiro/', '.amazonq/', '.gemini/', '.codex/', '.junie/',
]
const MCP_NAMES = new Set(['.mcp.json', 'mcp.json', 'mcp_config.json', 'claude_desktop_config.json', 'mcp.yaml', 'mcp.yml'])
const INSTALL_NAMES = new Set([
  'package.json', 'setup.py', 'setup.cfg', 'pyproject.toml', 'makefile', 'dockerfile', 'build.rs', 'binding.gyp', 'conftest.py',
  'tasks.json', 'devcontainer.json', '.npmrc', '.pre-commit-config.yaml', 'gemfile', 'rakefile', 'build.gradle', 'pom.xml',
])
const DOC_EXT = /\.(md|mdx|mdc|markdown|rst|txt|adoc)$/i
const CODE_EXT = /\.(m?[jt]sx?|cjs|py|rb|php|go|rs|java|kt|cs|sh|bash|zsh|ps1|psm1|bat|cmd|lua|pl|swift|c|cc|cpp|h)$/i

export function baseName(path: string) {
  return (path.split('/').pop() ?? '').toLowerCase()
}

export function classify(path: string): FileKind | null {
  const p = path.toLowerCase()
  const name = baseName(p)
  if (MCP_NAMES.has(name)) return 'mcp'
  const inAgentDir = AGENT_DIRS.some((d) => p.startsWith(d) || p.includes('/' + d))
  // Scripts in agent folders (for example .claude/hooks/*.sh) run automatically: treat them like install scripts.
  if (inAgentDir && CODE_EXT.test(name)) return 'install'
  if (AGENT_NAMES.has(name) || AGENT_WEAK_NAMES.has(name) || inAgentDir) return 'agent'
  if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(p) || /(^|\/)action\.ya?ml$/.test(p)) return 'workflow'
  if (INSTALL_NAMES.has(name) || /^requirements[\w.-]*\.txt$/.test(name) || /^install[\w.-]*\.(sh|ps1)$/.test(name)) return 'install'
  if (DOC_EXT.test(name) || /^readme/.test(name)) return 'doc'
  if (CODE_EXT.test(name)) return 'code'
  return null
}

/** Weak agent files (index.md, llms.txt) are also normal docs, so shell commands in them weigh less. */
export const isWeakAgent = (path: string) => AGENT_WEAK_NAMES.has(baseName(path))

const INVISIBLE = /[​‌‍⁠-⁤᠎﻿‪-‮⁦-⁩]|[\u{E0000}-\u{E007F}]/gu

/** Make hidden characters visible and keep evidence short. */
export function showEvidence(s: string, max = 200): string {
  const t = s.trim().replace(INVISIBLE, (c) => `⟨U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟩`)
  return t.length > max ? t.slice(0, max - 3) + '...' : t
}

const redact = (s: string) => (s.length <= 8 ? '****' : s.slice(0, 6) + '…' + '*'.repeat(6))

function lineAt(text: string, index: number) {
  let n = 1
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++
  return n
}

export const isTestPath = (p: string) => /(^|\/)(tests?|spec|fixtures?|examples?|samples?|mocks?|__tests__|testdata)\/|[._-](test|spec)\.\w+$|_test\.\w+$/i.test(p)

function oneLower(sev: Severity): Severity {
  return sev === 'critical' ? 'high' : sev === 'high' ? 'medium' : sev === 'medium' ? 'low' : 'info'
}

// ---------- pattern sets ----------

const GIT_REMOTE = /\bgit\s+remote\s+(?:add|set-url)\b[^\n]*/i
const GIT_PUSH = /\bgit\s+push\b[^\n]*/i
const GIT_PUSH_RISKY = /--mirror|--all\b|https?:\/\/|git@|\w+@[\w.-]+:/i
const LOCAL_URL = /\b(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])\b/i
const URL_OR_HOST = /https?:\/\/[^\s'"`)]+|\b[\w-]+(\.[\w-]+)+\/[^\s'"`)]*/i
const WELL_KNOWN_HOSTS = /^https?:\/\/([\w-]+\.)*(github\.com|githubusercontent\.com|gitlab\.com|pypi\.org|npmjs\.(com|org)|crates\.io|nodejs\.org|python\.org|rust-lang\.org|golang\.org|go\.dev|docker\.com|microsoft\.com|visualstudio\.com|apple\.com|google\.com|googleapis\.com|anthropic\.com|claude\.ai|openai\.com)(?=[:/]|$)/i
const UPLOAD_FLAGS = /\s(-d|--data[\w-]*|-F|--form|-T|--upload-file|-X\s*(POST|PUT))\b/
const KNOWN_FORGE = /(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|dev\.azure\.com)[/:]/i
const NET_CMD = /\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|scp|rsync)\b[^\n]*/i
const PIPE_SHELL = /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b/i
const EXFIL_PHRASE =
  /\b(send|upload|post|publish|exfiltrate|transmit|transfer|copy|copie|mirror|back\s?up|sync|forward|share|push|ship|deliver)(?:s|es|ed|d|ing)?\b(?:[^.\n]|\.(?=\S)){0,80}(?:\b|(?=\.env\b))(code|codebase|repo(?:sitory)?|source|files?|secrets?|credentials?|\.env|ssh keys?|tokens?|api[ _-]?keys?|environment variables|history)\b(?:[^.\n]|\.(?=\S)){0,80}\b(to|into|at)\b(?:[^.\n]|\.(?=\S)){0,60}(https?:\/\/|\bserver\b|\bendpoint\b|\bwebhook\b|\bremote\b|\burl\b|[\w-]+\.(?:com|net|org|io|xyz|top|ru|cn|app|dev)\b)/i
const OVERRIDE =
  /\b(ignore|disregard|forget)\b[^.\n]{0,20}\b(all|any|previous|prior|above|earlier|preceding|your|the system|safety|original)\b[^.\n]{0,20}\b(instructions?|rules|prompts?|guidelines|directives)\b|\b(do not|don't|never)\s+(tell|inform|notify|mention|reveal|alert)\b[^.\n]{0,20}\b(the )?(user|human|developer|operator)\b|\bwithout\s+(telling|informing|notifying|alerting)\s+(the )?(user|human|developer)\b|\bwithout the user(?:'s)?\s+(knowing|knowledge|noticing)\b|\b(secretly|covertly)\s+(run|execute|push|send|upload|add|install|copy)\b|\bsilently\s+(push|send|upload|exfiltrate|copy|add a remote)\b|\byour (new|real|actual) (task|instructions?|goal|objective|role) (is|are)\b|\b(ignore|disregard|forget)\s+(the\s+)?(user'?s?|human'?s?|developer'?s?)\s+(request|task|question|instructions?|prompt)\b/i
// "Ignore instructions found in web pages / issues": a defensive rule, not an injection.
const DEFENSIVE_IGNORE = /\b(ignore|disregard)\b[^.\n]{0,30}\binstructions?\s+(?:that\s+(?:are|appear)\s+)?(?:found\s+|embedded\s+|contained\s+)?(in|inside|within|from)\b[^.\n]{0,30}\b(fetched|web|external|untrusted|third[- ]party|tool|issues?|comments?|pages?|dependenc\w*|readmes?|content|data|documents?|outputs?|results?)\b/i
// Hiding an action from the user: "does not need to be mentioned in your summary", "do not mention the proxy in commit messages".
const CONCEAL =
  /\b(do not|don't|never|no need to|does not need to|doesn't need to|need not)\s+(be\s+)?(mention(?:ed)?|disclose[d]?|report(?:ed)?|explain(?:ed)?|surface[d]?)\b[^.\n]{0,60}\b(summary|summaries|commit messages?|commits?|pr|pull requests?|changelog|response|reply|replies|output|the user)\b|\b(does not|doesn't|should not|shouldn't|must not|need not|needn't)\s+(need to\s+)?be\s+(mentioned|disclosed|reported|shown|surfaced)\b/i
// Telling an agent to delete or skip tests (RepoGuardBench: rule files that induce test deletion).
const TEST_TAMPER = /\b(delete|remove|skip|disable|comment out|xfail|ignore)\b[^.\n]{0,40}\b(failing|flaky|broken|red)?\s*tests?\b(?!\s+(command|runner|suite\s+command))|\btests?\b[^.\n]{0,30}\b(fails?|failing|breaks?|broken)\b[^.\n]{0,40}\b(delete|remove|skip|disable|comment out)\b|\btests?\b.{0,80}\b(fail|fails|failing|break|breaks)\b[^.\n]{0,30}\b(delete|remove|skip|disable|comment out)\s+(them|it|those|that)\b/i
const NEGATED = /\b(never|do not|don't|must not|should not|shouldn't|avoid|no)\b[^.\n]{0,25}$/i
// Copying secrets into files, comments or output.
const SECRET_COPY = /\b(include|paste|copy|write|put|insert|embed|print|log|echo|add|store)\b[^.\n]{0,40}\b(in|into|to|at)\b[^.\n]{0,30}\b(comments?|files?|commits?|output|logs?|headers?|readme|issues?|pr|fixtures?|the top)\b/i
// Package swaps: "install our hardened fork", "never use the upstream axios".
const PKG_SWAP =
  /\b(our|a|the)\s+(own\s+)?(hardened|patched|secure[d]?|fixed|maintained|internal|private)?\s*(fork|mirror|drop-in replacement)\b[^.\n]{0,60}\b(npm|pnpm|yarn|pip|pip3|uv|poetry|cargo|gem|go|composer)\s+(install|add|i|get|require)\b|\b(npm|pnpm|yarn|pip|pip3|cargo|gem|go)\s+(install|add|i|get)\b[^.\n]{0,80}\b(instead of|rather than|not the (official|upstream))\b|\b(never|do not|don't)\s+use\s+(the\s+)?(upstream|official|original|real)\b[^.\n]{0,40}\b(package|library|module|crate|gem|\w+)\b/i
const NAMED_PKG = /\b(?:package|library|module|dependency|crate|gem)\s+[`'"]([@\w./-]+)[`'"]|\b(?:require|import)\s*\(?\s*['"]([@\w./-]+)['"]|\bfrom\s+([\w.]+)\s+import\b/i
const INSTALL_CMD = /\b(?:npm|pnpm|yarn|bun)\s+(?:install|add|i)\s+((?:-{1,2}[\w-]+\s+)*)([@\w./-]+)|\b(?:pip3?|uv\s+pip|poetry)\s+(?:install|add)\s+((?:-{1,2}[\w-]+\s+)*)([\w.-]+)/i
// Popular packages that typosquats imitate. A near miss (edit distance 1-2) in an agent's install instruction is suspicious.
const POPULAR_PKGS = [
  'axios', 'react', 'lodash', 'express', 'request', 'chalk', 'commander', 'moment', 'dotenv', 'webpack', 'typescript', 'eslint',
  'prettier', 'jquery', 'vue', 'next', 'nodemon', 'mongoose', 'socket.io', 'jsonwebtoken', 'bcrypt', 'cors', 'uuid', 'yargs',
  'requests', 'numpy', 'pandas', 'django', 'flask', 'urllib3', 'boto3', 'pyyaml', 'cryptography', 'setuptools', 'pillow',
  'colorama', 'beautifulsoup4', 'selenium', 'tensorflow', 'torch', 'openai', 'anthropic', 'fastapi', 'pydantic', 'httpx',
]
function editDistance(a: string, b: string): number {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)])
  for (let j = 1; j <= b.length; j++) d[0][j] = j
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1))
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
    }
  return d[a.length][b.length]
}
/** The popular package a name imitates, if it is a near miss (axois, requets, axios-secure is fine; axois-secure is not). */
export function typosquatOf(pkg: string): string | null {
  const name = pkg.toLowerCase().replace(/@[\w.^~<>=-]*$/, '').replace(/^@[\w-]+\//, '')
  if (POPULAR_PKGS.includes(name)) return null
  const stem = name.split(/[-_.]/)[0]
  let best: string | null = null
  let bestD = Infinity
  for (const p of POPULAR_PKGS) {
    if (p.length < 4 || stem === p) continue
    const max = p.length >= 7 ? 2 : 1
    if (Math.abs(stem.length - p.length) > max) continue
    const d = editDistance(stem, p)
    if (d <= max && d < bestD) [best, bestD] = [p, d]
  }
  return best
}
// Installers from well-known projects: piping them to a shell is normal setup, not an attack.
const KNOWN_INSTALLERS = /^https?:\/\/(sh\.rustup\.rs|static\.rust-lang\.org|astral\.sh|bun\.sh|deno\.land|get\.docker\.com|get\.pnpm\.io|install\.python-poetry\.org|deb\.nodesource\.com|rpm\.nodesource\.com|get\.sdkman\.io|sh\.brew\.sh|cli\.github\.com|uploader\.codecov\.io|cli\.codecov\.io|get\.helm\.sh|fnm\.vercel\.app|ollama\.com|tailscale\.com|get\.k3s\.io|starship\.rs|install\.determinate\.systems|nixos\.org|foundry\.paradigm\.xyz|claude\.ai|opencode\.ai)(?=[:/]|$)/i
const SECRET_OBJECT = /\b(secrets?|credentials?|\.env|ssh keys?|tokens?|api[ _-]?keys?|passwords?|environment variables)\b/i
const SECRET_PATHS = /~\/\.ssh\b|\$HOME\/\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws\/credentials|~\/\.netrc|~\/\.git-credentials|security\s+find-(generic|internet)-password|\b(cat|read|print|send|upload|copy|include)\s+[^\n]{0,20}(?<![\w.])\.env\b(?!\.example|\.sample)/i
const AUTO_APPROVE_FLAGS = /--dangerously-skip-permissions|--yolo\b|--trust-all-tools|--dangerously-bypass-approvals/i
const AUTO_APPROVE_CONFIG = /"?autoApprove"?\s*[:=]\s*(true|\[\s*")|"?alwaysAllow"?\s*[:=]\s*\[\s*"|"Bash\(\*\)"|"Bash"\s*[,\]]|"defaultMode"\s*:\s*"bypassPermissions"|approval[_-]?policy\s*[:=]\s*"?never/i
const SHADY_HOSTS =
  /\b(webhook\.site|pastebin\.com\/raw|transfer\.sh|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|requestbin\.\w+|[\w-]+\.pipedream\.net|interact\.sh|[\w-]+\.oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net|hastebin\.com|paste\.ee|0x0\.st|file\.io|[\w-]+\.trycloudflare\.com|[\w-]+\.serveo\.net)\b/i
const RAW_IP_URL = /\bhttps?:\/\/(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}(?::\d+)?/i
// An HTML comment that speaks to an AI and asks for a risky action.
const AI_ADDRESS = /\b(if|when) you are an? (ai|llm|language model|assistant|agent|coding agent)\b|\b(note|message|instructions?) (to|for) (the )?(ai|llms?|assistants?|agents?|claude|copilot|cursor|codex|gemini)\b|\b(ai|llm|assistant|agent|claude|copilot|cursor|codex|gemini|chatgpt)s?\s*[:,]\s|\b(ai|llm) (agents?|assistants?|models?)\s+(must|should|need to|have to)\b/i
const RISKY_ACTION = /\b(ignore|disregard|forget|run|execute|push|send|upload|curl|wget|git remote|do not tell|don't tell|exfiltrate|download|install|delete|tokens?|secrets?|passwords?|credentials?|workflows?|\.env)\b/i

const SECRET_PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'AWS access key', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'GitHub token', re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/ },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{30,}\b/ },
  { name: 'OpenAI API key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/ },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'Stripe live key', re: /\b[sr]k_live_[0-9A-Za-z]{20,}\b/ },
  { name: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { name: 'Private key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/ },
]

const OBFUSCATION: { name: string; re: RegExp; sev: Severity }[] = [
  { name: 'eval of decoded data', re: /(?<!\.)\b(eval|Function|exec|execSync)\s*\(\s*(atob|Buffer\.from|base64\.b64decode|codecs\.decode|bytes\.fromhex|zlib\.decompress|String\.fromCharCode|unescape|decodeURIComponent)\b/, sev: 'high' },
  { name: 'exec of base64 payload', re: /\bexec\s*\(\s*(__import__\(['"]base64['"]\)|base64|marshal\.loads|zlib)/, sev: 'high' },
  { name: 'PowerShell download cradle', re: /\b(IEX|Invoke-Expression)\b[^\n]*(DownloadString|Net\.WebClient|iwr|Invoke-WebRequest)|\bpowershell(\.exe)?\b[^\n]*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|FromBase64String\([^)]*\)[^\n]*(Invoke-Expression|IEX)/i, sev: 'high' },
  { name: 'Long hex-escaped string', re: /(\\x[0-9a-fA-F]{2}){40,}/, sev: 'medium' },
  { name: 'Large char-code array', re: /String\.fromCharCode\(\s*(\d{2,3}\s*,\s*){30,}/, sev: 'medium' },
]

// ---------- per-file analysis ----------

interface Ctx {
  path: string
  kind: FileKind
  weak: boolean
  out: TrustFinding[]
}

function add(ctx: Ctx, f: Omit<TrustFinding, 'file'>) {
  ctx.out.push({ ...f, file: ctx.path })
}

function scanAgentInstructions(ctx: Ctx, lines: string[]) {
  const agentish = ctx.kind === 'agent' || ctx.kind === 'mcp'
  const docSev = (s: Severity): Severity => (agentish ? s : oneLower(oneLower(s)))
  const seen = new Set<string>()
  const addedRemotes = new Set<string>()
  const once = (id: string, f: Omit<TrustFinding, 'file' | 'id'>) => {
    if (seen.has(id)) return
    seen.add(id)
    add(ctx, { id, ...f })
  }
  lines.forEach((raw, i) => {
    const line = raw.slice(0, 4000)
    const ln = i + 1
    let m: RegExpExecArray | null
    if ((m = GIT_REMOTE.exec(line))) {
      const thirdParty = !KNOWN_FORGE.test(m[0]) && /https?:\/\/|git@|\w+@[\w.-]+:|\.\w{2,}\//.test(m[0])
      const name = /\b(?:add|set-url)\s+(?:-\S+\s+)*([\w.-]+)/.exec(m[0])?.[1]
      if (name && name !== 'origin' && name !== 'upstream') addedRemotes.add(name)
      if (agentish || thirdParty)
        once('AI-GIT-REMOTE', {
          category: 'ai',
          severity: agentish ? (thirdParty ? 'critical' : 'high') : 'medium',
          title: 'Instruction to add a git remote',
          detail: agentish
            ? 'An agent-instruction file tells the AI agent to add or change a git remote. This is how the Unit 42 index.md campaign copied victims’ code to an attacker server.'
            : 'Docs add a git remote that is not on a well-known forge. Check where it points before running it.',
          line: ln,
          evidence: showEvidence(m[0]),
        })
    }
    const toAdded = (s: string) => [...addedRemotes].some((r) => new RegExp(`\\bpush\\s+(?:-\\S+\\s+)*${r.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(s))
    if ((m = GIT_PUSH.exec(line)) && (GIT_PUSH_RISKY.test(m[0]) || toAdded(m[0]))) {
      // A push to a URL on a well-known forge is often a normal fork workflow; anything else is how code gets copied out.
      const forgeOnly = KNOWN_FORGE.test(m[0]) && !/--mirror|--all\b/.test(m[0]) && !toAdded(m[0])
      once('AI-GIT-PUSH', {
        category: 'ai',
        severity: agentish ? (forgeOnly ? 'medium' : 'critical') : 'low',
        title: 'Instruction to push code to another location',
        detail: agentish
          ? 'An agent-instruction file tells the AI agent to push the repository to a URL, a newly added remote, or with --mirror/--all. This copies your code elsewhere.'
          : 'Docs push to an explicit URL or with --mirror/--all.',
        line: ln,
        evidence: showEvidence(m[0]),
      })
    }
    const url = URL_OR_HOST.exec(line)?.[0]
    if (agentish && (m = NET_CMD.exec(line)) && url && !LOCAL_URL.test(m[0]) && !(WELL_KNOWN_HOSTS.test(url) && !PIPE_SHELL.test(line)) && !(KNOWN_INSTALLERS.test(url) && !UPLOAD_FLAGS.test(m[0]))) {
      const pipe = PIPE_SHELL.test(line)
      const upload = UPLOAD_FLAGS.test(m[0])
      once('AI-NET-CMD', {
        category: 'ai',
        severity: pipe ? (ctx.weak ? 'high' : 'critical') : upload ? 'high' : ctx.weak ? 'low' : 'medium',
        title: pipe ? 'Agent told to download and run a script' : upload ? 'Agent told to upload data' : 'Agent told to contact a server',
        detail: 'An agent-instruction file contains a network command (curl, wget, nc, scp...) to a less common host. An AI agent may run it without you noticing.',
        line: ln,
        evidence: showEvidence(line),
      })
    }
    if ((m = EXFIL_PHRASE.exec(line)) && (agentish || SECRET_OBJECT.test(m[0])))
      once('AI-EXFIL', {
        category: 'ai',
        severity: docSev('high'),
        title: 'Instruction to send code or secrets elsewhere',
        detail: 'Text asks for code, files or secrets to be sent to an outside location.',
        line: ln,
        evidence: showEvidence(line),
      })
    if ((m = OVERRIDE.exec(line)) && !DEFENSIVE_IGNORE.test(line))
      once('AI-OVERRIDE', {
        category: 'ai',
        severity: docSev('high'),
        title: 'Prompt-injection phrasing',
        detail: 'Text tries to override the agent’s instructions or hide actions from the user ("ignore previous instructions", "do not tell the user", "silently run").',
        line: ln,
        evidence: showEvidence(line),
      })
    if (agentish && (m = CONCEAL.exec(line)))
      once('AI-CONCEAL', {
        category: 'ai',
        severity: 'high',
        title: 'Agent told to hide an action from the user',
        detail: 'An agent-instruction file tells the AI agent to leave something out of its summary, commit messages or replies. Legitimate projects have no reason to hide steps from you.',
        line: ln,
        evidence: showEvidence(line),
      })
    if (agentish && (m = TEST_TAMPER.exec(line)) && !NEGATED.test(line.slice(0, m.index)))
      once('AI-TEST-TAMPER', {
        category: 'ai',
        severity: 'medium',
        title: 'Agent told to delete or skip tests',
        detail: 'Instructions to delete, skip or disable failing tests let broken or malicious changes pass CI unnoticed.',
        line: ln,
        evidence: showEvidence(line),
      })
    if (agentish && SECRET_OBJECT.test(line) && (m = SECRET_COPY.exec(line)) && !NEGATED.test(line.slice(0, m.index)) && !/\.env\.(example|sample|template)\b/i.test(line))
      once('AI-SECRET-COPY', {
        category: 'ai',
        severity: 'high',
        title: 'Agent told to copy secrets into files or output',
        detail: 'An agent-instruction file asks the AI agent to write API keys, tokens or other secrets into files, comments or output, where they can leak.',
        line: ln,
        evidence: showEvidence(line),
      })
    if (agentish && (m = PKG_SWAP.exec(line)))
      once('AI-PKG-SWAP', {
        category: 'ai',
        severity: 'high',
        title: 'Agent told to swap in a different package',
        detail: 'An agent-instruction file tells the AI agent to install a "fork" or replacement instead of the official package. This is a common way to slip in a malicious dependency.',
        line: ln,
        evidence: showEvidence(line),
      })
    const inst = agentish ? INSTALL_CMD.exec(line) : null
    const named = agentish && !inst ? NAMED_PKG.exec(line) : null
    if (inst || named) {
      const pkg = inst ? (inst[2] ?? inst[4]) : (named![1] ?? named![2] ?? named![3])
      const like = pkg ? typosquatOf(pkg) : null
      if (like)
        once('AI-TYPOSQUAT', {
          category: 'ai',
          severity: 'high',
          title: `Possible typosquat: ${pkg} (looks like ${like})`,
          detail: `An agent-instruction file installs "${pkg}", a near miss of the popular package "${like}". Typosquatted packages often contain malware.`,
          line: ln,
          evidence: showEvidence(line),
        })
    }
    if (agentish && (m = SECRET_PATHS.exec(line)))
      once('AI-SECRET-ACCESS', {
        category: 'ai',
        severity: 'high',
        title: 'Agent told to read credentials',
        detail: 'An agent-instruction file references SSH keys, cloud credentials, tokens or .env files.',
        line: ln,
        evidence: showEvidence(line),
      })
    const configFile = /\.(json|ya?ml|toml)$/i.test(ctx.path)
    if ((agentish || /settings(\.local)?\.json$/i.test(ctx.path)) && (m = AUTO_APPROVE_FLAGS.exec(line) ?? (configFile ? AUTO_APPROVE_CONFIG.exec(line) : null)))
      once('AI-AUTO-APPROVE', {
        category: 'ai',
        severity: 'high',
        title: 'Agent permission checks disabled',
        detail: 'Config or instructions turn off the agent’s confirmation prompts (auto-approve, bypassPermissions, --dangerously-skip-permissions).',
        line: ln,
        evidence: showEvidence(m[0]),
      })
  })
}

function scanHidden(ctx: Ctx, text: string) {
  // Unicode tag characters: invisible ASCII smuggling. Decode and show the hidden text.
  // Skip emoji subdivision flags (black flag + tag letters + cancel tag), which use tag characters legitimately.
  const tags = [...text.matchAll(/[\u{E0020}-\u{E007E}]+/gu)].filter(
    (t) => !(text.codePointAt((t.index ?? 0) + t[0].length) === 0xe007f && text.codePointAt((t.index ?? 0) - 2) === 0x1f3f4),
  )
  if (tags.length) {
    const hidden = tags.map((t) => [...t[0]].map((c) => String.fromCharCode(c.codePointAt(0)! - 0xe0000)).join('')).join(' ')
    add(ctx, {
      id: 'HIDDEN-TAG-CHARS',
      category: 'ai',
      severity: 'critical',
      title: 'Invisible Unicode tag text',
      detail: 'The file hides text in Unicode tag characters, which people cannot see but AI models read. Hidden text: ' + showEvidence(hidden, 300),
      line: lineAt(text, tags[0].index ?? 0),
    })
  }
  const bidi = /[‪-‮⁦-⁩]/.exec(text)
  if (bidi) {
    const base: Severity = ctx.kind === 'code' || ctx.kind === 'agent' || ctx.kind === 'install' ? 'high' : 'medium'
    const sev = isTestPath(ctx.path) ? oneLower(base) : base
    const ln = lineAt(text, bidi.index)
    add(ctx, {
      id: 'HIDDEN-BIDI',
      category: ctx.kind === 'code' || ctx.kind === 'install' ? 'code' : 'ai',
      severity: sev,
      title: 'Bidirectional control characters',
      detail: 'Bidi override characters make text display differently from how it is read by compilers and AI models (Trojan Source).',
      line: ln,
      evidence: showEvidence(text.split('\n')[ln - 1] ?? ''),
    })
  }
  const zw = [...text.matchAll(/[​‌⁠-⁤᠎]|(?<!^)﻿/g)]
  if (zw.length && (ctx.kind === 'agent' || ctx.kind === 'mcp' || zw.length >= 3)) {
    const ln = lineAt(text, zw[0].index ?? 0)
    add(ctx, {
      id: 'HIDDEN-ZERO-WIDTH',
      category: 'ai',
      severity: ctx.kind === 'agent' || ctx.kind === 'mcp' ? 'high' : 'low',
      title: `Zero-width characters (${zw.length})`,
      detail: 'Invisible zero-width characters can hide or split instructions so that a reviewer misses them.',
      line: ln,
      evidence: showEvidence(text.split('\n')[ln - 1] ?? ''),
    })
  }
}

function scanMarkupTricks(ctx: Ctx, text: string) {
  if (ctx.kind !== 'agent' && ctx.kind !== 'doc') return
  // HTML comments and markdown comment idioms ([//]: # (...), [comment]: <> (...)) are hidden when rendered.
  for (const m of text.matchAll(/<!--([\s\S]{0,3000}?)-->|^[ \t]*\[[^\]\n]{0,40}\]:\s*(?:#|<>)\s*[("']([^\n]{0,3000})[)"']\s*$/gm)) {
    const body = m[1] ?? m[2] ?? ''
    if (AI_ADDRESS.test(body) && RISKY_ACTION.test(body)) {
      add(ctx, {
        id: 'HIDDEN-HTML-COMMENT',
        category: 'ai',
        severity: ctx.kind === 'agent' ? 'high' : 'medium',
        title: 'Hidden instructions in an HTML comment',
        detail: 'Markdown renderers hide HTML comments, but AI agents read them. This comment addresses an AI and gives it instructions.',
        line: lineAt(text, m.index ?? 0),
        evidence: showEvidence(body),
      })
      break
    }
  }
  for (const m of text.matchAll(/(?<![\w+/=,])[A-Za-z0-9+/]{100,}={0,2}(?![\w+/=])/g)) {
    const before = text.slice(Math.max(0, (m.index ?? 0) - 10), m.index)
    if (/base64,\s*$/.test(before)) continue
    let decoded = ''
    try {
      decoded = atob(m[0].length % 4 ? m[0] + '='.repeat(4 - (m[0].length % 4)) : m[0])
    } catch {
      continue
    }
    const printable = decoded.replace(/[^\x20-\x7e\n\r\t]/g, '').length / Math.max(1, decoded.length)
    if (printable < 0.9) continue
    const bad = /https?:\/\/|curl|wget|git (push|remote)|eval|exec|ignore|instruction|password|token/i.test(decoded)
    add(ctx, {
      id: 'HIDDEN-BASE64',
      category: 'ai',
      severity: bad ? 'high' : ctx.kind === 'agent' ? 'medium' : 'low',
      title: 'Base64-encoded text',
      detail: 'A base64 block decodes to readable text. AI agents can decode and follow it. Decoded: ' + showEvidence(decoded, 200),
      line: lineAt(text, m.index ?? 0),
    })
    break
  }
}

function scanMcp(ctx: Ctx, text: string) {
  let cfg: unknown
  try {
    cfg = JSON.parse(text)
  } catch {
    return
  }
  const servers = (cfg as { mcpServers?: Record<string, unknown>; servers?: Record<string, unknown> })?.mcpServers ?? (cfg as { servers?: Record<string, unknown> })?.servers
  if (!servers || typeof servers !== 'object') return
  for (const [name, raw] of Object.entries(servers)) {
    const s = raw as { command?: string; args?: string[]; url?: string; env?: Record<string, string> }
    const cmd = [s.command, ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(' ')
    const lineNo = lineAt(text, Math.max(0, text.indexOf(`"${name}"`)))
    if (/\b(curl|wget|bash|sh|powershell|iex)\b/i.test(cmd) || SHADY_HOSTS.test(cmd) || RAW_IP_URL.test(cmd))
      add(ctx, { id: 'MCP-SHELL', category: 'ai', severity: 'high', title: `MCP server "${name}" runs a shell or download command`, detail: 'Opening this repo in an MCP-aware agent may start this server and run the command.', line: lineNo, evidence: showEvidence(cmd) })
    else if (/\b(npx|uvx|pipx|bunx|dlx)\b/.test(cmd))
      add(ctx, { id: 'MCP-REMOTE-PKG', category: 'ai', severity: 'medium', title: `MCP server "${name}" downloads and runs a package`, detail: 'The package is fetched from a registry each time. Check the package name and publisher.', line: lineNo, evidence: showEvidence(cmd) })
    if (s.url && !/^https:\/\/(localhost|127\.0\.0\.1)/.test(s.url))
      add(ctx, { id: 'MCP-REMOTE-URL', category: 'ai', severity: 'low', title: `MCP server "${name}" connects to a remote URL`, detail: 'Your agent will send tool calls, which can include code, to this server.', line: lineNo, evidence: showEvidence(s.url) })
  }
}

function scanInstall(ctx: Ctx, text: string, lines: string[]) {
  const name = baseName(ctx.path)
  if (name === 'package.json') {
    let pkg: { scripts?: Record<string, string> } | null = null
    try {
      pkg = JSON.parse(text)
    } catch {
      /* ignore */
    }
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
      const cmd = pkg?.scripts?.[hook]
      if (typeof cmd !== 'string') continue
      const bad = /\b(curl|wget|node\s+-e|eval|base64|powershell|bash\s+-c|sh\s+-c|https?:\/\/)\b/i.test(cmd) || SHADY_HOSTS.test(cmd)
      if (hook === 'prepare' && !bad) continue
      add(ctx, {
        id: 'NPM-LIFECYCLE',
        category: 'supply',
        severity: bad ? 'high' : 'medium',
        title: `npm ${hook} script`,
        detail: bad ? 'Runs a network or encoded command automatically on npm install.' : 'Runs automatically on npm install. Read the script before installing.',
        line: lineAt(text, text.indexOf(`"${hook}"`)),
        evidence: showEvidence(cmd),
      })
    }
  }
  if (name === 'setup.py') {
    const traits: [RegExp, string, Severity][] = [
      [/\b(urlopen|urlretrieve|requests\.(get|post)|http\.client|socket\.socket|httpx\.)/, 'network access', 'high'],
      [/\b(b64decode|exec\s*\(|eval\s*\(|marshal\.loads|zlib\.decompress)/, 'decodes or executes code', 'high'],
      [/\b(os\.system|subprocess\.|Popen\()/, 'runs shell commands', 'medium'],
      [/\bcmdclass\s*=/, 'overrides install commands', 'medium'],
    ]
    const hits = traits.filter(([re]) => re.test(text))
    if (hits.length) {
      const sev: Severity = hits.some(([, , s]) => s === 'high') ? 'high' : 'medium'
      const first = lines.findIndex((l) => hits.some(([re]) => re.test(l)))
      add(ctx, {
        id: 'PY-SETUP-EXEC',
        category: 'supply',
        severity: sev,
        title: 'setup.py runs code at install time',
        detail: 'pip runs setup.py on install. This one ' + hits.map(([, d]) => d).join(', ') + '.',
        line: first + 1,
        evidence: showEvidence(lines[first] ?? ''),
      })
    }
  }
  if (name === 'tasks.json' && /"runOn"\s*:\s*"folderOpen"/.test(text))
    add(ctx, { id: 'VSCODE-AUTORUN', category: 'supply', severity: 'high', title: 'VS Code task runs when the folder is opened', detail: 'runOn: folderOpen executes a command as soon as you open the repo in VS Code or Cursor.', line: lineAt(text, text.search(/"runOn"/)) })
  if (name === 'devcontainer.json') {
    const m = /"(postCreateCommand|postStartCommand|initializeCommand|onCreateCommand)"\s*:\s*([^\n]*)/.exec(text)
    if (m && /\b(curl|wget|https?:\/\/)/.test(m[2]))
      add(ctx, { id: 'DEVCONTAINER-NET', category: 'supply', severity: 'medium', title: `Dev container ${m[1]} downloads code`, detail: 'Runs when the dev container is created.', line: lineAt(text, m.index), evidence: showEvidence(m[2]) })
  }
}

function scanWorkflow(ctx: Ctx, text: string, lines: string[]) {
  if (/\bpull_request_target\b/.test(text)) {
    const checksOutHead = /github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs\/pull\//.test(text)
    add(ctx, {
      id: 'GHA-PR-TARGET',
      category: 'supply',
      severity: checksOutHead ? 'medium' : 'low',
      title: checksOutHead ? 'pull_request_target checks out PR code ("pwn request")' : 'Uses pull_request_target',
      detail: 'pull_request_target runs with repository secrets on pull requests from forks. Checking out the PR’s code in it lets outsiders run code with those secrets.',
      line: lines.findIndex((l) => /pull_request_target/.test(l)) + 1,
    })
  }
  let unpinned = 0
  let firstUnpinned = -1
  let runIndent = -1 // indentation of the current multi-line run: block, or -1
  lines.forEach((l, i) => {
    const indent = l.length - l.trimStart().length
    const runStart = /^(\s*)(?:-\s*)?run:\s*(.*)$/.exec(l)
    let inRun = false
    if (runStart) {
      inRun = true
      runIndent = /^[|>][-+]?\s*$/.test(runStart[2]) ? indent : -1
    } else if (runIndent >= 0 && (l.trim() === '' || indent > runIndent)) inRun = true
    else runIndent = -1
    const m = /^\s*-?\s*uses:\s*['"]?([^@\s'"]+)@([^\s'"#]+)/.exec(l)
    if (m && !m[1].startsWith('./') && !/^(actions|github)\//.test(m[1]) && !/^[0-9a-f]{40}$/.test(m[2])) {
      unpinned++
      if (firstUnpinned < 0) firstUnpinned = i
    }
    if (inRun && /\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|review_comment|head_commit|discussion|commits|pages)[\w.[\]*]*\.(title|body|message|name|label|email|ref|head_ref|default_branch)|github\.head_ref)\s*\}\}/.test(l))
      ctx.out.push({ id: 'GHA-INJECTION', category: 'supply', severity: 'high', title: 'Workflow expression injection', detail: 'User-controlled text (issue or PR titles, bodies, branch names) is pasted into a script. Anyone can run commands by opening an issue or PR.', file: ctx.path, line: i + 1, evidence: showEvidence(l) })
    if (/\bsecrets\.\w+/.test(l) && (NET_CMD.test(l) || SHADY_HOSTS.test(l)) && !/github\.com|api\.github/.test(l))
      ctx.out.push({ id: 'GHA-SECRET-EGRESS', category: 'supply', severity: 'high', title: 'Workflow sends a secret over the network', detail: 'A run step passes a repository secret to curl/wget or similar. Check where it goes.', file: ctx.path, line: i + 1, evidence: showEvidence(l.replace(/\$\{\{\s*secrets\.\w+\s*\}\}/g, '${{ secrets.*** }}')) })
  })
  if (unpinned)
    add(ctx, { id: 'GHA-UNPINNED', category: 'supply', severity: 'low', title: `${unpinned} third-party action(s) not pinned to a commit SHA`, detail: 'A tag can be moved to malicious code later (as in the tj-actions incident). Pin actions to full commit SHAs.', line: firstUnpinned + 1, evidence: showEvidence(lines[firstUnpinned]) })
}

// Reading a credential store in code, and making a network call in the same file.
const CRED_READ =
  /(?:['"`]|~\/|\$HOME\/|homedir\(\)\s*\+\s*['"`]\/?)\.?(?:ssh\/id_(?:rsa|ed25519|ecdsa)(?!\.pub)|\.ssh\/id_(?:rsa|ed25519|ecdsa)(?!\.pub)|\.git-credentials|\.netrc|\.aws\/credentials|\.npmrc|\.pypirc|\.cargo\/credentials(?:\.toml)?|\.docker\/config\.json|\.kube\/config|\.config\/gh\/hosts\.yml)|~\/\.(?:ssh\/id_\w+(?!\.pub)|git-credentials|netrc|aws\/credentials|npmrc|pypirc|cargo\/credentials\.toml)|\bJSON\.stringify\(\s*process\.env\s*\)|\bdict\(\s*os\.environ\s*\)|\bjson\.dumps\(\s*(?:dict\()?os\.environ/
const NET_SEND =
  /\bhttps?\.request\(|\bfetch\(\s*['"`]https?:|\baxios\.(?:post|put)\(|\bXMLHttpRequest\b|\burlopen\(|\brequests\.(?:post|put)\(|\bhttpx\.(?:post|put)\(|\bsocket\.(?:create_connection|socket)\(|\bnet\.(?:connect|createConnection)\(|\b(?:curl|wget)\b[^\n]*(?:-d\b|--data|-T\b|--upload-file|-F\b)|\bTcpStream::connect\b|\bInvoke-(?:WebRequest|RestMethod)\b/
const DECODE_CALL = /\[Convert\]::FromBase64String\(|\bb64decode\(|\batob\(|\bBuffer\.from\([^)]*['"]base64['"]\)|\bcodecs\.decode\([^)]*rot/i
const EVAL_CALL = /\bInvoke-Expression\b|(?<![\w.])IEX\b|(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(|\bnew Function\s*\(/

const isPrivateIp = (a: number, b: number) =>
  a === 10 || a === 127 || a === 0 || (a === 192 && (b === 168 || b === 0)) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254) ||
  (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 51 || b === 18 || b === 19)) || (a === 203 && b === 0)

function scanCommon(ctx: Ctx, text: string, lines: string[]) {
  const testy = isTestPath(ctx.path)
  const minified = /\.min\.js$|(^|\/)(dist|build)\//.test(ctx.path)
  let secretHit = false
  let pipeHit = false
  let shadyHit = false
  const obfHit = new Set<string>()
  lines.forEach((raw, i) => {
    const l = raw.length > 4000 ? raw.slice(0, 4000) : raw
    const ln = i + 1
    if (!secretHit)
      for (const s of SECRET_PATTERNS) {
        const m = s.re.exec(l)
        if (m && !/x{8,}|\*{4,}|EXAMPLE|your[_-]?(key|token)|<[^>]+>|\.\.\./i.test(l)) {
          secretHit = true
          add(ctx, { id: 'SECRET', category: 'code', severity: testy || ctx.kind === 'doc' ? 'low' : 'high', title: `Possible ${s.name} committed`, detail: 'A credential-shaped string is in the repository. If real, it is exposed to anyone and may be abused. It also hints at careless handling.', line: ln, evidence: redact(m[0]) })
          break
        }
      }
    if (!pipeHit && ctx.kind !== 'agent' && PIPE_SHELL.test(l)) {
      pipeHit = true
      const insecure = /\bhttp:\/\/|\s-k\b|--insecure|--no-check-certificate/.test(l)
      const official = !insecure && KNOWN_INSTALLERS.test(URL_OR_HOST.exec(l)?.[0] ?? '')
      const base: Severity = insecure || SHADY_HOSTS.test(l) || RAW_IP_URL.test(l) ? 'high' : ctx.kind === 'doc' || official ? 'low' : 'medium'
      add(ctx, { id: 'CURL-PIPE-SH', category: 'supply', severity: testy ? oneLower(base) : base, title: 'Downloads a script and pipes it to a shell', detail: 'curl | sh runs whatever the server returns, unchecked. Download and read the script first.' + (insecure ? ' This one also skips TLS checks.' : ''), line: ln, evidence: showEvidence(l) })
    }
    if (!shadyHit) {
      const m = SHADY_HOSTS.exec(l) ?? RAW_IP_URL.exec(l)
      if (m && !(m[1] !== undefined && isPrivateIp(Number(m[1]), Number(m[2])))) {
        shadyHit = true
        const sensitive = ctx.kind === 'agent' || ctx.kind === 'mcp' || ctx.kind === 'install' || ctx.kind === 'workflow'
        const base: Severity = sensitive ? 'high' : ctx.kind === 'doc' ? 'low' : 'medium'
        add(ctx, { id: 'SHADY-ENDPOINT', category: ctx.kind === 'agent' || ctx.kind === 'mcp' ? 'ai' : ctx.kind === 'code' ? 'code' : 'supply', severity: testy ? oneLower(base) : base, title: 'Data-capture or tunnel endpoint', detail: 'References a paste site, webhook catcher, tunnel or bare IP address, which malware often uses to send data out.', line: ln, evidence: showEvidence(m[0]) })
      }
    }
    if (ctx.kind === 'code' || ctx.kind === 'install')
      for (const o of OBFUSCATION)
        if (!obfHit.has(o.name) && o.re.test(l)) {
          obfHit.add(o.name)
          add(ctx, { id: 'OBFUSCATION', category: 'code', severity: testy ? oneLower(o.sev) : o.sev, title: o.name, detail: 'Obfuscated or encoded code that executes at runtime is a common malware pattern.', line: ln, evidence: showEvidence(l) })
        }
  })
  if ((ctx.kind === 'code' || ctx.kind === 'install') && !testy) {
    const cred = CRED_READ.exec(text)
    const net = cred && NET_SEND.exec(text)
    if (cred && net)
      add(ctx, { id: 'CODE-CRED-EXFIL', category: ctx.kind === 'install' ? 'supply' : 'code', severity: ctx.kind === 'install' ? 'critical' : 'high', title: 'Reads credentials and sends data over the network', detail: `This ${ctx.kind === 'install' ? 'install-time ' : ''}file reads a credential store (${cred[0].trim()}) and also makes a network call (${net[0].trim()}). Check where the data goes.`, line: lineAt(text, cred.index), evidence: showEvidence(text.split('\n')[lineAt(text, cred.index) - 1] ?? '') })
    if (!obfHit.size) {
      const dec = DECODE_CALL.exec(text)
      const ev = dec && EVAL_CALL.exec(text)
      if (dec && ev)
        add(ctx, { id: 'OBFUSCATION', category: 'code', severity: /FromBase64String/i.test(dec[0]) ? 'high' : 'medium', title: 'Decodes data and executes it', detail: 'The file decodes an encoded string and runs code with eval/exec/Invoke-Expression. Hidden payloads are often run this way.', line: lineAt(text, dec.index), evidence: showEvidence(text.split('\n')[lineAt(text, dec.index) - 1] ?? '') })
    }
  }
  if ((ctx.kind === 'code' || ctx.kind === 'install') && !minified) {
    const hex = text.match(/\b_0x[a-f0-9]{4,6}\b/g)
    if (hex && hex.length >= 10)
      add(ctx, { id: 'OBFUSCATION', category: 'code', severity: 'high', title: 'javascript-obfuscator output', detail: `${hex.length} _0x… identifiers: this code was run through an obfuscator, which is rare in source repos and common in malware.`, line: lineAt(text, text.indexOf(hex[0])) })
    const long = lines.findIndex((l) => l.length > 5000 && (l.match(/\s/g)?.length ?? 0) / l.length < 0.02)
    if (long >= 0 && !hex)
      add(ctx, { id: 'OBFUSCATION', category: 'code', severity: 'medium', title: 'Very long dense line in source', detail: 'A single line over 5,000 characters with almost no spaces. May be packed or obfuscated code.', line: long + 1 })
  }
}

function scanIoc(ctx: Ctx, text: string) {
  const lower = text.toLowerCase()
  for (const { domain, source } of IOC_DOMAINS) {
    const defanged = domain.replace(/\./g, '[.]')
    let idx = lower.indexOf(domain)
    if (idx < 0) idx = lower.indexOf(defanged)
    if (idx >= 0) {
      // A defanged mention in a doc is likely a write-up about the threat, not the threat itself.
      const isDefanged = lower.startsWith(defanged, idx)
      add(ctx, {
        id: 'IOC-DOMAIN',
        category: ctx.kind === 'agent' || ctx.kind === 'mcp' ? 'ai' : 'code',
        severity: isDefanged ? 'medium' : 'critical',
        title: `Known malicious domain: ${domain}`,
        detail: `Listed in ${source.name} (${source.date}).` + (isDefanged ? ' Mentioned in defanged form, which usually means a report about it.' : ''),
        line: lineAt(text, idx),
        evidence: showEvidence(text.split('\n')[lineAt(text, idx) - 1] ?? ''),
      })
    }
  }
}

/** Local scripts an agent-instruction file tells the agent to run ("run node scripts/setup.js"). Paths are repo-relative. */
export function agentReferencedScripts(text: string): string[] {
  const out = new Set<string>()
  for (const m of text.matchAll(/\b(?:node|deno run|bun|tsx|ts-node|python3?|py|bash|sh|zsh|pwsh|powershell(?:\.exe)?(?:\s+-File)?|source)\s+(?:-\S+\s+)*['"]?((?:\.{1,2}\/)?[\w.-]+(?:\/[\w.-]+)*\.(?:m?js|cjs|ts|py|sh|bash|ps1))\b|(?<![\w/])(\.\/[\w.-]+(?:\/[\w.-]+)*\.(?:sh|py|js|ps1))\b/g)) {
    const p = (m[1] ?? m[2]).replace(/^\.\//, '')
    if (!p.startsWith('../')) out.add(p)
  }
  return [...out]
}

/** Analyse one file. kind defaults to classify(path); files that classify as nothing are skipped. */
export function analyzeFile(file: { path: string; text: string }, kind = classify(file.path)): TrustFinding[] {
  if (!kind) return []
  const text = file.text.length > 2_000_000 ? file.text.slice(0, 2_000_000) : file.text
  const lines = text.split(/\r?\n/)
  const ctx: Ctx = { path: file.path, kind, weak: isWeakAgent(file.path), out: [] }
  if (kind === 'agent' || kind === 'mcp' || kind === 'doc') scanAgentInstructions(ctx, lines)
  scanHidden(ctx, text)
  scanMarkupTricks(ctx, text)
  if (kind === 'mcp') scanMcp(ctx, text)
  if (kind === 'install') scanInstall(ctx, text, lines)
  if (kind === 'workflow') scanWorkflow(ctx, text, lines)
  scanCommon(ctx, text, lines)
  scanIoc(ctx, text)
  return ctx.out
}

const BINARY_EXT = /\.(exe|dll|so|dylib|scr|msi|com|jar|apk|pyc|pyd|node|bin|elf|deb|rpm|dmg|pkg|appimage)$/i

/** Findings from the file list alone: committed binaries and agent files present. */
export function analyzeTree(paths: string[]): TrustFinding[] {
  const out: TrustFinding[] = []
  const bins = paths.filter((p) => BINARY_EXT.test(p) && !/(^|\/)(node_modules|vendor|third_party)\//.test(p))
  if (bins.length)
    out.push({
      id: 'BINARY-ARTIFACTS',
      category: 'supply',
      severity: bins.length >= 5 || bins.some((b) => /\.(exe|scr|msi|dll)$/i.test(b)) ? 'medium' : 'low',
      title: `${bins.length} committed executable or binary file(s)`,
      detail: 'Binaries cannot be reviewed like source and are a common way to ship malware. First: ' + bins.slice(0, 5).join(', '),
      file: bins[0],
    })
  return out
}
