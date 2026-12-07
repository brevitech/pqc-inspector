import type { Finding, SourceFile } from './types'
import { compileRules, lowerConfidence, type CompiledRule } from './rules'
import { LIMITS } from './filetypes'

const LINE_COMMENT = /^\s*(\/\/|#(?!include|define|if|import|pragma)|--|;|%|\*|<!--|REM\b)/

export function looksBinary(text: string): boolean {
  const sample = text.slice(0, 8000)
  if (sample.includes('\u0000')) return true
  let bad = 0
  for (let i = 0; i < sample.length; i++) if (sample.charCodeAt(i) === 0xfffd) bad++
  return sample.length > 0 && bad / sample.length > 0.05
}

function evidenceFor(line: string, match: string, redact: boolean): string {
  if (redact) return match
  const t = line.trim()
  return t.length > 240 ? t.slice(0, 237) + '...' : t
}

/**
 * Scan one file's text. Pure and synchronous, so it runs the same in a worker, in tests,
 * and (by porting) in the Python backend, which reads the same rules JSON.
 * Each rule reports at most one finding per line.
 */
export function scanText(file: SourceFile, compiled: CompiledRule[] = defaultCompiled()): Finding[] {
  const findings: Finding[] = []
  const lines = file.text.split(/\r?\n/)
  let inBlock = false
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i]
    if (line.length > LIMITS.maxLineLength) line = line.slice(0, LIMITS.maxLineLength)
    const startsInBlock = inBlock
    // Track /* ... */ block comments (good enough for C-family languages).
    const open = line.lastIndexOf('/*')
    const close = line.lastIndexOf('*/')
    if (open !== -1 && open > close) inBlock = true
    else if (close !== -1) inBlock = false
    const inComment = startsInBlock || LINE_COMMENT.test(line) || /^\s*\/\*/.test(line)

    for (const { rule, regexes } of compiled) {
      for (const re of regexes) {
        re.lastIndex = 0
        const m = re.exec(line)
        if (m) {
          findings.push({
            ruleId: rule.id,
            file: file.path,
            line: i + 1,
            column: m.index + 1,
            evidence: evidenceFor(line, m[0], !!rule.redact),
            confidence: inComment ? lowerConfidence(rule.confidence) : rule.confidence,
            inComment,
          })
          break
        }
      }
    }
  }
  return findings
}

let _compiled: CompiledRule[] | null = null
export function defaultCompiled(): CompiledRule[] {
  return (_compiled ??= compileRules())
}
