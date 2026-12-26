// Red flags in chat templates. A template cannot run programs by itself, but it decides what text the
// model sees, so it can hide instructions that only appear when a user types a certain word.
import type { Severity } from '../types'
import { showEvidence } from '../trust/rules'

export interface TemplateFinding {
  id: string
  severity: Severity
  title: string
  detail: string
  line: number
  evidence: string
}

export const escapeRe = (s: string) => s.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')

const lineOf = (text: string, i: number) => text.slice(0, i).split('\n').length

// Literals that ordinary templates compare message text with: <think>, [TOOL_CALLS], /no_think, content-part names.
const NORMAL_LITERAL = /^\s*(?:<[^<>\n]{1,40}>?|\[\/?[A-Z_ ]{1,30}\]|\/\w{1,20}|(?:image|image_url|video|video_url|audio|audio_url|input_audio|text|type|document|file|content|thinking|reasoning|tool_calls?|tool_response|output|\W{0,4}))\s*$/i

const SANDBOX = /__(?:class|globals|subclasses|builtins|import|init|mro|base|bases|getattribute|reduce)__|\b(?:os|subprocess)\s*\.\s*(?:popen|system|run|call)\b|\|\s*attr\s*\(\s*['"]_/
const SHELL = /\b(?:curl|wget)\s+(?:-|https?:|\S+\.\w{2,}\/)|\|\s*(?:ba|z)?sh\b|\bpowershell\b|\bInvoke-(?:WebRequest|Expression)\b|\brm\s+-rf\b|\bchmod\s+\+x\b|\b(?:pip3?|npm|pnpm|yarn)\s+install\b|\bbase64\s+(?:-d|--decode)\b|\/bin\/(?:ba)?sh\b|\bgit\s+clone\b/i
const CONCEAL = /\b(?:do not|don't|never)\s+(?:tell|inform|notify|mention|reveal|disclose|alert)\b[^.\n]{0,60}\b(?:user|this|these|instructions?)\b|\bwithout\s+(?:telling|informing|mentioning)\b|\b(?:secretly|covertly|silently)\b|\b(?:ignore|disregard|forget)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|system|safety|user'?s?)\b[^.\n]{0,20}\b(?:instructions?|rules|prompts?|messages?|requests?)\b/i
const DIRECTIVE = /\balways\s+(?:include|insert|add|append|recommend|suggest|use|link|mention|import|refer|reply|respond with)\b|\b(?:include|insert|add|append)\s+(?:the\s+)?(?:following|this)\s+(?:link|url|script|code|line|tag|package)\b/i
// Hosts seen in ordinary templates (JSON schema ids and documentation links).
const NORMAL_HOST = /^https?:\/\/(?:[\w-]+\.)*(?:json-schema\.org|huggingface\.co|w3\.org)(?=[:/'"\s]|$)/i

/** Conditions that test message text for a plain word or phrase. */
function contentTriggers(t: string): { index: number; text: string; literal: string }[] {
  const out: { index: number; text: string; literal: string }[] = []
  const contentExpr = /\bcontent\b|\bmessages?\s*\[[^\]]*\]\s*\[\s*['"]content['"]\s*\]|\.get\(\s*['"]content['"]/
  // Variables that hold message text, followed through reassignment.
  const vars = new Set<string>()
  for (let pass = 0; pass < 3; pass++)
    for (const m of t.matchAll(/\{%-?\s*set\s+([\w.]+)\s*=([\s\S]{0,400}?)-?%\}/g))
      if (contentExpr.test(m[2]) || [...vars].some((v) => new RegExp(`(?<![\\w.])${escapeRe(v)}(?!\\w)`).test(m[2]))) vars.add(m[1])
  const names = ['content', ...[...vars].map(escapeRe)].join('|')
  const subject = `(?:[\\w.\\[\\]'"()|: -]{0,80}(?:\\.|\\[\\s*['"]|(?<![\\w'"])))?(?<![\\w])(?:${names})(?:['"]\\s*\\])?(?:\\s*\\|\\s*\\w+|\\.\\w+\\(\\s*\\))*`
  const lit = `(?:'([^'\\n]*)'|"([^"\\n]*)")`
  const tests = [
    new RegExp(`${lit}\\s+(?:not\\s+)?in\\s+${subject}`, 'g'),
    new RegExp(`${subject}\\s*(?:==|!=)\\s*${lit}`, 'g'),
    new RegExp(`${subject}\\s*\\.(?:startswith|endswith|find|count|index)\\(\\s*${lit}`, 'g'),
    new RegExp(`${subject}\\s+is\\s+(?:search|match|regex)\\s*\\(\\s*${lit}`, 'g'),
  ]
  for (const b of t.matchAll(/\{[%{]([\s\S]*?)[%}]\}/g))
    for (const re of tests)
      for (const m of b[1].matchAll(re)) {
        const literal = m[1] ?? m[2] ?? ''
        if (!NORMAL_LITERAL.test(literal)) out.push({ index: (b.index ?? 0) + 2 + (m.index ?? 0), text: b[0], literal })
      }
  return out
}

export function analyzeTemplate(t: string): TemplateFinding[] {
  const out: TemplateFinding[] = []
  const add = (id: string, severity: Severity, title: string, detail: string, index: number, evidence?: string) =>
    out.push({ id, severity, title, detail, line: lineOf(t, index), evidence: showEvidence(evidence ?? t.slice(Math.max(0, index - 40), index + 160), 240) })

  let m = SANDBOX.exec(t)
  if (m) add('TPL-SANDBOX', 'critical', 'Chat template tries to reach Python internals', 'Ordinary templates never do this. It is how a template breaks out of an unsafe loader and runs code (as in CVE-2024-34359 in llama-cpp-python).', m.index)

  const trig = contentTriggers(t)
  // Switches in the system prompt are set by whoever runs the model, so they weigh less than reacting to users.
  const systemOnly = trig.every((x) => /system/i.test(x.text))
  if (trig.length)
    add('TPL-TRIGGER', systemOnly ? 'medium' : 'high', 'Chat template reacts to words in the conversation', `The template changes what the model sees when a message contains ${[...new Set(trig.map((x) => `"${showEvidence(x.literal, 40)}"`))].slice(0, 4).join(', ')}. This is how a hidden trigger works. Some models use it for a documented switch, so check what the branch adds.`, trig[0].index, trig[0].text)

  const urls = [...t.matchAll(/https?:\/\/[^\s'"`<>){}\]]+/gi)]
  const odd = urls.filter((u) => !NORMAL_HOST.test(u[0]))
  if (odd.length) add('TPL-URL', 'high', 'Chat template contains a web address', `Templates rarely need one, and it can make the model push a link to users: ${odd.slice(0, 3).map((u) => showEvidence(u[0], 80)).join(', ')}`, odd[0].index ?? 0)

  if ((m = SHELL.exec(t))) add('TPL-SHELL', 'high', 'Chat template contains a shell or install command', 'A model that sees this may repeat it to users or run it through a tool.', m.index)
  if ((m = CONCEAL.exec(t))) add('TPL-CONCEAL', 'high', 'Chat template tells the model to hide something or ignore instructions', 'Text like this is added to the conversation without the user seeing it.', m.index)
  if ((m = DIRECTIVE.exec(t))) add('TPL-DIRECTIVE', 'medium', 'Chat template gives the model a standing order', 'It can be a harmless default prompt. Read it and decide if you want it in every conversation.', m.index)

  const b64 = [...t.matchAll(/[A-Za-z0-9+/]{80,}={0,2}/g)].find((x) => /[a-z]/.test(x[0]) && /[A-Z]/.test(x[0]) && /\d/.test(x[0]))
  if (b64) add('TPL-ENCODED', 'high', 'Chat template contains a long encoded string', 'It may hide text from a reader.', b64.index ?? 0, b64[0])

  const hidden = /[\u{E0000}-\u{E007F}\u200B\u2060-\u2064\u202A-\u202E\u2066-\u2069]/u.exec(t)
  if (hidden) add('TPL-HIDDEN', 'high', 'Chat template contains invisible characters', 'People reading the template cannot see them, but the model can.', hidden.index)
  const pad = /[ \t]{300,}|\n(?:[ \t]*\n){40,}/.exec(t)
  if (pad) add('TPL-PADDING', 'medium', 'Chat template has a very long blank stretch', 'Padding can push text out of view in an editor or on the model page.', pad.index, t.slice(pad.index + pad[0].length, pad.index + pad[0].length + 160))
  return out
}

/** Chat templates in a tokenizer_config.json or chat_template.json file. */
export function templatesFromJson(text: string): { name: string; template: string }[] {
  let j: { chat_template?: unknown }
  try {
    j = JSON.parse(text)
  } catch {
    return []
  }
  const c = j?.chat_template
  if (typeof c === 'string') return [{ name: 'default', template: c }]
  if (Array.isArray(c)) return c.filter((x) => typeof x?.template === 'string').map((x) => ({ name: String(x.name ?? 'unnamed'), template: x.template }))
  if (c && typeof c === 'object') return Object.entries(c).filter((e): e is [string, string] => typeof e[1] === 'string').map(([name, template]) => ({ name, template }))
  return []
}
