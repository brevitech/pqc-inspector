// GGUF and safetensors header parsers. They read the header only, never the weights,
// and work out where the last tensor ends so that extra data can be found.
import { NeedMore, parseGrowing, type ByteSource } from './reader'

export interface Region {
  name: string
  start: number
  end: number
}

export interface ModelHeader {
  format: 'gguf' | 'safetensors'
  tensorNames: string[]
  /** String metadata of interest, such as chat templates. */
  meta: Record<string, string>
  /** Where the file should end, or null when a tensor type is unknown. */
  expectedEnd: number | null
  /** Unused space between tensors that is larger than normal padding. */
  gaps: { start: number; end: number }[]
  overlaps: string[]
  unknownTypes: number[]
}

const MB = 1024 * 1024
const MAX_TENSORS = 200_000
const MAX_KV = 100_000

// ggml type -> [block size, bytes per block], from gguf-py constants.py.
const GGML_SIZES: Record<number, [number, number]> = {
  0: [1, 4], 1: [1, 2], 2: [32, 18], 3: [32, 20], 6: [32, 22], 7: [32, 24], 8: [32, 34], 9: [32, 36],
  10: [256, 84], 11: [256, 110], 12: [256, 144], 13: [256, 176], 14: [256, 210], 15: [256, 292],
  16: [256, 66], 17: [256, 74], 18: [256, 98], 19: [256, 50], 20: [32, 18], 21: [256, 110], 22: [256, 82], 23: [256, 136],
  24: [1, 1], 25: [1, 2], 26: [1, 4], 27: [1, 8], 28: [1, 8], 29: [256, 56], 30: [1, 2], 34: [256, 54], 35: [256, 66],
  // Retired types still found in older uploads: Q4_0_4_4, Q4_0_4_8, Q4_0_8_8 and the IQ4_NL variants. Same size as Q4_0 and IQ4_NL.
  31: [32, 18], 32: [32, 18], 33: [32, 18], 36: [32, 18], 37: [32, 18], 38: [32, 18],
  39: [32, 17], 40: [64, 36], 41: [128, 18], 42: [64, 18], 43: [1, 1], 143: [128, 28],
}

const VALUE_SIZE: Record<number, number> = { 0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8 }
const STRING = 8
const ARRAY = 9

const alignUp = (n: number, a: number) => Math.ceil(n / a) * a

function layout(regions: Region[], dataStart: number, slack: number) {
  const gaps: { start: number; end: number }[] = []
  const overlaps: string[] = []
  let at = dataStart
  for (const r of [...regions].sort((a, b) => a.start - b.start || a.end - b.end)) {
    if (r.start - at >= Math.max(slack, 1)) gaps.push({ start: at, end: r.start })
    if (r.start < at && r.end > r.start) overlaps.push(r.name)
    at = Math.max(at, r.end)
  }
  return { gaps, overlaps, end: at }
}

export function parseGguf(buf: Uint8Array): ModelHeader {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  let p = 0
  let le = true
  const need = (n: number) => {
    if (p + n > buf.length) throw new NeedMore()
  }
  const u32 = () => {
    need(4)
    p += 4
    return dv.getUint32(p - 4, le)
  }
  const u64 = () => {
    need(8)
    p += 8
    const v = dv.getBigUint64(p - 8, le)
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Not a valid GGUF header (number out of range).')
    return Number(v)
  }
  const skip = (n: number) => {
    need(n)
    p += n
  }
  const td = new TextDecoder()
  const str = () => {
    const n = u64()
    need(n)
    p += n
    return td.decode(buf.subarray(p - n, p))
  }

  need(8)
  if (td.decode(buf.subarray(0, 4)) !== 'GGUF') throw new Error('Not a GGUF file (wrong signature).')
  p = 4
  let version = u32()
  if (version > 0xffff) {
    le = false
    p = 4
    version = u32()
  }
  if (version !== 2 && version !== 3) throw new Error(`Unsupported GGUF version ${version}.`)
  const nTensors = u64()
  const nKv = u64()
  if (nTensors > MAX_TENSORS || nKv > MAX_KV) throw new Error('Not a valid GGUF header (too many entries).')

  const meta: Record<string, string> = {}
  let alignment = 32
  const skipValue = (type: number, depth: number) => {
    if (type === STRING) skip(u64())
    else if (type === ARRAY) {
      if (depth > 4) throw new Error('Not a valid GGUF header (nested arrays).')
      const t = u32()
      const n = u64()
      if (VALUE_SIZE[t]) skip(n * VALUE_SIZE[t])
      else for (let i = 0; i < n; i++) skipValue(t, depth + 1)
    } else if (VALUE_SIZE[type]) skip(VALUE_SIZE[type])
    else throw new Error(`Not a valid GGUF header (value type ${type}).`)
  }
  for (let i = 0; i < nKv; i++) {
    const key = str()
    const type = u32()
    if (key === 'general.alignment' && type === 4) alignment = u32()
    else if (type === STRING && /^(general\.|tokenizer\.chat_template)/.test(key)) meta[key] = str()
    else skipValue(type, 0)
  }
  if (!alignment || alignment % 8) throw new Error(`Not a valid GGUF header (alignment ${alignment}).`)

  const raw: { name: string; elems: number; row: number; type: number; offset: number }[] = []
  for (let i = 0; i < nTensors; i++) {
    const name = str()
    const nd = u32()
    if (nd > 8) throw new Error('Not a valid GGUF header (tensor dimensions).')
    const dims = Array.from({ length: nd }, u64)
    raw.push({ name, elems: dims.reduce((a, b) => a * b, 1), row: dims[0] ?? 1, type: u32(), offset: u64() })
  }
  const dataStart = nTensors ? alignUp(p, alignment) : p
  const unknown = new Set<number>()
  const regions: Region[] = []
  for (const t of raw) {
    const s = GGML_SIZES[t.type]
    if (!s) {
      unknown.add(t.type)
      continue
    }
    const start = dataStart + t.offset
    regions.push({ name: t.name, start, end: start + (t.elems / s[0]) * s[1] })
  }
  const base = { format: 'gguf' as const, tensorNames: raw.map((t) => t.name), meta, unknownTypes: [...unknown] }
  if (unknown.size) return { ...base, expectedEnd: null, gaps: [], overlaps: [] }
  const l = layout(regions, dataStart, alignment)
  return { ...base, expectedEnd: l.end, gaps: l.gaps, overlaps: l.overlaps }
}

export function parseSafetensors(buf: Uint8Array): ModelHeader {
  if (buf.length < 8) throw new NeedMore()
  const big = new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getBigUint64(0, true)
  // The reference parser rejects headers over 100 MB.
  if (big > 100_000_000n || big < 2n) throw new Error('Not a valid safetensors header.')
  const n = Number(big)
  if (buf.length < 8 + n) throw new NeedMore()
  let j: Record<string, { data_offsets?: unknown } | null>
  try {
    j = JSON.parse(new TextDecoder().decode(buf.subarray(8, 8 + n)))
  } catch {
    throw new Error('Not a valid safetensors header.')
  }
  if (!j || typeof j !== 'object' || Array.isArray(j)) throw new Error('Not a valid safetensors header.')
  const dataStart = 8 + n
  const regions: Region[] = []
  for (const [name, t] of Object.entries(j)) {
    if (name === '__metadata__') continue
    const o = t?.data_offsets
    if (!Array.isArray(o) || !Number.isSafeInteger(o[0]) || !Number.isSafeInteger(o[1]) || o[0] < 0 || o[1] < o[0]) throw new Error('Not a valid safetensors header (tensor offsets).')
    regions.push({ name, start: dataStart + o[0], end: dataStart + o[1] })
  }
  const l = layout(regions, dataStart, 1)
  return { format: 'safetensors', tensorNames: regions.map((r) => r.name), meta: {}, unknownTypes: [], expectedEnd: l.end, gaps: l.gaps, overlaps: l.overlaps }
}

export const readHeader = (src: ByteSource, format: 'gguf' | 'safetensors'): Promise<ModelHeader> =>
  format === 'gguf' ? parseGrowing(src, parseGguf, 2 * MB, 128 * MB) : parseGrowing(src, parseSafetensors, 256 * 1024, 101 * MB)

export const formatOf = (path: string): 'gguf' | 'safetensors' | null => (/\.gguf$/i.test(path) ? 'gguf' : /\.safetensors$/i.test(path) ? 'safetensors' : null)
