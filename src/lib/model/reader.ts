// Random access to a model file without downloading it: HTTP range requests for Hugging Face, File.slice for local files.

export interface ByteSource {
  size: number
  /** Bytes [start, end). May return fewer bytes only at the end of the file. */
  read(start: number, end: number): Promise<Uint8Array<ArrayBuffer>>
}

export const fileSource = (file: Blob): ByteSource => ({
  size: file.size,
  read: async (start, end) => new Uint8Array(await file.slice(start, Math.min(end, file.size)).arrayBuffer()),
})

/**
 * Reads with a single `Range: bytes=a-b` header, which browsers send without a CORS preflight.
 * If the server ignores the range and starts sending the whole file, the read stops instead of downloading it.
 */
export function urlSource(url: string, size: number, opts: { signal?: AbortSignal; onBytes?: (n: number) => void } = {}): ByteSource {
  return {
    size,
    async read(start, end) {
      const stop = Math.min(end, size)
      if (stop <= start) return new Uint8Array(0)
      const want = stop - start
      const ctl = new AbortController()
      const signal = opts.signal ? AbortSignal.any([opts.signal, ctl.signal]) : ctl.signal
      const res = await fetch(url, { headers: { Range: `bytes=${start}-${stop - 1}` }, signal })
      if (res.status !== 206 && !(res.status === 200 && start === 0)) {
        ctl.abort()
        if (res.status === 200) throw new Error('The server does not support partial downloads.')
        throw new Error(res.status === 401 || res.status === 403 ? 'Access denied (gated or private model).' : `HTTP ${res.status}`)
      }
      const out = new Uint8Array(want)
      let n = 0
      const rd = res.body!.getReader()
      while (n < want) {
        const { done, value } = await rd.read()
        if (done) break
        opts.onBytes?.(value.length)
        out.set(value.subarray(0, want - n), n)
        n += Math.min(value.length, want - n)
      }
      if (n < want) throw new Error('The download ended early.')
      if (res.status === 200) ctl.abort()
      return out
    },
  }
}

/** Thrown by header parsers that need bytes past the part read so far. */
export class NeedMore extends Error {}

/** Reads the start of a file and grows it until `parse` succeeds or `max` bytes were read. */
export async function parseGrowing<T>(src: ByteSource, parse: (buf: Uint8Array) => T, first: number, max: number): Promise<T> {
  let buf = await src.read(0, first)
  for (;;) {
    try {
      return parse(buf)
    } catch (e) {
      if (!(e instanceof NeedMore)) throw e
      if (buf.length >= src.size) throw new Error('The file ends inside its header (truncated or damaged).')
      if (buf.length >= max) throw new Error(`The header is larger than ${Math.round(max / 1048576)} MB.`)
      const more = await src.read(buf.length, Math.min(buf.length * 2, max))
      const next = new Uint8Array(buf.length + more.length)
      next.set(buf)
      next.set(more, buf.length)
      buf = next
    }
  }
}
