export interface PickedFile {
  file: File
  path: string
}

// Minimal typings for the File and Directory Entries API.
interface FsEntry {
  isFile: boolean
  isDirectory: boolean
  name: string
  fullPath: string
}
interface FsFileEntry extends FsEntry {
  file(ok: (f: File) => void, err: (e: unknown) => void): void
}
interface FsDirEntry extends FsEntry {
  createReader(): { readEntries(ok: (e: FsEntry[]) => void, err: (e: unknown) => void): void }
}

async function walk(entry: FsEntry, out: PickedFile[], limit: number, includeVendor: boolean): Promise<void> {
  if (out.length >= limit) return
  if (entry.isFile) {
    const f = await new Promise<File>((ok, err) => (entry as FsFileEntry).file(ok, err))
    out.push({ file: f, path: entry.fullPath.replace(/^\//, '') })
  } else if (entry.isDirectory) {
    if (entry.name === '.git' || (!includeVendor && entry.name === 'node_modules')) return
    const reader = (entry as FsDirEntry).createReader()
    for (;;) {
      const batch = await new Promise<FsEntry[]>((ok, err) => reader.readEntries(ok, err))
      if (!batch.length) break
      for (const e of batch) await walk(e, out, limit, includeVendor)
    }
  }
}

export async function filesFromDrop(dt: DataTransfer, includeVendor: boolean, limit = 50_000): Promise<PickedFile[]> {
  const out: PickedFile[] = []
  const entries = [...dt.items]
    .map((i) => (i as DataTransferItem & { webkitGetAsEntry?: () => FsEntry | null }).webkitGetAsEntry?.())
    .filter(Boolean) as FsEntry[]
  if (entries.length) {
    for (const e of entries) await walk(e, out, limit, includeVendor)
    return out
  }
  return [...dt.files].map((f) => ({ file: f, path: f.name }))
}

export function filesFromInput(list: FileList | null): PickedFile[] {
  return [...(list ?? [])].map((f) => ({ file: f, path: f.webkitRelativePath || f.name }))
}
