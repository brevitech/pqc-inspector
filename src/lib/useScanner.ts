import { useCallback, useRef, useState } from 'react'
import type { WorkerRequest, WorkerResponse } from '../worker/scan.worker'
import type { ScanResult } from './types'
import { scanTls } from './tls'

export interface Progress {
  phase: string
  done: number
  total: number
}

export function useScanner() {
  const workerRef = useRef<Worker | null>(null)
  const abortRef = useRef<AbortController | null>(null)
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<Progress | null>(null)
  const [result, setResult] = useState<ScanResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  const cancel = useCallback(() => {
    workerRef.current?.terminate()
    workerRef.current = null
    abortRef.current?.abort()
    abortRef.current = null
    setBusy(false)
    setProgress(null)
  }, [])

  const run = useCallback(
    (req: WorkerRequest) => {
      cancel()
      setError(null)
      setBusy(true)
      setProgress({ phase: 'Starting', done: 0, total: 0 })
      const w = new Worker(new URL('../worker/scan.worker.ts', import.meta.url), { type: 'module' })
      workerRef.current = w
      w.onmessage = (ev: MessageEvent<WorkerResponse>) => {
        const m = ev.data
        if (m.type === 'progress') setProgress({ phase: m.phase, done: m.done, total: m.total })
        else {
          if (m.type === 'result') setResult(m.result)
          else setError(m.message)
          w.terminate()
          workerRef.current = null
          setBusy(false)
          setProgress(null)
        }
      }
      w.onerror = (e) => {
        setError(e.message || 'Scanner crashed')
        cancel()
      }
      w.postMessage(req)
    },
    [cancel],
  )

  const runTls = useCallback(
    async (target: string) => {
      cancel()
      setError(null)
      setBusy(true)
      setProgress({ phase: 'Running TLS handshakes (about 10 s)', done: 0, total: 0 })
      const ac = new AbortController()
      abortRef.current = ac
      try {
        setResult(await scanTls(target, ac.signal))
      } catch (e) {
        if ((e as Error).name !== 'AbortError') setError((e as Error).message)
      } finally {
        if (abortRef.current === ac) {
          abortRef.current = null
          setBusy(false)
          setProgress(null)
        }
      }
    },
    [cancel],
  )

  return { run, runTls, cancel, busy, progress, result, error, setResult }
}
