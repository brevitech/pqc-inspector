import { CheckCircle2, XCircle, KeyRound, Lock } from 'lucide-react'
import type { TlsDetails as T } from '../lib/types'
import { Card } from './ui'

const Yes = ({ ok, good = true }: { ok: boolean; good?: boolean }) =>
  ok ? (
    <CheckCircle2 size={16} className={good ? 'text-emerald-600' : 'text-orange-600'} />
  ) : (
    <XCircle size={16} className={good ? 'text-slate-400' : 'text-emerald-600'} />
  )

export function TlsDetails({ tls }: { tls: T }) {
  const cert = tls.certificate
  return (
    <Card>
      <div className="border-b border-slate-200 px-5 py-3">
        <h2 className="font-semibold text-slate-800">TLS details</h2>
        <p className="text-xs text-slate-500">
          {tls.host}:{tls.port} ({tls.ip})
        </p>
      </div>
      <div className="grid gap-6 p-5 text-sm md:grid-cols-3">
        <div>
          <p className="mb-2 flex items-center gap-1.5 font-medium text-slate-700">
            <Lock size={14} /> Negotiated (PQ-capable client)
          </p>
          {tls.negotiated ? (
            <dl className="space-y-1">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Protocol</dt>
                <dd className="font-mono">{tls.negotiated.protocol ?? '?'}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Key exchange</dt>
                <dd className={`font-mono ${tls.negotiated.group?.toLowerCase().includes('mlkem') ? 'font-semibold text-emerald-700' : ''}`}>{tls.negotiated.group ?? '?'}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Cipher</dt>
                <dd className="break-all text-right font-mono text-xs">{tls.negotiated.cipher}</dd>
              </div>
            </dl>
          ) : (
            <p className="text-slate-500">No handshake completed.</p>
          )}
        </div>
        <div>
          <p className="mb-2 font-medium text-slate-700">Protocol versions</p>
          <ul className="space-y-1">
            {Object.entries(tls.protocols).map(([v, ok]) => (
              <li key={v} className="flex items-center justify-between">
                <span>{v}</span>
                <Yes ok={ok} good={v === 'TLS 1.3' || v === 'TLS 1.2'} />
              </li>
            ))}
          </ul>
          <p className="mb-2 mt-4 font-medium text-slate-700">Hybrid PQ groups accepted</p>
          <ul className="space-y-1">
            {Object.entries(tls.hybridGroups).map(([g, ok]) => (
              <li key={g} className="flex items-center justify-between">
                <span className="font-mono text-xs">{g}</span>
                <Yes ok={ok} />
              </li>
            ))}
          </ul>
        </div>
        <div>
          <p className="mb-2 flex items-center gap-1.5 font-medium text-slate-700">
            <KeyRound size={14} /> Certificate
          </p>
          {cert && !cert.error ? (
            <dl className="space-y-1">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Key</dt>
                <dd className="text-right">
                  {cert.keyType}
                  {cert.keySize ? ` ${cert.keySize}-bit` : ''}
                  {cert.curve ? ` (${cert.curve})` : ''}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Signature</dt>
                <dd className="break-all text-right">{cert.signatureAlgorithm}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Expires</dt>
                <dd>{cert.notAfter?.slice(0, 10)}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Trusted</dt>
                <dd>{tls.verify?.code === 0 ? 'Yes' : tls.verify?.text ?? 'Unknown'}</dd>
              </div>
              <div className="pt-1 text-xs text-slate-500 break-all">{cert.subject}</div>
            </dl>
          ) : (
            <p className="text-slate-500">{cert?.error ?? 'Not available.'}</p>
          )}
        </div>
      </div>
    </Card>
  )
}
