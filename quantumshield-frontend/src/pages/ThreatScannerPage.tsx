import { useState, type FormEvent } from 'react'
import {
  scanAttachment,
  scanEmail,
  scanUrl,
  type AttachmentScanResult,
  type EmailScanResult,
  type UrlScanResult,
} from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { ToolShell, ToolCard } from '../components/ToolShell'

function VerdictBadge({ verdict, riskScore }: { verdict: string; riskScore: number }) {
  const color =
    verdict === 'SAFE' ? 'var(--color-quantum)' : verdict === 'SUSPICIOUS' ? '#FFB057' : 'var(--color-danger)'
  const bg =
    verdict === 'SAFE' ? 'rgba(76,211,194,0.1)' : verdict === 'SUSPICIOUS' ? 'rgba(255,176,87,0.12)' : 'rgba(229,72,77,0.1)'

  return (
    <div className="flex items-center gap-3 mb-3">
      <span className="text-sm font-medium px-3 py-1 rounded-full" style={{ color, backgroundColor: bg, fontFamily: 'var(--font-display)' }}>
        {verdict}
      </span>
      <span className="text-xs" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
        Risk score: {riskScore}/100
      </span>
    </div>
  )
}

function IndicatorList({ indicators }: { indicators: string[] }) {
  return (
    <ul className="space-y-1.5">
      {indicators.map((ind, i) => (
        <li key={i} className="text-xs flex gap-2" style={{ color: 'var(--color-ink-dim)' }}>
          <span style={{ color: 'var(--color-ink-dim)' }}>•</span>
          {ind}
        </li>
      ))}
    </ul>
  )
}

export default function ThreatScannerPage() {
  return (
    <ToolShell
      title="Threat Detection"
      subtitle="Rule-based, explainable heuristics -- not a trained ML model. Each verdict comes with the exact reasons behind it, which a black-box classifier alone can't give you."
    >
      <UrlScannerCard />
      <EmailScannerCard />
      <AttachmentScannerCard />
    </ToolShell>
  )
}

function UrlScannerCard() {
  const [url, setUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<UrlScanResult | null>(null)

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const res = await scanUrl(url)
      setResult(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Scan failed.'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <ToolCard title="URL scanner">
      <form onSubmit={handleSubmit} className="flex gap-3 mb-4">
        <input
          className="qs-field"
          placeholder="http://example.com/login"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          required
        />
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60 whitespace-nowrap"
          style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
        >
          {loading ? 'Scanning…' : 'Scan'}
        </button>
      </form>
      {error && (
        <p className="text-sm rounded-md px-3 py-2 mb-3" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
          {error}
        </p>
      )}
      {result && (
        <>
          <VerdictBadge verdict={result.verdict} riskScore={result.riskScore} />
          <IndicatorList indicators={result.indicators} />
        </>
      )}
    </ToolCard>
  )
}

function EmailScannerCard() {
  const [subject, setSubject] = useState('')
  const [body, setBody] = useState('')
  const [senderEmail, setSenderEmail] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<EmailScanResult | null>(null)

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const res = await scanEmail(subject, body, senderEmail)
      setResult(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Scan failed.'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <ToolCard title="Email / spam scanner">
      <form onSubmit={handleSubmit} className="space-y-3 mb-4">
        <input className="qs-field" placeholder="Subject (optional)" value={subject} onChange={(e) => setSubject(e.target.value)} />
        <input
          className="qs-field"
          placeholder="Sender email (optional, e.g. PayPal Support <support@paypa1-alert.ru>)"
          value={senderEmail}
          onChange={(e) => setSenderEmail(e.target.value)}
        />
        <textarea
          className="qs-field"
          rows={4}
          placeholder="Paste the email body here"
          value={body}
          onChange={(e) => setBody(e.target.value)}
          required
        />
        {error && (
          <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
            {error}
          </p>
        )}
        <button
          type="submit"
          disabled={loading}
          className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
          style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
        >
          {loading ? 'Scanning…' : 'Scan'}
        </button>
      </form>
      {result && (
        <>
          <VerdictBadge verdict={result.verdict} riskScore={result.riskScore} />
          <IndicatorList indicators={result.indicators} />
          {result.linksFound.length > 0 && (
            <div className="mt-4 pt-4" style={{ borderTop: '1px solid var(--color-line)' }}>
              <p className="text-xs mb-2" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                Links found in the message
              </p>
              {result.linksFound.map((link, i) => (
                <div key={i} className="mb-3">
                  <p className="text-xs break-all mb-1" style={{ color: 'var(--color-ink)', fontFamily: 'var(--font-mono)' }}>
                    {link.url}
                  </p>
                  <VerdictBadge verdict={link.verdict} riskScore={link.riskScore} />
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </ToolCard>
  )
}

function AttachmentScannerCard() {
  const [file, setFile] = useState<File | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<AttachmentScanResult | null>(null)

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!file) return
    setError(null)
    setLoading(true)
    try {
      const res = await scanAttachment(file)
      setResult(res.data)
    } catch (err) {
      setError(extractErrorMessage(err, 'Scan failed.'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <ToolCard title="Attachment scanner">
      <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
        Checks the filename AND the file's actual binary header -- try renaming a .txt file to .jpg and uploading it, to see the mismatch get caught.
      </p>
      <form onSubmit={handleSubmit} className="flex items-center gap-3 mb-4">
        <input
          type="file"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="text-xs"
          style={{ color: 'var(--color-ink-dim)' }}
        />
        <button
          type="submit"
          disabled={loading || !file}
          className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60 whitespace-nowrap"
          style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
        >
          {loading ? 'Scanning…' : 'Scan file'}
        </button>
      </form>
      {error && (
        <p className="text-sm rounded-md px-3 py-2 mb-3" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
          {error}
        </p>
      )}
      {result && (
        <>
          <p className="text-xs mb-2" style={{ color: 'var(--color-ink)', fontFamily: 'var(--font-mono)' }}>
            {result.fileName} ({result.fileSizeBytes.toLocaleString()} bytes)
          </p>
          <VerdictBadge verdict={result.verdict} riskScore={result.riskScore} />
          <IndicatorList indicators={result.indicators} />
        </>
      )}
    </ToolCard>
  )
}
