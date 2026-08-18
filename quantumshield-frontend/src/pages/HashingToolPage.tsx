import { useState, type FormEvent } from 'react'
import { hash, verifyHash, type HashAlgorithm } from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { ToolShell, ToolCard, CopyableOutput } from '../components/ToolShell'

const ALGORITHMS: { value: HashAlgorithm; label: string; note: string }[] = [
  { value: 'sha256', label: 'SHA-256', note: 'Fast, no salt -- good for file integrity checks, unsafe for passwords.' },
  { value: 'bcrypt', label: 'BCrypt', note: 'Salted, deliberately slow -- the long-standing password-hashing standard.' },
  { value: 'pbkdf2', label: 'PBKDF2', note: 'Salted, tunable iteration count -- NIST-approved.' },
  { value: 'argon2', label: 'Argon2', note: 'Newest, won the Password Hashing Competition -- best resistance to GPU cracking.' },
]

export default function HashingToolPage() {
  const [algorithm, setAlgorithm] = useState<HashAlgorithm>('bcrypt')
  const [plainText, setPlainText] = useState('')
  const [hashing, setHashing] = useState(false)
  const [hashError, setHashError] = useState<string | null>(null)
  const [hashResult, setHashResult] = useState<string | null>(null)

  const [verifyPlainText, setVerifyPlainText] = useState('')
  const [verifyHashValue, setVerifyHashValue] = useState('')
  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState<string | null>(null)
  const [verifyResult, setVerifyResult] = useState<boolean | null>(null)

  const canVerify = algorithm !== 'sha256'

  async function handleHash(e: FormEvent) {
    e.preventDefault()
    setHashError(null)
    setHashing(true)
    try {
      const res = await hash(algorithm, plainText)
      setHashResult(res.data.hash)
    } catch (err) {
      setHashError(extractErrorMessage(err, 'Hashing failed.'))
    } finally {
      setHashing(false)
    }
  }

  function useForVerify() {
    if (!hashResult) return
    setVerifyPlainText(plainText)
    setVerifyHashValue(hashResult)
    setVerifyResult(null)
    setVerifyError(null)
  }

  async function handleVerify(e: FormEvent) {
    e.preventDefault()
    setVerifyError(null)
    setVerifying(true)
    setVerifyResult(null)
    try {
      const res = await verifyHash(algorithm as Exclude<HashAlgorithm, 'sha256'>, verifyPlainText, verifyHashValue)
      setVerifyResult(res.data.valid)
    } catch (err) {
      setVerifyError(extractErrorMessage(err, 'Verification failed.'))
    } finally {
      setVerifying(false)
    }
  }

  return (
    <ToolShell
      title="Hashing"
      subtitle="One-way -- there's no decrypt. You never recover the original text; you hash new input and compare hashes. This is why passwords are stored as hashes, never encrypted."
    >
      <ToolCard title="Algorithm">
        <div className="grid sm:grid-cols-2 gap-3">
          {ALGORITHMS.map((a) => (
            <button
              key={a.value}
              type="button"
              onClick={() => {
                setAlgorithm(a.value)
                setHashResult(null)
                setVerifyResult(null)
              }}
              className="text-left p-3 rounded-lg"
              style={{
                border: `1px solid ${algorithm === a.value ? 'var(--color-quantum)' : 'var(--color-line)'}`,
                backgroundColor: algorithm === a.value ? 'rgba(76,211,194,0.08)' : 'transparent',
              }}
            >
              <div className="text-sm mb-1" style={{ fontFamily: 'var(--font-display)', color: 'var(--color-ink)' }}>
                {a.label}
              </div>
              <div className="text-xs" style={{ color: 'var(--color-ink-dim)' }}>
                {a.note}
              </div>
            </button>
          ))}
        </div>
      </ToolCard>

      <ToolCard title={`Hash with ${ALGORITHMS.find((a) => a.value === algorithm)?.label}`}>
        <form onSubmit={handleHash} className="space-y-4">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Plain text
            </span>
            <input className="qs-field" value={plainText} onChange={(e) => setPlainText(e.target.value)} required />
          </label>
          {hashError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {hashError}
            </p>
          )}
          <button
            type="submit"
            disabled={hashing}
            className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
            style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
          >
            {hashing ? 'Hashing…' : 'Hash'}
          </button>
        </form>

        {hashResult && (
          <div className="mt-6 pt-6" style={{ borderTop: '1px solid var(--color-line)' }}>
            <CopyableOutput label="Hash" value={hashResult} />
            {canVerify && (
              <>
                <button type="button" onClick={useForVerify} className="text-xs" style={{ color: 'var(--color-quantum)' }}>
                  ↓ Use this to test verification below
                </button>
                <p className="text-xs mt-2" style={{ color: 'var(--color-ink-dim)' }}>
                  Hash the same text again -- notice the output is different each time, yet both still verify correctly. That's the salt at work.
                </p>
              </>
            )}
          </div>
        )}
      </ToolCard>

      {canVerify && (
        <ToolCard title="Verify">
          <form onSubmit={handleVerify} className="space-y-4">
            <label className="block">
              <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                Plain text
              </span>
              <input className="qs-field" value={verifyPlainText} onChange={(e) => setVerifyPlainText(e.target.value)} required />
            </label>
            <label className="block">
              <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                Hash
              </span>
              <textarea
                className="qs-field"
                rows={2}
                value={verifyHashValue}
                onChange={(e) => setVerifyHashValue(e.target.value)}
                required
              />
            </label>
            {verifyError && (
              <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
                {verifyError}
              </p>
            )}
            <button
              type="submit"
              disabled={verifying}
              className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
              style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
            >
              {verifying ? 'Verifying…' : 'Verify'}
            </button>
          </form>
          {verifyResult !== null && (
            <p
              className="text-sm rounded-md px-3 py-2 inline-block mt-4"
              style={{
                color: verifyResult ? 'var(--color-quantum)' : 'var(--color-danger)',
                backgroundColor: verifyResult ? 'rgba(76,211,194,0.1)' : 'rgba(229,72,77,0.1)',
              }}
            >
              {verifyResult ? '✓ Matches' : '✗ Does not match'}
            </p>
          )}
        </ToolCard>
      )}
    </ToolShell>
  )
}
