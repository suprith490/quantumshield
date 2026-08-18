import { useState, type FormEvent } from 'react'
import { eccGenerateKeyPair, eccSign, eccVerify } from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { ToolShell, ToolCard, CopyableOutput } from '../components/ToolShell'

export default function EccToolPage() {
  const [publicKey, setPublicKey] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [generating, setGenerating] = useState(false)

  async function handleGenerateKeyPair() {
    setGenerating(true)
    try {
      const res = await eccGenerateKeyPair()
      setPublicKey(res.data.publicKey)
      setPrivateKey(res.data.privateKey)
    } finally {
      setGenerating(false)
    }
  }

  const [signMessage, setSignMessage] = useState('')
  const [signing, setSigning] = useState(false)
  const [signError, setSignError] = useState<string | null>(null)
  const [signature, setSignature] = useState('')

  const [verifyMessage, setVerifyMessage] = useState('')
  const [verifySignature, setVerifySignature] = useState('')
  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState<string | null>(null)
  const [verifyResult, setVerifyResult] = useState<boolean | null>(null)

  async function handleSign(e: FormEvent) {
    e.preventDefault()
    setSignError(null)
    setSigning(true)
    try {
      const res = await eccSign(signMessage, privateKey)
      setSignature(res.data.signature)
    } catch (err) {
      setSignError(extractErrorMessage(err, 'Signing failed.'))
    } finally {
      setSigning(false)
    }
  }

  function useSignatureForVerify() {
    setVerifyMessage(signMessage)
    setVerifySignature(signature)
    setVerifyResult(null)
    setVerifyError(null)
  }

  async function handleVerify(e: FormEvent) {
    e.preventDefault()
    setVerifyError(null)
    setVerifying(true)
    setVerifyResult(null)
    try {
      const res = await eccVerify(verifyMessage, verifySignature, publicKey)
      setVerifyResult(res.data.valid)
    } catch (err) {
      setVerifyError(extractErrorMessage(err, 'Verification failed.'))
    } finally {
      setVerifying(false)
    }
  }

  return (
    <ToolShell
      title="ECC (Elliptic Curve)"
      subtitle="The classical alternative to RSA -- same job (sign and verify), but keys and signatures are dramatically smaller for the same security level. This is why the industry moved to ECC well before post-quantum crypto became a concern."
    >
      <ToolCard title="Key pair (P-256 curve)">
        <button
          type="button"
          onClick={handleGenerateKeyPair}
          disabled={generating}
          className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60 mb-4"
          style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
        >
          {generating ? 'Generating…' : 'Generate key pair'}
        </button>
        {publicKey && (
          <>
            <CopyableOutput label="Public key" value={publicKey} />
            <CopyableOutput label="Private key" value={privateKey} />
            <p className="text-xs mt-2" style={{ color: 'var(--color-ink-dim)' }}>
              Notice how much shorter these are than the RSA keys on the RSA screen -- same idea, much smaller footprint.
            </p>
          </>
        )}
      </ToolCard>

      <ToolCard title="Sign / Verify">
        <form onSubmit={handleSign} className="space-y-3 mb-6">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Message to sign
            </span>
            <input className="qs-field" value={signMessage} onChange={(e) => setSignMessage(e.target.value)} required />
          </label>
          {signError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {signError}
            </p>
          )}
          <button
            type="submit"
            disabled={signing || !privateKey}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {signing ? 'Signing…' : privateKey ? 'Sign with private key' : 'Generate a key pair first'}
          </button>
          {signature && (
            <div className="mt-3">
              <CopyableOutput label="Signature" value={signature} />
              <button type="button" onClick={useSignatureForVerify} className="text-xs" style={{ color: 'var(--color-quantum)' }}>
                ↓ Use this message + signature to test verification below
              </button>
            </div>
          )}
        </form>

        <form onSubmit={handleVerify} className="space-y-3 pt-5" style={{ borderTop: '1px solid var(--color-line)' }}>
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Message
            </span>
            <input className="qs-field" value={verifyMessage} onChange={(e) => setVerifyMessage(e.target.value)} required />
          </label>
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Signature
            </span>
            <textarea
              className="qs-field"
              rows={2}
              value={verifySignature}
              onChange={(e) => setVerifySignature(e.target.value)}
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
            disabled={verifying || !publicKey}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {verifying ? 'Verifying…' : 'Verify with public key'}
          </button>
          {verifyResult !== null && (
            <p
              className="text-sm rounded-md px-3 py-2 inline-block"
              style={{
                color: verifyResult ? 'var(--color-quantum)' : 'var(--color-danger)',
                backgroundColor: verifyResult ? 'rgba(76,211,194,0.1)' : 'rgba(229,72,77,0.1)',
              }}
            >
              {verifyResult ? '✓ Signature is valid' : '✗ Signature is invalid'}
            </p>
          )}
        </form>
      </ToolCard>
    </ToolShell>
  )
}
