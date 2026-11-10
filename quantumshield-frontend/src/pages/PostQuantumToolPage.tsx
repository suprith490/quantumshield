import { useState, type FormEvent } from 'react'
import {
  mlDsaGenerateKeyPair,
  mlDsaSign,
  mlDsaVerify,
  mlKemDecapsulate,
  mlKemEncapsulate,
  mlKemGenerateKeyPair,
} from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { ToolShell, ToolCard, CopyableOutput } from '../components/ToolShell'

export default function PostQuantumToolPage() {
  return (
    <ToolShell
      title="Post-Quantum Cryptography"
      subtitle="NIST-standardized algorithms designed to stay secure even against a future quantum computer -- built on the mathematics of lattices rather than the factoring/discrete-log problems classical RSA and ECC depend on."
    >
      <MlKemSection />
      <MlDsaSection />
    </ToolShell>
  )
}

function MlKemSection() {
  const [publicKey, setPublicKey] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [generating, setGenerating] = useState(false)

  const [encapsulating, setEncapsulating] = useState(false)
  const [encapsulateError, setEncapsulateError] = useState<string | null>(null)
  const [sharedSecret, setSharedSecret] = useState('')
  const [encapsulation, setEncapsulation] = useState('')

  const [decapsPrivateKey, setDecapsPrivateKey] = useState('')
  const [decapsEncapsulation, setDecapsEncapsulation] = useState('')
  const [decapsulating, setDecapsulating] = useState(false)
  const [decapsulateError, setDecapsulateError] = useState<string | null>(null)
  const [recoveredSecret, setRecoveredSecret] = useState<string | null>(null)

  async function handleGenerateKeyPair() {
    setGenerating(true)
    try {
      const res = await mlKemGenerateKeyPair()
      setPublicKey(res.data.publicKey)
      setPrivateKey(res.data.privateKey)
    } finally {
      setGenerating(false)
    }
  }

  async function handleEncapsulate(e: FormEvent) {
    e.preventDefault()
    setEncapsulateError(null)
    setEncapsulating(true)
    try {
      const res = await mlKemEncapsulate(publicKey)
      setSharedSecret(res.data.sharedSecret)
      setEncapsulation(res.data.encapsulation)
    } catch (err) {
      setEncapsulateError(extractErrorMessage(err, 'Encapsulation failed.'))
    } finally {
      setEncapsulating(false)
    }
  }

  function useForDecapsulate() {
    setDecapsPrivateKey(privateKey)
    setDecapsEncapsulation(encapsulation)
    setRecoveredSecret(null)
    setDecapsulateError(null)
  }

  async function handleDecapsulate(e: FormEvent) {
    e.preventDefault()
    setDecapsulateError(null)
    setDecapsulating(true)
    try {
      const res = await mlKemDecapsulate(decapsPrivateKey, decapsEncapsulation)
      setRecoveredSecret(res.data.sharedSecret)
    } catch (err) {
      setDecapsulateError(extractErrorMessage(err, 'Decapsulation failed -- check the encapsulation and private key match.'))
    } finally {
      setDecapsulating(false)
    }
  }

  const secretsMatch = recoveredSecret !== null && recoveredSecret === sharedSecret

  return (
    <ToolCard title="ML-KEM -- Key Encapsulation">
      <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
        Unlike RSA, the public key here doesn't encrypt your message directly -- it locks a freshly generated random secret. Both sides end up holding the identical secret without ever transmitting it in the open.
      </p>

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
        </>
      )}

      <form onSubmit={handleEncapsulate} className="pt-5 mt-2" style={{ borderTop: '1px solid var(--color-line)' }}>
        <p className="text-xs mb-3" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
          Sender side -- only needs the public key
        </p>
        {encapsulateError && (
          <p className="text-sm rounded-md px-3 py-2 mb-3" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
            {encapsulateError}
          </p>
        )}
        <button
          type="submit"
          disabled={encapsulating || !publicKey}
          className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
          style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
        >
          {encapsulating ? 'Encapsulating…' : 'Encapsulate a new shared secret'}
        </button>
        {sharedSecret && (
          <div className="mt-3">
            <CopyableOutput label="Shared secret (sender's copy)" value={sharedSecret} />
            <CopyableOutput label="Encapsulation (safe to send openly)" value={encapsulation} />
            <button type="button" onClick={useForDecapsulate} className="text-xs" style={{ color: 'var(--color-quantum)' }}>
              ↓ Use this to test decapsulation below
            </button>
          </div>
        )}
      </form>

      <form onSubmit={handleDecapsulate} className="pt-5 mt-5" style={{ borderTop: '1px solid var(--color-line)' }}>
        <p className="text-xs mb-3" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
          Receiver side -- needs the private key + the encapsulation they were sent
        </p>
        <div className="space-y-3">
          <input
            className="qs-field"
            placeholder="Private key"
            value={decapsPrivateKey}
            onChange={(e) => setDecapsPrivateKey(e.target.value)}
            required
          />
          <textarea
            className="qs-field"
            rows={2}
            placeholder="Encapsulation"
            value={decapsEncapsulation}
            onChange={(e) => setDecapsEncapsulation(e.target.value)}
            required
          />
        </div>
        {decapsulateError && (
          <p className="text-sm rounded-md px-3 py-2 mt-3" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
            {decapsulateError}
          </p>
        )}
        <button
          type="submit"
          disabled={decapsulating}
          className="px-4 py-2 rounded-lg text-sm disabled:opacity-50 mt-3"
          style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
        >
          {decapsulating ? 'Decapsulating…' : 'Decapsulate'}
        </button>
        {recoveredSecret !== null && (
          <div className="mt-3">
            <CopyableOutput label="Recovered shared secret" value={recoveredSecret} />
            <p
              className="text-sm rounded-md px-3 py-2 inline-block mt-2"
              style={{
                color: secretsMatch ? 'var(--color-quantum)' : 'var(--color-danger)',
                backgroundColor: secretsMatch ? 'rgba(76,211,194,0.1)' : 'rgba(229,72,77,0.1)',
              }}
            >
              {secretsMatch ? '✓ Matches the sender\'s secret exactly' : '✗ Does not match -- check the values above'}
            </p>
          </div>
        )}
      </form>
    </ToolCard>
  )
}

function MlDsaSection() {
  const [publicKey, setPublicKey] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [generating, setGenerating] = useState(false)

  const [signMessage, setSignMessage] = useState('')
  const [signing, setSigning] = useState(false)
  const [signError, setSignError] = useState<string | null>(null)
  const [signature, setSignature] = useState('')

  const [verifyMessage, setVerifyMessage] = useState('')
  const [verifySignature, setVerifySignature] = useState('')
  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState<string | null>(null)
  const [verifyResult, setVerifyResult] = useState<boolean | null>(null)

  async function handleGenerateKeyPair() {
    setGenerating(true)
    try {
      const res = await mlDsaGenerateKeyPair()
      setPublicKey(res.data.publicKey)
      setPrivateKey(res.data.privateKey)
    } finally {
      setGenerating(false)
    }
  }

  async function handleSign(e: FormEvent) {
    e.preventDefault()
    setSignError(null)
    setSigning(true)
    try {
      const res = await mlDsaSign(signMessage, privateKey)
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
      const res = await mlDsaVerify(verifyMessage, verifySignature, publicKey)
      setVerifyResult(res.data.valid)
    } catch (err) {
      setVerifyError(extractErrorMessage(err, 'Verification failed.'))
    } finally {
      setVerifying(false)
    }
  }

  return (
    <ToolCard title="ML-DSA -- Digital Signatures">
      <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
        The quantum-safe counterpart to RSA/ECC signatures -- same sign/verify job, but the keys and signatures are noticeably larger. Try the Benchmark screen to see exactly how much larger, with real numbers from this project.
      </p>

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
        </>
      )}

      <form onSubmit={handleSign} className="space-y-3 pt-5 mt-2" style={{ borderTop: '1px solid var(--color-line)' }}>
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

      <form onSubmit={handleVerify} className="space-y-3 pt-5 mt-5" style={{ borderTop: '1px solid var(--color-line)' }}>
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
  )
}
