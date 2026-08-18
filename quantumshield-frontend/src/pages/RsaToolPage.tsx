import { useState, type FormEvent } from 'react'
import { rsaDecrypt, rsaEncrypt, rsaGenerateKeyPair, rsaSign, rsaVerify } from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { ToolShell, ToolCard, CopyableOutput } from '../components/ToolShell'

export default function RsaToolPage() {
  // --- Shared keypair, used by both cards below ---
  const [publicKey, setPublicKey] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [generating, setGenerating] = useState(false)

  async function handleGenerateKeyPair() {
    setGenerating(true)
    try {
      const res = await rsaGenerateKeyPair()
      setPublicKey(res.data.publicKey)
      setPrivateKey(res.data.privateKey)
    } finally {
      setGenerating(false)
    }
  }

  // --- Encrypt / decrypt ---
  const [plainText, setPlainText] = useState('')
  const [encrypting, setEncrypting] = useState(false)
  const [encryptError, setEncryptError] = useState<string | null>(null)
  const [cipherText, setCipherText] = useState('')

  const [decryptCipherText, setDecryptCipherText] = useState('')
  const [decrypting, setDecrypting] = useState(false)
  const [decryptError, setDecryptError] = useState<string | null>(null)
  const [decryptedText, setDecryptedText] = useState<string | null>(null)

  async function handleEncrypt(e: FormEvent) {
    e.preventDefault()
    setEncryptError(null)
    setEncrypting(true)
    try {
      const res = await rsaEncrypt(plainText, publicKey)
      setCipherText(res.data.cipherText)
    } catch (err) {
      setEncryptError(extractErrorMessage(err, 'Encryption failed. RSA can only encrypt short messages -- try something under ~190 bytes.'))
    } finally {
      setEncrypting(false)
    }
  }

  async function handleDecrypt(e: FormEvent) {
    e.preventDefault()
    setDecryptError(null)
    setDecrypting(true)
    try {
      const res = await rsaDecrypt(decryptCipherText, privateKey)
      setDecryptedText(res.data.plainText)
    } catch (err) {
      setDecryptError(extractErrorMessage(err, 'Decryption failed -- check the cipherText and private key match.'))
    } finally {
      setDecrypting(false)
    }
  }

  // --- Sign / verify ---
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
      const res = await rsaSign(signMessage, privateKey)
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
      const res = await rsaVerify(verifyMessage, verifySignature, publicKey)
      setVerifyResult(res.data.valid)
    } catch (err) {
      setVerifyError(extractErrorMessage(err, 'Verification failed.'))
    } finally {
      setVerifying(false)
    }
  }

  return (
    <ToolShell
      title="RSA"
      subtitle="Asymmetric encryption and digital signatures -- a public key anyone can use to lock a message or check a signature, a private key only you hold to unlock or sign."
    >
      <ToolCard title="Key pair">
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
      </ToolCard>

      <ToolCard title="Encrypt / Decrypt">
        <form onSubmit={handleEncrypt} className="space-y-3 mb-6">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Plain text (short -- RSA has a strict size limit)
            </span>
            <input className="qs-field" value={plainText} onChange={(e) => setPlainText(e.target.value)} required />
          </label>
          {encryptError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {encryptError}
            </p>
          )}
          <button
            type="submit"
            disabled={encrypting || !publicKey}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {encrypting ? 'Encrypting…' : publicKey ? 'Encrypt with public key' : 'Generate a key pair first'}
          </button>
          {cipherText && <div className="mt-3"><CopyableOutput label="Cipher text" value={cipherText} /></div>}
        </form>

        <form onSubmit={handleDecrypt} className="space-y-3 pt-5" style={{ borderTop: '1px solid var(--color-line)' }}>
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Cipher text
            </span>
            <textarea
              className="qs-field"
              rows={2}
              value={decryptCipherText}
              onChange={(e) => setDecryptCipherText(e.target.value)}
              required
            />
          </label>
          {decryptError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {decryptError}
            </p>
          )}
          <div className="flex items-center gap-3">
            <button
              type="submit"
              disabled={decrypting || !privateKey}
              className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
              style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
            >
              {decrypting ? 'Decrypting…' : 'Decrypt with private key'}
            </button>
            {cipherText && (
              <button
                type="button"
                onClick={() => setDecryptCipherText(cipherText)}
                className="text-xs"
                style={{ color: 'var(--color-quantum)' }}
              >
                Use cipher text above
              </button>
            )}
          </div>
          {decryptedText !== null && <CopyableOutput label="Recovered plain text" value={decryptedText} />}
        </form>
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
