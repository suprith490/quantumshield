import { useState, type FormEvent } from 'react'
import { hybridDecrypt, hybridDecryptFile, hybridEncrypt, hybridEncryptFile, rsaGenerateKeyPair } from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { triggerBlobDownload } from '../lib/download'
import { ToolShell, ToolCard, CopyableOutput } from '../components/ToolShell'

export default function HybridToolPage() {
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

  const [plainText, setPlainText] = useState('')
  const [encrypting, setEncrypting] = useState(false)
  const [encryptError, setEncryptError] = useState<string | null>(null)
  const [encryptResult, setEncryptResult] = useState<{ cipherText: string; iv: string; encryptedAesKey: string } | null>(null)

  const [cipherText, setCipherText] = useState('')
  const [iv, setIv] = useState('')
  const [encryptedAesKey, setEncryptedAesKey] = useState('')
  const [decrypting, setDecrypting] = useState(false)
  const [decryptError, setDecryptError] = useState<string | null>(null)
  const [decryptedText, setDecryptedText] = useState<string | null>(null)

  async function handleEncrypt(e: FormEvent) {
    e.preventDefault()
    setEncryptError(null)
    setEncrypting(true)
    try {
      const res = await hybridEncrypt(plainText, publicKey)
      setEncryptResult(res.data)
    } catch (err) {
      setEncryptError(extractErrorMessage(err, 'Encryption failed.'))
    } finally {
      setEncrypting(false)
    }
  }

  function useEncryptResultForDecrypt() {
    if (!encryptResult) return
    setCipherText(encryptResult.cipherText)
    setIv(encryptResult.iv)
    setEncryptedAesKey(encryptResult.encryptedAesKey)
    setDecryptedText(null)
    setDecryptError(null)
  }

  async function handleDecrypt(e: FormEvent) {
    e.preventDefault()
    setDecryptError(null)
    setDecrypting(true)
    try {
      const res = await hybridDecrypt(cipherText, iv, encryptedAesKey, privateKey)
      setDecryptedText(res.data.plainText)
    } catch (err) {
      setDecryptError(extractErrorMessage(err, 'Decryption failed -- check all three values and the private key match.'))
    } finally {
      setDecrypting(false)
    }
  }

  // --- File encrypt/decrypt state ---
  const [encryptFileInput, setEncryptFileInput] = useState<File | null>(null)
  const [encryptingFile, setEncryptingFile] = useState(false)
  const [encryptFileError, setEncryptFileError] = useState<string | null>(null)
  const [fileEncryptedAesKey, setFileEncryptedAesKey] = useState<string | null>(null)

  const [decryptFileInput, setDecryptFileInput] = useState<File | null>(null)
  const [decryptFileAesKey, setDecryptFileAesKey] = useState('')
  const [decryptingFile, setDecryptingFile] = useState(false)
  const [decryptFileError, setDecryptFileError] = useState<string | null>(null)
  const [decryptedFileDone, setDecryptedFileDone] = useState(false)

  async function handleEncryptFile(e: FormEvent) {
    e.preventDefault()
    if (!encryptFileInput) return
    setEncryptFileError(null)
    setEncryptingFile(true)
    setFileEncryptedAesKey(null)
    try {
      const res = await hybridEncryptFile(encryptFileInput, publicKey)
      const usedKey = res.headers['x-encrypted-aes-key'] as string
      setFileEncryptedAesKey(usedKey)
      triggerBlobDownload(res.data, `${encryptFileInput.name}.enc`)
    } catch (err) {
      setEncryptFileError(extractErrorMessage(err, 'File encryption failed.'))
    } finally {
      setEncryptingFile(false)
    }
  }

  async function handleDecryptFile(e: FormEvent) {
    e.preventDefault()
    if (!decryptFileInput || !decryptFileAesKey) return
    setDecryptFileError(null)
    setDecryptingFile(true)
    setDecryptedFileDone(false)
    try {
      const res = await hybridDecryptFile(decryptFileInput, decryptFileAesKey, privateKey)
      const outName = decryptFileInput.name.endsWith('.enc')
        ? decryptFileInput.name.slice(0, -4)
        : `decrypted_${decryptFileInput.name}`
      triggerBlobDownload(res.data, outName)
      setDecryptedFileDone(true)
    } catch (err) {
      setDecryptFileError(extractErrorMessage(err, 'File decryption failed -- check the encrypted key and private key match.'))
    } finally {
      setDecryptingFile(false)
    }
  }

  return (
    <ToolShell
      title="Hybrid Encryption"
      subtitle="RSA alone can only encrypt ~190 bytes. This generates a one-time AES key, encrypts your actual data with it, then RSA-encrypts only that small key -- no size limit, same public-key convenience."
    >
      <ToolCard title="RSA key pair">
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

      <ToolCard title="Encrypt">
        <form onSubmit={handleEncrypt} className="space-y-4">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Plain text -- try something long, unlike the RSA screen this has no real size limit
            </span>
            <textarea
              className="qs-field"
              rows={4}
              value={plainText}
              onChange={(e) => setPlainText(e.target.value)}
              required
            />
          </label>
          {encryptError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {encryptError}
            </p>
          )}
          <button
            type="submit"
            disabled={encrypting || !publicKey}
            className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
            style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
          >
            {encrypting ? 'Encrypting…' : publicKey ? 'Encrypt' : 'Generate a key pair first'}
          </button>
        </form>

        {encryptResult && (
          <div className="mt-6 pt-6" style={{ borderTop: '1px solid var(--color-line)' }}>
            <CopyableOutput label="Cipher text" value={encryptResult.cipherText} />
            <CopyableOutput label="IV" value={encryptResult.iv} />
            <CopyableOutput label="Encrypted AES key" value={encryptResult.encryptedAesKey} />
            <button type="button" onClick={useEncryptResultForDecrypt} className="text-xs mt-1" style={{ color: 'var(--color-quantum)' }}>
              ↓ Use this output to test decryption below
            </button>
          </div>
        )}
      </ToolCard>

      <ToolCard title="Decrypt">
        <form onSubmit={handleDecrypt} className="space-y-4">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Cipher text
            </span>
            <textarea className="qs-field" rows={3} value={cipherText} onChange={(e) => setCipherText(e.target.value)} required />
          </label>
          <div className="grid grid-cols-2 gap-4">
            <label className="block">
              <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                IV
              </span>
              <input className="qs-field" value={iv} onChange={(e) => setIv(e.target.value)} required />
            </label>
            <label className="block">
              <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                Encrypted AES key
              </span>
              <input className="qs-field" value={encryptedAesKey} onChange={(e) => setEncryptedAesKey(e.target.value)} required />
            </label>
          </div>
          {decryptError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {decryptError}
            </p>
          )}
          <button
            type="submit"
            disabled={decrypting || !privateKey}
            className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
            style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
          >
            {decrypting ? 'Decrypting…' : 'Decrypt'}
          </button>
        </form>

        {decryptedText !== null && (
          <div className="mt-6 pt-6" style={{ borderTop: '1px solid var(--color-line)' }}>
            <CopyableOutput label="Recovered plain text" value={decryptedText} />
          </div>
        )}
      </ToolCard>

      <ToolCard title="File encryption">
        <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
          Same idea as the Hybrid encrypt above, applied to a whole file -- no RSA size limit to worry about since the file itself is AES-encrypted, only the small AES key gets RSA-protected.
        </p>

        <form onSubmit={handleEncryptFile} className="space-y-3 mb-6">
          <input
            type="file"
            onChange={(e) => setEncryptFileInput(e.target.files?.[0] ?? null)}
            className="text-xs"
            style={{ color: 'var(--color-ink-dim)' }}
          />
          {encryptFileError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {encryptFileError}
            </p>
          )}
          <button
            type="submit"
            disabled={encryptingFile || !encryptFileInput || !publicKey}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {encryptingFile ? 'Encrypting…' : !publicKey ? 'Generate a key pair first' : 'Encrypt file'}
          </button>
          {fileEncryptedAesKey && (
            <div className="mt-2">
              <CopyableOutput label="Encrypted AES key (save this -- you need it to decrypt)" value={fileEncryptedAesKey} />
              <button
                type="button"
                onClick={() => setDecryptFileAesKey(fileEncryptedAesKey)}
                className="text-xs"
                style={{ color: 'var(--color-quantum)' }}
              >
                ↓ Use this key to test decryption below
              </button>
            </div>
          )}
        </form>

        <form onSubmit={handleDecryptFile} className="space-y-3 pt-5" style={{ borderTop: '1px solid var(--color-line)' }}>
          <input
            type="file"
            onChange={(e) => setDecryptFileInput(e.target.files?.[0] ?? null)}
            className="text-xs"
            style={{ color: 'var(--color-ink-dim)' }}
          />
          <input
            className="qs-field"
            placeholder="Encrypted AES key"
            value={decryptFileAesKey}
            onChange={(e) => setDecryptFileAesKey(e.target.value)}
            required
          />
          {decryptFileError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {decryptFileError}
            </p>
          )}
          <button
            type="submit"
            disabled={decryptingFile || !decryptFileInput || !privateKey}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {decryptingFile ? 'Decrypting…' : 'Decrypt file'}
          </button>
          {decryptedFileDone && (
            <p className="text-sm rounded-md px-3 py-2 inline-block" style={{ color: 'var(--color-quantum)', backgroundColor: 'rgba(76,211,194,0.1)' }}>
              ✓ Decrypted file downloaded
            </p>
          )}
        </form>
      </ToolCard>
    </ToolShell>
  )
}
