import { useState, type FormEvent } from 'react'
import { aesDecrypt, aesDecryptFile, aesEncrypt, aesEncryptFile, aesGenerateKey } from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { triggerBlobDownload } from '../lib/download'
import { ToolShell, ToolCard, CopyableOutput } from '../components/ToolShell'

export default function AesToolPage() {
  // --- Encrypt state ---
  const [plainText, setPlainText] = useState('')
  const [customKey, setCustomKey] = useState('')
  const [encrypting, setEncrypting] = useState(false)
  const [encryptError, setEncryptError] = useState<string | null>(null)
  const [encryptResult, setEncryptResult] = useState<{ cipherText: string; iv: string; key: string } | null>(null)

  // --- Decrypt state -- pre-filled from an encrypt result via "Use this
  // output" below, but editable, so pasting in a result from Postman
  // (or a teammate) works just as well. ---
  const [cipherText, setCipherText] = useState('')
  const [iv, setIv] = useState('')
  const [decryptKey, setDecryptKey] = useState('')
  const [decrypting, setDecrypting] = useState(false)
  const [decryptError, setDecryptError] = useState<string | null>(null)
  const [decryptedText, setDecryptedText] = useState<string | null>(null)

  async function handleGenerateKey() {
    const res = await aesGenerateKey()
    setCustomKey(res.data.key)
  }

  async function handleEncrypt(e: FormEvent) {
    e.preventDefault()
    setEncryptError(null)
    setEncrypting(true)
    try {
      const res = await aesEncrypt(plainText, customKey || undefined)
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
    setDecryptKey(encryptResult.key)
    setDecryptedText(null)
    setDecryptError(null)
  }

  async function handleDecrypt(e: FormEvent) {
    e.preventDefault()
    setDecryptError(null)
    setDecrypting(true)
    try {
      const res = await aesDecrypt(cipherText, iv, decryptKey)
      setDecryptedText(res.data.plainText)
    } catch (err) {
      setDecryptError(extractErrorMessage(err, 'Decryption failed -- check the cipherText, iv, and key match.'))
    } finally {
      setDecrypting(false)
    }
  }

  // --- File encrypt/decrypt state ---
  const [encryptFileInput, setEncryptFileInput] = useState<File | null>(null)
  const [fileKey, setFileKey] = useState('')
  const [encryptingFile, setEncryptingFile] = useState(false)
  const [encryptFileError, setEncryptFileError] = useState<string | null>(null)
  const [encryptedFileKey, setEncryptedFileKey] = useState<string | null>(null)

  const [decryptFileInput, setDecryptFileInput] = useState<File | null>(null)
  const [decryptFileKey, setDecryptFileKey] = useState('')
  const [decryptingFile, setDecryptingFile] = useState(false)
  const [decryptFileError, setDecryptFileError] = useState<string | null>(null)
  const [decryptedFileDone, setDecryptedFileDone] = useState(false)

  async function handleEncryptFile(e: FormEvent) {
    e.preventDefault()
    if (!encryptFileInput) return
    setEncryptFileError(null)
    setEncryptingFile(true)
    setEncryptedFileKey(null)
    try {
      const res = await aesEncryptFile(encryptFileInput, fileKey || undefined)
      const usedKey = res.headers['x-aes-key'] as string
      setEncryptedFileKey(usedKey)
      triggerBlobDownload(res.data, `${encryptFileInput.name}.enc`)
    } catch (err) {
      setEncryptFileError(extractErrorMessage(err, 'File encryption failed.'))
    } finally {
      setEncryptingFile(false)
    }
  }

  async function handleDecryptFile(e: FormEvent) {
    e.preventDefault()
    if (!decryptFileInput || !decryptFileKey) return
    setDecryptFileError(null)
    setDecryptingFile(true)
    setDecryptedFileDone(false)
    try {
      const res = await aesDecryptFile(decryptFileInput, decryptFileKey)
      const outName = decryptFileInput.name.endsWith('.enc')
        ? decryptFileInput.name.slice(0, -4)
        : `decrypted_${decryptFileInput.name}`
      triggerBlobDownload(res.data, outName)
      setDecryptedFileDone(true)
    } catch (err) {
      setDecryptFileError(extractErrorMessage(err, 'File decryption failed -- check the key matches the file.'))
    } finally {
      setDecryptingFile(false)
    }
  }

  return (
    <ToolShell
      title="AES Encryption"
      subtitle="Symmetric encryption -- the same key locks and unlocks. Fast, and what actually protects your data once a key has been exchanged."
    >
      <ToolCard title="Encrypt">
        <form onSubmit={handleEncrypt} className="space-y-4">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Plain text
            </span>
            <textarea
              className="qs-field"
              rows={3}
              value={plainText}
              onChange={(e) => setPlainText(e.target.value)}
              placeholder="Text to encrypt"
              required
            />
          </label>

          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Key (optional -- leave blank to auto-generate on encrypt)
            </span>
            <div className="flex gap-2">
              <input
                className="qs-field"
                value={customKey}
                onChange={(e) => setCustomKey(e.target.value)}
                placeholder="Base64 AES key"
              />
              <button
                type="button"
                onClick={handleGenerateKey}
                className="text-xs px-3 rounded-lg whitespace-nowrap"
                style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink-dim)' }}
              >
                Generate
              </button>
            </div>
          </label>

          {encryptError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {encryptError}
            </p>
          )}

          <button
            type="submit"
            disabled={encrypting}
            className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
            style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
          >
            {encrypting ? 'Encrypting…' : 'Encrypt'}
          </button>
        </form>

        {encryptResult && (
          <div className="mt-6 pt-6" style={{ borderTop: '1px solid var(--color-line)' }}>
            <CopyableOutput label="Cipher text" value={encryptResult.cipherText} />
            <CopyableOutput label="IV" value={encryptResult.iv} />
            <CopyableOutput label="Key" value={encryptResult.key} />
            <button
              type="button"
              onClick={useEncryptResultForDecrypt}
              className="text-xs mt-1"
              style={{ color: 'var(--color-quantum)' }}
            >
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
            <textarea
              className="qs-field"
              rows={2}
              value={cipherText}
              onChange={(e) => setCipherText(e.target.value)}
              required
            />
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
                Key
              </span>
              <input className="qs-field" value={decryptKey} onChange={(e) => setDecryptKey(e.target.value)} required />
            </label>
          </div>

          {decryptError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {decryptError}
            </p>
          )}

          <button
            type="submit"
            disabled={decrypting}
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
          Works on any file type or size -- upload it, get back an encrypted <code>.enc</code> file automatically downloaded, along with the key used.
        </p>

        <form onSubmit={handleEncryptFile} className="space-y-3 mb-6">
          <div className="flex items-center gap-3 flex-wrap">
            <input
              type="file"
              onChange={(e) => setEncryptFileInput(e.target.files?.[0] ?? null)}
              className="text-xs"
              style={{ color: 'var(--color-ink-dim)' }}
            />
            <input
              className="qs-field flex-1 min-w-[12rem]"
              placeholder="Key (optional -- auto-generated if blank)"
              value={fileKey}
              onChange={(e) => setFileKey(e.target.value)}
            />
          </div>
          {encryptFileError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {encryptFileError}
            </p>
          )}
          <button
            type="submit"
            disabled={encryptingFile || !encryptFileInput}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {encryptingFile ? 'Encrypting…' : 'Encrypt file'}
          </button>
          {encryptedFileKey && (
            <div className="mt-2">
              <CopyableOutput label="Key used (save this -- you need it to decrypt)" value={encryptedFileKey} />
              <button
                type="button"
                onClick={() => setDecryptFileKey(encryptedFileKey)}
                className="text-xs"
                style={{ color: 'var(--color-quantum)' }}
              >
                ↓ Use this key to test decryption below
              </button>
            </div>
          )}
        </form>

        <form onSubmit={handleDecryptFile} className="space-y-3 pt-5" style={{ borderTop: '1px solid var(--color-line)' }}>
          <div className="flex items-center gap-3 flex-wrap">
            <input
              type="file"
              onChange={(e) => setDecryptFileInput(e.target.files?.[0] ?? null)}
              className="text-xs"
              style={{ color: 'var(--color-ink-dim)' }}
            />
            <input
              className="qs-field flex-1 min-w-[12rem]"
              placeholder="Key"
              value={decryptFileKey}
              onChange={(e) => setDecryptFileKey(e.target.value)}
              required
            />
          </div>
          {decryptFileError && (
            <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
              {decryptFileError}
            </p>
          )}
          <button
            type="submit"
            disabled={decryptingFile || !decryptFileInput}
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
