import { useState, type FormEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { login, register } from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { LatticeMark } from '../components/LatticeMark'

type Mode = 'login' | 'register'

const MODULES = [
  'AES / RSA / Hybrid encryption',
  'ML-KEM + ML-DSA post-quantum crypto',
  'SHA-256, BCrypt, PBKDF2, Argon2',
  'Encrypted real-time chat',
]

export default function AuthPage() {
  const navigate = useNavigate()
  const [mode, setMode] = useState<Mode>('login')

  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<'STUDENT' | 'RESEARCHER'>('STUDENT')
  const [showPassword, setShowPassword] = useState(false)

  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  function switchMode(next: Mode) {
    setMode(next)
    setError(null)
    setNotice(null)
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)

    try {
      if (mode === 'login') {
        await login(email, password)
        navigate('/dashboard')
      } else {
        await register(name, email, password, role)
        setNotice('Account created. Sign in to continue.')
        setMode('login')
        setPassword('')
      }
    } catch (err) {
      setError(
        extractErrorMessage(
          err,
          mode === 'login' ? 'Could not sign in. Check your details and try again.' : 'Could not create the account.',
        ),
      )
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen grid lg:grid-cols-2" style={{ backgroundColor: 'var(--color-void)' }}>
      {/* Left panel -- brand + the lattice signature. Hidden on small screens
          so the form gets full width on mobile instead of being squeezed. */}
      <div className="hidden lg:flex flex-col justify-between p-12 border-r" style={{ borderColor: 'var(--color-line)' }}>
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span
              className="inline-block w-2 h-2 rounded-full"
              style={{ backgroundColor: 'var(--color-quantum)' }}
            />
            <span
              className="text-xs tracking-[0.2em] uppercase"
              style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
            >
              QuantumShield
            </span>
          </div>
          <h1
            className="text-3xl leading-tight mt-6 max-w-sm"
            style={{ fontFamily: 'var(--font-display)', color: 'var(--color-ink)' }}
          >
            Quantum-safe cryptography, built one primitive at a time.
          </h1>
          <p className="mt-4 max-w-sm text-sm leading-relaxed" style={{ color: 'var(--color-ink-dim)' }}>
            Every account gets a workbench for classical and post-quantum
            encryption, hashing, and live benchmarking -- the same lattice
            structure ML-KEM and ML-DSA rely on is what secures your keys.
          </p>
        </div>

        <div className="flex justify-center py-8">
          <LatticeMark className="w-full max-w-xs" />
        </div>

        <ul className="space-y-2">
          {MODULES.map((m) => (
            <li key={m} className="flex items-center gap-2 text-sm" style={{ color: 'var(--color-ink-dim)' }}>
              <svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">
                <path
                  d="M2.5 7.5L5.5 10.5L11.5 4"
                  stroke="var(--color-quantum)"
                  strokeWidth="1.6"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              {m}
            </li>
          ))}
        </ul>
      </div>

      {/* Right panel -- the actual form */}
      <div className="flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-sm">
          <div className="lg:hidden flex items-center gap-2 mb-8 justify-center">
            <span className="inline-block w-2 h-2 rounded-full" style={{ backgroundColor: 'var(--color-quantum)' }} />
            <span
              className="text-xs tracking-[0.2em] uppercase"
              style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
            >
              QuantumShield
            </span>
          </div>

          <div
            className="flex rounded-lg p-1 mb-8"
            style={{ backgroundColor: 'var(--color-surface-2)', border: '1px solid var(--color-line)' }}
            role="tablist"
          >
            {(['login', 'register'] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                role="tab"
                aria-selected={mode === m}
                onClick={() => switchMode(m)}
                className="flex-1 py-2 text-sm rounded-md transition-colors"
                style={{
                  fontFamily: 'var(--font-display)',
                  backgroundColor: mode === m ? 'var(--color-surface)' : 'transparent',
                  color: mode === m ? 'var(--color-ink)' : 'var(--color-ink-dim)',
                }}
              >
                {m === 'login' ? 'Sign in' : 'Create account'}
              </button>
            ))}
          </div>

          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            {mode === 'register' && (
              <Field label="Name">
                <input
                  className="qs-field"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Ada Lovelace"
                  required
                  autoComplete="name"
                />
              </Field>
            )}

            <Field label="Email">
              <input
                className="qs-field"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@university.edu"
                required
                autoComplete="email"
              />
            </Field>

            <Field label="Password">
              <div className="relative">
                <input
                  className="qs-field pr-10"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  required
                  minLength={8}
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2"
                  style={{ color: 'var(--color-ink-dim)' }}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOffIcon /> : <EyeIcon />}
                </button>
              </div>
            </Field>

            {mode === 'register' && (
              <Field label="Role">
                <select
                  className="qs-field"
                  value={role}
                  onChange={(e) => setRole(e.target.value as 'STUDENT' | 'RESEARCHER')}
                >
                  <option value="STUDENT">Student</option>
                  <option value="RESEARCHER">Researcher</option>
                </select>
              </Field>
            )}

            {error && (
              <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
                {error}
              </p>
            )}
            {notice && (
              <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-quantum)', backgroundColor: 'rgba(76,211,194,0.1)' }}>
                {notice}
              </p>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 rounded-lg font-medium text-sm transition-opacity disabled:opacity-60"
              style={{
                fontFamily: 'var(--font-display)',
                backgroundColor: 'var(--color-quantum)',
                color: 'var(--color-void)',
              }}
            >
              {loading ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}
            </button>
          </form>
        </div>
      </div>
    </div>
  )
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
        {label}
      </span>
      {children}
    </label>
  )
}

function EyeIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true">
      <path
        d="M1.5 9s3-6 7.5-6 7.5 6 7.5 6-3 6-7.5 6-7.5-6-7.5-6Z"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <circle cx="9" cy="9" r="2.25" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  )
}

function EyeOffIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true">
      <path
        d="M2.25 2.25l13.5 13.5M7.5 7.66a2.25 2.25 0 0 0 3.06 3.06M4.6 4.7C2.9 5.9 1.5 9 1.5 9s3 6 7.5 6c1.36 0 2.55-.4 3.56-.98M14.6 12.2C15.9 11 16.5 9 16.5 9s-3-6-7.5-6c-.5 0-.98.05-1.44.15"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}
