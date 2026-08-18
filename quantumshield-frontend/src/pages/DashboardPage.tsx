import { useNavigate, Link } from 'react-router-dom'
import { useEffect, useState } from 'react'
import { getAccessToken, getRefreshToken } from '../api/client'
import { logout } from '../api/endpoints'
import { decodeAccessToken, isClaimsValid, type AuthClaims } from '../lib/auth'

// Status is intentionally honest: only mark a card "live" once its page
// actually exists. Nothing here should claim more than what's built.
const CARDS: { title: string; status: 'live' | 'soon'; description: string; route?: string; adminOnly?: boolean }[] = [
  { title: 'AES', status: 'live', description: 'Text encryption and decryption.', route: '/tools/aes' },
  { title: 'RSA', status: 'live', description: 'Encrypt, decrypt, sign, verify.', route: '/tools/rsa' },
  { title: 'Hybrid', status: 'live', description: 'AES + RSA combined, for large payloads.', route: '/tools/hybrid' },
  { title: 'ECC', status: 'live', description: 'Elliptic-curve signatures -- RSA\'s smaller sibling.', route: '/tools/ecc' },
  { title: 'Post-quantum (ML-KEM / ML-DSA)', status: 'live', description: 'Key encapsulation and signatures.', route: '/tools/post-quantum' },
  { title: 'Hashing', status: 'live', description: 'SHA-256, BCrypt, PBKDF2, Argon2.', route: '/tools/hashing' },
  { title: 'Benchmark & research', status: 'live', description: 'Compare algorithms, export results.', route: '/tools/benchmark' },
  { title: 'Monitoring', status: 'live', description: 'Your activity log and platform analytics.', route: '/tools/monitoring' },
  { title: 'Threat detection', status: 'live', description: 'Scan URLs, emails, and attachments.', route: '/tools/threats' },
  { title: 'Secure chat', status: 'live', description: 'End-to-end encrypted messaging over WebSocket.', route: '/tools/chat' },
  { title: 'Admin', status: 'live', description: 'Audit log and blocked-IP management.', route: '/tools/admin', adminOnly: true },
]

export default function DashboardPage() {
  const navigate = useNavigate()
  const [claims, setClaims] = useState<AuthClaims | null>(null)

  useEffect(() => {
    const token = getAccessToken()
    const decoded = token ? decodeAccessToken(token) : null
    if (!isClaimsValid(decoded)) {
      navigate('/login')
      return
    }
    setClaims(decoded)
  }, [navigate])

  async function handleLogout() {
    const refresh = getRefreshToken()
    try {
      if (refresh) await logout(refresh)
    } finally {
      navigate('/login')
    }
  }

  if (!claims) return null

  return (
    <div className="min-h-screen p-6 sm:p-10" style={{ backgroundColor: 'var(--color-void)' }}>
      <div className="max-w-4xl mx-auto">
        <header className="flex items-center justify-between mb-10">
          <div>
            <div className="flex items-center gap-2">
              <span className="inline-block w-2 h-2 rounded-full" style={{ backgroundColor: 'var(--color-quantum)' }} />
              <span
                className="text-xs tracking-[0.2em] uppercase"
                style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
              >
                QuantumShield
              </span>
            </div>
            <h1 className="text-2xl mt-2" style={{ fontFamily: 'var(--font-display)', color: 'var(--color-ink)' }}>
              Welcome back
            </h1>
            <p className="text-sm mt-1" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              {claims.email} · {claims.role}
            </p>
          </div>
          <button
            onClick={handleLogout}
            className="text-sm px-4 py-2 rounded-lg"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink-dim)' }}
          >
            Sign out
          </button>
        </header>

        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {CARDS.filter((card) => !card.adminOnly || claims.role === 'ADMIN').map((card) => {
            const content = (
              <>
                <div className="flex items-center justify-between mb-2">
                  <h2 className="text-sm font-medium" style={{ fontFamily: 'var(--font-display)', color: 'var(--color-ink)' }}>
                    {card.title}
                  </h2>
                  <span
                    className="text-[10px] uppercase tracking-wide px-2 py-0.5 rounded-full"
                    style={{
                      fontFamily: 'var(--font-mono)',
                      color: card.status === 'live' ? 'var(--color-quantum)' : 'var(--color-ink-dim)',
                      border: `1px solid ${card.status === 'live' ? 'var(--color-quantum-dim)' : 'var(--color-line)'}`,
                    }}
                  >
                    {card.status === 'live' ? 'Live' : 'Coming soon'}
                  </span>
                </div>
                <p className="text-xs leading-relaxed" style={{ color: 'var(--color-ink-dim)' }}>
                  {card.description}
                </p>
              </>
            )

            const className = 'rounded-xl p-5 block transition-colors'
            const style = {
              backgroundColor: 'var(--color-surface)',
              border: '1px solid var(--color-line)',
            }

            return card.status === 'live' && card.route ? (
              <Link key={card.title} to={card.route} className={className} style={style}>
                {content}
              </Link>
            ) : (
              <div key={card.title} className={className} style={style}>
                {content}
              </div>
            )
          })}
        </div>

        <p className="text-xs mt-8" style={{ color: 'var(--color-ink-dim)' }}>
          Every card above has a working screen and a working backend. The same
          endpoints are browsable
          at <code style={{ fontFamily: 'var(--font-mono)' }}>localhost:9797/swagger-ui.html</code>,
          or via the Postman collection in <code style={{ fontFamily: 'var(--font-mono)' }}>docs/</code>.
        </p>
      </div>
    </div>
  )
}
