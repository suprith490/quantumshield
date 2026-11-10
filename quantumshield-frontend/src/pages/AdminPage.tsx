import { useEffect, useState } from 'react'
import { getAuditLogs, getBlockedIps, unblockIp, type AuditLogEntry } from '../api/endpoints'
import { ToolShell, ToolCard } from '../components/ToolShell'

export default function AdminPage() {
  return (
    <ToolShell
      title="Admin"
      subtitle="Visible only to ADMIN accounts -- enforced server-side, not just hidden here. A STUDENT or RESEARCHER account hitting these endpoints directly gets a 403, regardless of what this page shows."
    >
      <AuditLogCard />
      <BlockedIpsCard />
    </ToolShell>
  )
}

function AuditLogCard() {
  const [emailFilter, setEmailFilter] = useState('')
  const [entries, setEntries] = useState<AuditLogEntry[]>([])
  const [page, setPage] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  async function load(p: number, email: string) {
    setLoading(true)
    setError(null)
    try {
      const res = await getAuditLogs(email || undefined, p, 10)
      setEntries(res.data.content)
      setTotalPages(res.data.totalPages)
    } catch {
      setError('Could not load audit logs -- this account may not have ADMIN access.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load(0, '')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  function handleFilter() {
    setPage(0)
    load(0, emailFilter)
  }

  return (
    <ToolCard title="Audit log">
      <div className="flex gap-2 mb-4">
        <input
          className="qs-field"
          placeholder="Filter by email (optional)"
          value={emailFilter}
          onChange={(e) => setEmailFilter(e.target.value)}
        />
        <button
          type="button"
          onClick={handleFilter}
          className="text-xs px-4 rounded-lg whitespace-nowrap"
          style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink-dim)' }}
        >
          Filter
        </button>
      </div>

      {error ? (
        <p className="text-sm rounded-md px-3 py-2" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
          {error}
        </p>
      ) : loading ? (
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          Loading…
        </p>
      ) : entries.length === 0 ? (
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          No audit entries found.
        </p>
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-xs" style={{ fontFamily: 'var(--font-mono)' }}>
              <thead>
                <tr style={{ color: 'var(--color-ink-dim)' }}>
                  <th className="text-left pb-2 pr-4">Time</th>
                  <th className="text-left pb-2 pr-4">Email</th>
                  <th className="text-left pb-2 pr-4">Action</th>
                  <th className="text-right pb-2 pr-4">Result</th>
                  <th className="text-left pb-2">IP</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e, i) => (
                  <tr key={i} style={{ borderTop: '1px solid var(--color-line)', color: 'var(--color-ink)' }}>
                    <td className="py-2 pr-4">{new Date(e.timestamp).toLocaleString()}</td>
                    <td className="py-2 pr-4">{e.email}</td>
                    <td className="py-2 pr-4">{e.action}</td>
                    <td
                      className="text-right py-2 pr-4"
                      style={{ color: e.success ? 'var(--color-quantum)' : 'var(--color-danger)' }}
                    >
                      {e.success ? 'success' : 'failed'}
                    </td>
                    <td className="py-2">{e.ipAddress}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center gap-3 mt-4">
            <button
              type="button"
              disabled={page === 0}
              onClick={() => {
                const p = page - 1
                setPage(p)
                load(p, emailFilter)
              }}
              className="text-xs px-3 py-1.5 rounded-lg disabled:opacity-40"
              style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink-dim)' }}
            >
              ← Prev
            </button>
            <span className="text-xs" style={{ color: 'var(--color-ink-dim)' }}>
              Page {page + 1} of {Math.max(totalPages, 1)}
            </span>
            <button
              type="button"
              disabled={page + 1 >= totalPages}
              onClick={() => {
                const p = page + 1
                setPage(p)
                load(p, emailFilter)
              }}
              className="text-xs px-3 py-1.5 rounded-lg disabled:opacity-40"
              style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink-dim)' }}
            >
              Next →
            </button>
          </div>
        </>
      )}
    </ToolCard>
  )
}

function BlockedIpsCard() {
  const [blocked, setBlocked] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(true)
  const [unblocking, setUnblocking] = useState<string | null>(null)

  async function load() {
    setLoading(true)
    try {
      const res = await getBlockedIps()
      setBlocked(res.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  async function handleUnblock(ip: string) {
    setUnblocking(ip)
    try {
      await unblockIp(ip)
      await load()
    } finally {
      setUnblocking(null)
    }
  }

  const entries = Object.entries(blocked)

  return (
    <ToolCard title="Blocked IPs">
      <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
        An IP lands here after repeatedly tripping the rate limit (Module 7) -- blocked for 15 minutes, or until manually lifted here.
      </p>
      {loading ? (
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          Loading…
        </p>
      ) : entries.length === 0 ? (
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          No IPs currently blocked.
        </p>
      ) : (
        <div className="space-y-2">
          {entries.map(([ip, until]) => (
            <div
              key={ip}
              className="flex items-center justify-between rounded-lg px-3 py-2"
              style={{ backgroundColor: 'var(--color-surface-2)', border: '1px solid var(--color-line)' }}
            >
              <div>
                <span className="text-sm" style={{ color: 'var(--color-ink)', fontFamily: 'var(--font-mono)' }}>
                  {ip}
                </span>
                <span className="text-xs ml-3" style={{ color: 'var(--color-ink-dim)' }}>
                  blocked until {new Date(until).toLocaleTimeString()}
                </span>
              </div>
              <button
                type="button"
                onClick={() => handleUnblock(ip)}
                disabled={unblocking === ip}
                className="text-xs px-3 py-1.5 rounded-lg disabled:opacity-50"
                style={{ border: '1px solid var(--color-line)', color: 'var(--color-quantum)' }}
              >
                {unblocking === ip ? 'Unblocking…' : 'Unblock'}
              </button>
            </div>
          ))}
        </div>
      )}
    </ToolCard>
  )
}
