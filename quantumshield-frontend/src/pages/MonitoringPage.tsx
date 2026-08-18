import { useEffect, useState } from 'react'
import { getAccessToken } from '../api/client'
import { getAnalytics, getMyActivity, type Analytics, type OperationLogEntry } from '../api/endpoints'
import { decodeAccessToken } from '../lib/auth'
import { ToolShell, ToolCard } from '../components/ToolShell'

export default function MonitoringPage() {
  const claims = decodeAccessToken(getAccessToken() ?? '')
  const canSeeAnalytics = claims?.role === 'RESEARCHER' || claims?.role === 'ADMIN'

  return (
    <ToolShell
      title="Monitoring"
      subtitle="Every crypto and threat-detection call you make gets logged automatically -- who, what, when, how long it took. No keys or plaintext are ever stored, only metadata about the operation."
    >
      <MyActivityCard />
      {canSeeAnalytics ? (
        <AnalyticsCard />
      ) : (
        <ToolCard title="Analytics">
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            Platform-wide analytics are visible to Researcher and Admin accounts. Your own activity above is visible to everyone.
          </p>
        </ToolCard>
      )}
    </ToolShell>
  )
}

function MyActivityCard() {
  const [entries, setEntries] = useState<OperationLogEntry[]>([])
  const [page, setPage] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [loading, setLoading] = useState(true)

  async function load(p: number) {
    setLoading(true)
    try {
      const res = await getMyActivity(p, 10)
      setEntries(res.data.content)
      setTotalPages(res.data.totalPages)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load(page)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page])

  return (
    <ToolCard title="Your activity">
      {loading ? (
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          Loading…
        </p>
      ) : entries.length === 0 ? (
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          No activity yet -- use any crypto or threat tool and it'll show up here.
        </p>
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-xs" style={{ fontFamily: 'var(--font-mono)' }}>
              <thead>
                <tr style={{ color: 'var(--color-ink-dim)' }}>
                  <th className="text-left pb-2 pr-4">Time</th>
                  <th className="text-left pb-2 pr-4">Algorithm</th>
                  <th className="text-left pb-2 pr-4">Operation</th>
                  <th className="text-right pb-2 pr-4">Status</th>
                  <th className="text-right pb-2">Duration (ms)</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e, i) => (
                  <tr key={i} style={{ borderTop: '1px solid var(--color-line)', color: 'var(--color-ink)' }}>
                    <td className="py-2 pr-4">{new Date(e.timestamp).toLocaleString()}</td>
                    <td className="py-2 pr-4">{e.algorithm}</td>
                    <td className="py-2 pr-4">{e.operationType}</td>
                    <td
                      className="text-right py-2 pr-4"
                      style={{ color: e.statusCode < 400 ? 'var(--color-quantum)' : 'var(--color-danger)' }}
                    >
                      {e.statusCode}
                    </td>
                    <td className="text-right py-2">{e.durationMs}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center gap-3 mt-4">
            <button
              type="button"
              disabled={page === 0}
              onClick={() => setPage((p) => p - 1)}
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
              onClick={() => setPage((p) => p + 1)}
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

function AnalyticsCard() {
  const [data, setData] = useState<Analytics | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    getAnalytics()
      .then((res) => setData(res.data))
      .catch(() => setError('Could not load analytics.'))
      .finally(() => setLoading(false))
  }, [])

  if (loading) {
    return (
      <ToolCard title="Analytics">
        <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
          Loading…
        </p>
      </ToolCard>
    )
  }

  if (error || !data) {
    return (
      <ToolCard title="Analytics">
        <p className="text-sm" style={{ color: 'var(--color-danger)' }}>
          {error ?? 'No data available.'}
        </p>
      </ToolCard>
    )
  }

  const algorithmEntries = Object.entries(data.operationsByAlgorithm).sort((a, b) => b[1] - a[1])
  const maxAlgorithmCount = Math.max(...algorithmEntries.map(([, c]) => c), 1)
  const maxDayCount = Math.max(...data.requestsByDay.map((d) => d.count), 1)

  return (
    <ToolCard title="Analytics (platform-wide)">
      <div className="grid sm:grid-cols-2 gap-4 mb-6">
        <StatBox label="Total operations" value={data.totalOperations.toLocaleString()} />
        <StatBox label="Success rate" value={`${data.successRatePercent}%`} />
      </div>

      <p className="text-xs mb-2" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
        Operations by algorithm
      </p>
      <div className="space-y-2 mb-6">
        {algorithmEntries.map(([alg, count]) => (
          <div key={alg} className="flex items-center gap-3">
            <span className="text-xs w-20 shrink-0" style={{ color: 'var(--color-ink)', fontFamily: 'var(--font-mono)' }}>
              {alg}
            </span>
            <div className="flex-1 h-3 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--color-surface-2)' }}>
              <div
                className="h-full rounded-full"
                style={{ width: `${(count / maxAlgorithmCount) * 100}%`, backgroundColor: 'var(--color-quantum)' }}
              />
            </div>
            <span className="text-xs w-10 text-right" style={{ color: 'var(--color-ink-dim)' }}>
              {count}
            </span>
          </div>
        ))}
      </div>

      <p className="text-xs mb-2" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
        Requests, last 7 days
      </p>
      <div className="flex items-end gap-2 h-24">
        {data.requestsByDay.map((d) => (
          <div key={d.date} className="flex-1 flex flex-col items-center gap-1">
            <div
              className="w-full rounded-t"
              style={{
                height: `${Math.max((d.count / maxDayCount) * 100, 4)}%`,
                backgroundColor: 'var(--color-quantum)',
              }}
            />
            <span className="text-[10px]" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              {d.date.slice(5)}
            </span>
          </div>
        ))}
      </div>
    </ToolCard>
  )
}

function StatBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg p-4" style={{ backgroundColor: 'var(--color-surface-2)', border: '1px solid var(--color-line)' }}>
      <div className="text-2xl" style={{ fontFamily: 'var(--font-display)', color: 'var(--color-ink)' }}>
        {value}
      </div>
      <div className="text-xs mt-1" style={{ color: 'var(--color-ink-dim)' }}>
        {label}
      </div>
    </div>
  )
}
