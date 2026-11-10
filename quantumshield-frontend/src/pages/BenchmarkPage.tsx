import { useEffect, useState, type FormEvent } from 'react'
import {
  getBenchmarkChartBlob,
  getBenchmarkComparison,
  getBenchmarkCsvBlob,
  getBenchmarkHeatmap,
  getBenchmarkPdfBlob,
  getSecurityScores,
  runBenchmark,
  type BenchmarkComparison,
  type HeatmapRow,
  type SecurityScore,
} from '../api/endpoints'
import { extractErrorMessage } from '../lib/auth'
import { triggerBlobDownload } from '../lib/download'
import { ToolShell, ToolCard } from '../components/ToolShell'

const ALGORITHMS = ['AES', 'RSA', 'ECC', 'ML_KEM', 'ML_DSA']
const CHART_METRICS: { value: string; label: string }[] = [
  { value: 'avgTimeMs', label: 'Avg time (ms)' },
  { value: 'avgKeyGenerationTimeMs', label: 'Key generation time (ms)' },
  { value: 'keySizeBits', label: 'Key size (bits)' },
  { value: 'avgOutputSizeBytes', label: 'Output size (bytes)' },
]

export default function BenchmarkPage() {
  const [algorithm, setAlgorithm] = useState('AES')
  const [iterations, setIterations] = useState(50)
  const [running, setRunning] = useState(false)
  const [runError, setRunError] = useState<string | null>(null)

  const [comparison, setComparison] = useState<BenchmarkComparison[]>([])
  const [loadingComparison, setLoadingComparison] = useState(true)

  const [chartMetric, setChartMetric] = useState('avgTimeMs')
  const [chartUrl, setChartUrl] = useState<string | null>(null)
  const [loadingChart, setLoadingChart] = useState(false)

  const [securityScores, setSecurityScores] = useState<SecurityScore[]>([])
  const [loadingScores, setLoadingScores] = useState(true)

  const [heatmap, setHeatmap] = useState<HeatmapRow[]>([])
  const [loadingHeatmap, setLoadingHeatmap] = useState(true)

  const [exporting, setExporting] = useState<'pdf' | 'csv' | null>(null)

  async function loadComparison() {
    setLoadingComparison(true)
    try {
      const res = await getBenchmarkComparison()
      setComparison(res.data)
    } finally {
      setLoadingComparison(false)
    }
  }

  async function loadChart(metric: string) {
    setLoadingChart(true)
    try {
      const res = await getBenchmarkChartBlob(metric)
      setChartUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev)
        return URL.createObjectURL(res.data)
      })
    } finally {
      setLoadingChart(false)
    }
  }

  async function loadHeatmap() {
    setLoadingHeatmap(true)
    try {
      const res = await getBenchmarkHeatmap()
      setHeatmap(res.data)
    } finally {
      setLoadingHeatmap(false)
    }
  }

  useEffect(() => {
    loadComparison()
    loadChart(chartMetric)
    loadHeatmap()
    getSecurityScores()
      .then((res) => setSecurityScores(res.data))
      .finally(() => setLoadingScores(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function handleRun(e: FormEvent) {
    e.preventDefault()
    setRunError(null)
    setRunning(true)
    try {
      await runBenchmark(algorithm, iterations)
      await loadComparison()
      await loadChart(chartMetric)
      await loadHeatmap()
    } catch (err) {
      setRunError(extractErrorMessage(err, 'Benchmark run failed.'))
    } finally {
      setRunning(false)
    }
  }

  async function handleMetricChange(metric: string) {
    setChartMetric(metric)
    await loadChart(metric)
  }

  async function handleExport(kind: 'pdf' | 'csv') {
    setExporting(kind)
    try {
      const res = kind === 'pdf' ? await getBenchmarkPdfBlob() : await getBenchmarkCsvBlob()
      triggerBlobDownload(res.data, `benchmark_report.${kind}`)
    } finally {
      setExporting(null)
    }
  }

  return (
    <ToolShell
      title="Benchmark & Research"
      subtitle="Run real timed trials of every algorithm in this project and compare them side by side -- the numbers here are measured on your own machine, not copied from a paper."
    >
      <ToolCard title="Run a benchmark">
        <form onSubmit={handleRun} className="flex flex-wrap items-end gap-4">
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Algorithm
            </span>
            <select className="qs-field" value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>
              {ALGORITHMS.map((a) => (
                <option key={a} value={a}>
                  {a.replace('_', '-')}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="block text-xs mb-1.5" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
              Iterations
            </span>
            <input
              type="number"
              min={1}
              max={1000}
              className="qs-field"
              style={{ width: '7rem' }}
              value={iterations}
              onChange={(e) => setIterations(Number(e.target.value))}
            />
          </label>
          <button
            type="submit"
            disabled={running}
            className="px-5 py-2.5 rounded-lg text-sm font-medium disabled:opacity-60"
            style={{ fontFamily: 'var(--font-display)', backgroundColor: 'var(--color-quantum)', color: 'var(--color-void)' }}
          >
            {running ? 'Running…' : 'Run benchmark'}
          </button>
        </form>
        {runError && (
          <p className="text-sm rounded-md px-3 py-2 mt-4" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(229,72,77,0.1)' }}>
            {runError}
          </p>
        )}
        <p className="text-xs mt-3" style={{ color: 'var(--color-ink-dim)' }}>
          Try 50-100 iterations per algorithm for stable averages. Each run adds to the comparison below rather than replacing it.
        </p>
      </ToolCard>

      <ToolCard title="Comparison">
        {loadingComparison ? (
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            Loading…
          </p>
        ) : comparison.length === 0 ? (
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            No benchmarks run yet -- run one above to see results here.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs" style={{ fontFamily: 'var(--font-mono)' }}>
              <thead>
                <tr style={{ color: 'var(--color-ink-dim)' }}>
                  <th className="text-left pb-2 pr-4">Algorithm</th>
                  <th className="text-right pb-2 pr-4">Avg time (ms)</th>
                  <th className="text-right pb-2 pr-4">KeyGen (ms)</th>
                  <th className="text-right pb-2 pr-4">Key size (bits)</th>
                  <th className="text-right pb-2 pr-4">Output (bytes)</th>
                  <th className="text-right pb-2">Runs</th>
                </tr>
              </thead>
              <tbody>
                {comparison.map((row) => (
                  <tr key={row.algorithm} style={{ borderTop: '1px solid var(--color-line)', color: 'var(--color-ink)' }}>
                    <td className="py-2 pr-4">{row.algorithm.replace('_', '-')}</td>
                    <td className="text-right py-2 pr-4">{row.avgTimeMs}</td>
                    <td className="text-right py-2 pr-4">{row.avgKeyGenerationTimeMs}</td>
                    <td className="text-right py-2 pr-4">{row.keySizeBits}</td>
                    <td className="text-right py-2 pr-4">{row.avgOutputSizeBytes}</td>
                    <td className="text-right py-2">{row.runsIncluded}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="text-xs mt-3" style={{ color: 'var(--color-ink-dim)' }}>
              Note: AES/RSA measure encrypt, ML-KEM measures encapsulate, ECC/ML-DSA measure sign -- comparing size across all five is always fair; comparing raw time is fair only between algorithms doing the same kind of operation.
            </p>
          </div>
        )}
      </ToolCard>

      <ToolCard title="Security score">
        <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
          A reference table, not a live measurement -- classical/quantum security levels come from NIST publications and each algorithm's own specification, not from timing code. Score = 60 points if quantum-safe, plus up to 40 points scaled by classical security bits (out of 256). The weighting is deliberately simple and shown here in full, not hidden behind a black-box number.
        </p>
        {loadingScores ? (
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            Loading…
          </p>
        ) : (
          <div className="space-y-3">
            {securityScores.map((s) => (
              <div key={s.algorithm}>
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs" style={{ color: 'var(--color-ink)', fontFamily: 'var(--font-mono)' }}>
                    {s.algorithm}
                    <span style={{ color: 'var(--color-ink-dim)' }}> -- {s.category}</span>
                  </span>
                  <span className="text-xs" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                    {s.overallScore}/100
                  </span>
                </div>
                <div className="h-2.5 rounded-full overflow-hidden mb-1" style={{ backgroundColor: 'var(--color-surface-2)' }}>
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${s.overallScore}%`,
                      backgroundColor: s.quantumSafe ? 'var(--color-quantum)' : '#FFB057',
                    }}
                  />
                </div>
                <p className="text-[11px]" style={{ color: 'var(--color-ink-dim)' }}>
                  {s.classicalSecurityBits}-bit classical · {s.quantumSafe ? 'Quantum-safe' : 'Not quantum-safe'} -- {s.quantumImpact}
                </p>
              </div>
            ))}
          </div>
        )}
      </ToolCard>

      <ToolCard title="Chart">
        <div className="flex flex-wrap gap-2 mb-4">
          {CHART_METRICS.map((m) => (
            <button
              key={m.value}
              type="button"
              onClick={() => handleMetricChange(m.value)}
              className="text-xs px-3 py-1.5 rounded-full"
              style={{
                border: `1px solid ${chartMetric === m.value ? 'var(--color-quantum)' : 'var(--color-line)'}`,
                color: chartMetric === m.value ? 'var(--color-quantum)' : 'var(--color-ink-dim)',
              }}
            >
              {m.label}
            </button>
          ))}
        </div>
        {loadingChart ? (
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            Loading chart…
          </p>
        ) : chartUrl ? (
          <img src={chartUrl} alt={`Benchmark chart: ${chartMetric}`} className="rounded-lg w-full" style={{ border: '1px solid var(--color-line)' }} />
        ) : null}
      </ToolCard>

      <ToolCard title="Heat map">
        <p className="text-xs mb-4" style={{ color: 'var(--color-ink-dim)' }}>
          Each metric normalized 0-1 relative to the highest value in that column, so time/bits/bytes become comparable at a glance. Darker = higher relative value.
        </p>
        {loadingHeatmap ? (
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            Loading…
          </p>
        ) : heatmap.length === 0 ? (
          <p className="text-sm" style={{ color: 'var(--color-ink-dim)' }}>
            No benchmarks run yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs" style={{ fontFamily: 'var(--font-mono)' }}>
              <thead>
                <tr style={{ color: 'var(--color-ink-dim)' }}>
                  <th className="text-left pb-2 pr-2">Algorithm</th>
                  <th className="pb-2 px-1">Time</th>
                  <th className="pb-2 px-1">KeyGen</th>
                  <th className="pb-2 px-1">Key size</th>
                  <th className="pb-2 px-1">Output</th>
                </tr>
              </thead>
              <tbody>
                {heatmap.map((row) => (
                  <tr key={row.algorithm}>
                    <td className="py-1 pr-2" style={{ color: 'var(--color-ink)' }}>
                      {row.algorithm.replace('_', '-')}
                    </td>
                    <HeatCell value={row.avgTimeMsNormalized} raw={row.avgTimeMs} />
                    <HeatCell value={row.avgKeyGenerationTimeMsNormalized} raw={row.avgKeyGenerationTimeMs} />
                    <HeatCell value={row.keySizeBitsNormalized} raw={row.keySizeBits} />
                    <HeatCell value={row.avgOutputSizeBytesNormalized} raw={row.avgOutputSizeBytes} />
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ToolCard>

      <ToolCard title="Export">
        <div className="flex gap-3">
          <button
            type="button"
            onClick={() => handleExport('pdf')}
            disabled={exporting === 'pdf'}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {exporting === 'pdf' ? 'Preparing…' : 'Download PDF report'}
          </button>
          <button
            type="button"
            onClick={() => handleExport('csv')}
            disabled={exporting === 'csv'}
            className="px-4 py-2 rounded-lg text-sm disabled:opacity-50"
            style={{ border: '1px solid var(--color-line)', color: 'var(--color-ink)' }}
          >
            {exporting === 'csv' ? 'Preparing…' : 'Download CSV'}
          </button>
        </div>
      </ToolCard>
    </ToolShell>
  )
}

function HeatCell({ value, raw }: { value: number; raw: number }) {
  // Interpolates between the surface color (low) and the quantum accent
  // (high) -- reuses the existing palette instead of introducing a new
  // red/green heat scale, so it stays visually consistent with the rest
  // of the app.
  const alpha = 0.12 + value * 0.75
  return (
    <td className="px-1 py-1">
      <div
        className="text-center rounded py-1"
        style={{ backgroundColor: `rgba(76,211,194,${alpha})`, color: 'var(--color-ink)' }}
        title={String(raw)}
      >
        {value.toFixed(2)}
      </div>
    </td>
  )
}
