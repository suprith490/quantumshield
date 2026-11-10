import { type ReactNode } from 'react'
import { Link } from 'react-router-dom'

export function ToolShell({
  title,
  subtitle,
  children,
}: {
  title: string
  subtitle: string
  children: ReactNode
}) {
  return (
    <div className="min-h-screen p-6 sm:p-10" style={{ backgroundColor: 'var(--color-void)' }}>
      <div className="max-w-3xl mx-auto">
        <Link
          to="/dashboard"
          className="text-xs inline-flex items-center gap-1.5 mb-6"
          style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
        >
          ← Dashboard
        </Link>

        <h1 className="text-2xl mb-1" style={{ fontFamily: 'var(--font-display)', color: 'var(--color-ink)' }}>
          {title}
        </h1>
        <p className="text-sm mb-8" style={{ color: 'var(--color-ink-dim)' }}>
          {subtitle}
        </p>

        {children}
      </div>
    </div>
  )
}

export function ToolCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div
      className="rounded-xl p-6 mb-5"
      style={{ backgroundColor: 'var(--color-surface)', border: '1px solid var(--color-line)' }}
    >
      <h2
        className="text-sm mb-4 uppercase tracking-wide"
        style={{ fontFamily: 'var(--font-mono)', color: 'var(--color-quantum)' }}
      >
        {title}
      </h2>
      {children}
    </div>
  )
}

export function CopyableOutput({ label, value }: { label: string; value: string }) {
  return (
    <div className="mb-3">
      <div className="flex items-center justify-between mb-1">
        <span className="text-xs" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
          {label}
        </span>
        <button
          type="button"
          onClick={() => navigator.clipboard.writeText(value)}
          className="text-xs"
          style={{ color: 'var(--color-quantum)' }}
        >
          Copy
        </button>
      </div>
      <div
        className="text-xs rounded-lg px-3 py-2 break-all"
        style={{
          fontFamily: 'var(--font-mono)',
          backgroundColor: 'var(--color-surface-2)',
          border: '1px solid var(--color-line)',
          color: 'var(--color-ink)',
        }}
      >
        {value}
      </div>
    </div>
  )
}
