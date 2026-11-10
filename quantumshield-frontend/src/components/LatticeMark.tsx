// The signature element of the brand: a literal lattice -- points on a
// 2D lattice connected by their basis vectors, with one short vector
// picked out in the accent color. This isn't decorative circuitry; it's
// the actual object ML-KEM and ML-DSA's security is built on (the
// "shortest vector problem"). Points drift a fraction of a pixel on a
// slow loop -- pure CSS animation, so the reduced-motion rule already
// in index.css disables it automatically for anyone who needs that.
export function LatticeMark({ className = '' }: { className?: string }) {
  const cols = 6
  const rows = 7
  const spacing = 56
  const width = cols * spacing
  const height = rows * spacing

  const points: { x: number; y: number; key: string }[] = []
  for (let row = 0; row < rows; row++) {
    for (let col = 0; col < cols; col++) {
      // Skew every other row -- makes it read as a lattice basis, not a
      // plain grid.
      const x = col * spacing + (row % 2 === 1 ? spacing / 2 : 0)
      const y = row * spacing
      points.push({ x, y, key: `${row}-${col}` })
    }
  }

  // The two basis vectors, drawn from a point near the middle -- this is
  // what actually makes it legible as "a lattice" rather than "a grid of
  // dots."
  const originIndex = Math.floor(points.length / 2) - 2
  const origin = points[originIndex]
  const basisA = points[originIndex + 1]
  const basisB = points[originIndex + cols]

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className={className}
      role="presentation"
      aria-hidden="true"
    >
      <g stroke="var(--color-line)" strokeWidth="1" opacity="0.6">
        {points.map((p) =>
          p.x + spacing <= width ? (
            <line key={`h-${p.key}`} x1={p.x} y1={p.y} x2={p.x + spacing} y2={p.y} />
          ) : null,
        )}
      </g>

      {origin && basisA && (
        <line
          x1={origin.x}
          y1={origin.y}
          x2={basisA.x}
          y2={basisA.y}
          stroke="var(--color-quantum)"
          strokeWidth="2"
          strokeLinecap="round"
        />
      )}
      {origin && basisB && (
        <line
          x1={origin.x}
          y1={origin.y}
          x2={basisB.x}
          y2={basisB.y}
          stroke="var(--color-quantum)"
          strokeWidth="2"
          strokeLinecap="round"
          opacity="0.55"
        />
      )}

      {points.map((p, i) => (
        <circle
          key={p.key}
          cx={p.x}
          cy={p.y}
          r={i === originIndex ? 4.5 : 2.5}
          fill={i === originIndex ? 'var(--color-quantum)' : 'var(--color-ink-dim)'}
          className="lattice-point"
          style={{ animationDelay: `${(i % 11) * 0.35}s` }}
        />
      ))}
    </svg>
  )
}
