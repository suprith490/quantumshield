import { useEffect, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { getAccessToken } from '../api/client'
import { decodeAccessToken, isClaimsValid } from '../lib/auth'

// Wrap any page that requires login: bounces to /login if the token is
// missing or expired, otherwise renders children. Centralizing this here
// means DashboardPage and every tool page share one redirect rule instead
// of each re-implementing the same useEffect.
export function ProtectedRoute({ children }: { children: ReactNode }) {
  const navigate = useNavigate()
  const [checked, setChecked] = useState(false)

  useEffect(() => {
    const claims = decodeAccessToken(getAccessToken() ?? '')
    if (!isClaimsValid(claims)) {
      navigate('/login')
      return
    }
    setChecked(true)
  }, [navigate])

  if (!checked) return null
  return <>{children}</>
}
