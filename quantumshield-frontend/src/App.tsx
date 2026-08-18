import { Navigate, Route, Routes } from 'react-router-dom'
import { useEffect, useState } from 'react'
import AuthPage from './pages/AuthPage'
import DashboardPage from './pages/DashboardPage'
import AesToolPage from './pages/AesToolPage'
import RsaToolPage from './pages/RsaToolPage'
import HybridToolPage from './pages/HybridToolPage'
import EccToolPage from './pages/EccToolPage'
import PostQuantumToolPage from './pages/PostQuantumToolPage'
import HashingToolPage from './pages/HashingToolPage'
import BenchmarkPage from './pages/BenchmarkPage'
import MonitoringPage from './pages/MonitoringPage'
import ThreatScannerPage from './pages/ThreatScannerPage'
import SecureChatPage from './pages/SecureChatPage'
import AdminPage from './pages/AdminPage'
import { ProtectedRoute } from './components/ProtectedRoute'
import { getAccessToken } from './api/client'
import { decodeAccessToken, isClaimsValid } from './lib/auth'

function App() {
  const [authed, setAuthed] = useState(() => isClaimsValid(decodeAccessToken(getAccessToken() ?? '')))

  useEffect(() => {
    setAuthed(isClaimsValid(decodeAccessToken(getAccessToken() ?? '')))
  }, [])

  return (
    <Routes>
      <Route path="/login" element={<AuthPage />} />
      <Route path="/dashboard" element={<ProtectedRoute><DashboardPage /></ProtectedRoute>} />
      <Route path="/tools/aes" element={<ProtectedRoute><AesToolPage /></ProtectedRoute>} />
      <Route path="/tools/rsa" element={<ProtectedRoute><RsaToolPage /></ProtectedRoute>} />
      <Route path="/tools/hybrid" element={<ProtectedRoute><HybridToolPage /></ProtectedRoute>} />
      <Route path="/tools/ecc" element={<ProtectedRoute><EccToolPage /></ProtectedRoute>} />
      <Route path="/tools/post-quantum" element={<ProtectedRoute><PostQuantumToolPage /></ProtectedRoute>} />
      <Route path="/tools/hashing" element={<ProtectedRoute><HashingToolPage /></ProtectedRoute>} />
      <Route path="/tools/benchmark" element={<ProtectedRoute><BenchmarkPage /></ProtectedRoute>} />
      <Route path="/tools/monitoring" element={<ProtectedRoute><MonitoringPage /></ProtectedRoute>} />
      <Route path="/tools/threats" element={<ProtectedRoute><ThreatScannerPage /></ProtectedRoute>} />
      <Route path="/tools/chat" element={<ProtectedRoute><SecureChatPage /></ProtectedRoute>} />
      <Route path="/tools/admin" element={<ProtectedRoute><AdminPage /></ProtectedRoute>} />
      <Route path="/" element={<Navigate to={authed ? '/dashboard' : '/login'} replace />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default App
