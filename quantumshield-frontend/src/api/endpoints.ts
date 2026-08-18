import { api, setTokens } from './client'

// --- Auth (Module 1) ---

export interface LoginResponse {
  token: string
  refreshToken: string
  message: string
}

export async function login(email: string, password: string) {
  const res = await api.post<LoginResponse>('/users/login', { email, password })
  setTokens(res.data.token, res.data.refreshToken)
  return res.data
}

export async function register(name: string, email: string, password: string, role: string) {
  const res = await api.post('/users/register', { name, email, password, role })
  return res.data
}

export function logout(refreshToken: string) {
  setTokens(null, null)
  return api.post('/users/logout', { refreshToken })
}

export function checkPasswordStrength(password: string) {
  return api.post<{ score: number; label: string; suggestions: string[] }>(
    '/auth/password-strength',
    { password },
  )
}

// --- AES (Module 2) ---

export function aesGenerateKey() {
  return api.get<{ key: string }>('/crypto/aes/generate-key')
}

export function aesEncrypt(plainText: string, key?: string) {
  return api.post<{ cipherText: string; iv: string; key: string }>('/crypto/aes/encrypt', {
    plainText,
    key,
  })
}

export function aesDecrypt(cipherText: string, iv: string, key: string) {
  return api.post<{ plainText: string }>('/crypto/aes/decrypt', { cipherText, iv, key })
}

// File variants -- responseType 'blob' since the response body is raw
// bytes, not JSON. The AES key comes back as a response HEADER
// (X-Aes-Key), not in a JSON body, so callers need the full response
// object (not just .data) to read it.
export function aesEncryptFile(file: File, key?: string) {
  const formData = new FormData()
  formData.append('file', file)
  if (key) formData.append('key', key)
  return api.post<Blob>('/crypto/aes/encrypt-file', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    responseType: 'blob',
  })
}

export function aesDecryptFile(file: File, key: string) {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('key', key)
  return api.post<Blob>('/crypto/aes/decrypt-file', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    responseType: 'blob',
  })
}

// --- RSA (Module 2) ---

export function rsaGenerateKeyPair() {
  return api.get<{ publicKey: string; privateKey: string }>('/crypto/rsa/generate-keypair')
}

export function rsaEncrypt(plainText: string, publicKey: string) {
  return api.post<{ cipherText: string }>('/crypto/rsa/encrypt', { plainText, publicKey })
}

export function rsaDecrypt(cipherText: string, privateKey: string) {
  return api.post<{ plainText: string }>('/crypto/rsa/decrypt', { cipherText, privateKey })
}

export function rsaSign(message: string, privateKey: string) {
  return api.post<{ signature: string }>('/crypto/rsa/sign', { message, privateKey })
}

export function rsaVerify(message: string, signature: string, publicKey: string) {
  return api.post<{ valid: boolean }>('/crypto/rsa/verify', { message, signature, publicKey })
}

// --- Hybrid: RSA + AES combined (Module 3) ---

export function hybridEncrypt(plainText: string, rsaPublicKey: string) {
  return api.post<{ cipherText: string; iv: string; encryptedAesKey: string }>(
    '/crypto/hybrid/encrypt',
    { plainText, rsaPublicKey },
  )
}

export function hybridDecrypt(cipherText: string, iv: string, encryptedAesKey: string, rsaPrivateKey: string) {
  return api.post<{ plainText: string }>('/crypto/hybrid/decrypt', {
    cipherText,
    iv,
    encryptedAesKey,
    rsaPrivateKey,
  })
}

// File variants -- same blob + response-header pattern as AES's file
// endpoints, but the key comes back RSA-encrypted (X-Encrypted-Aes-Key).
export function hybridEncryptFile(file: File, rsaPublicKey: string) {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('rsaPublicKey', rsaPublicKey)
  return api.post<Blob>('/crypto/hybrid/encrypt-file', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    responseType: 'blob',
  })
}

export function hybridDecryptFile(file: File, encryptedAesKey: string, rsaPrivateKey: string) {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('encryptedAesKey', encryptedAesKey)
  formData.append('rsaPrivateKey', rsaPrivateKey)
  return api.post<Blob>('/crypto/hybrid/decrypt-file', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    responseType: 'blob',
  })
}

// --- ECC digital signatures (Module 9 addition) ---

export function eccGenerateKeyPair() {
  return api.get<{ publicKey: string; privateKey: string }>('/crypto/ecc/generate-keypair')
}

export function eccSign(message: string, privateKey: string) {
  return api.post<{ signature: string }>('/crypto/ecc/sign', { message, privateKey })
}

export function eccVerify(message: string, signature: string, publicKey: string) {
  return api.post<{ valid: boolean }>('/crypto/ecc/verify', { message, signature, publicKey })
}

// --- ML-KEM: post-quantum key encapsulation (Module 5) ---

export function mlKemGenerateKeyPair() {
  return api.get<{ publicKey: string; privateKey: string }>('/crypto/pqc/mlkem/generate-keypair')
}

export function mlKemEncapsulate(publicKey: string) {
  return api.post<{ sharedSecret: string; encapsulation: string }>('/crypto/pqc/mlkem/encapsulate', {
    publicKey,
  })
}

export function mlKemDecapsulate(privateKey: string, encapsulation: string) {
  return api.post<{ sharedSecret: string }>('/crypto/pqc/mlkem/decapsulate', { privateKey, encapsulation })
}

export function mlKemEncrypt(plainText: string, publicKey: string) {
  return api.post<{ cipherText: string; iv: string; encapsulation: string }>('/crypto/pqc/mlkem/encrypt', {
    plainText,
    publicKey,
  })
}

export function mlKemDecrypt(cipherText: string, iv: string, encapsulation: string, privateKey: string) {
  return api.post<{ plainText: string }>('/crypto/pqc/mlkem/decrypt', {
    cipherText,
    iv,
    encapsulation,
    privateKey,
  })
}

// --- ML-DSA: post-quantum digital signatures (Module 5) ---

export function mlDsaGenerateKeyPair() {
  return api.get<{ publicKey: string; privateKey: string }>('/crypto/pqc/mldsa/generate-keypair')
}

export function mlDsaSign(message: string, privateKey: string) {
  return api.post<{ signature: string }>('/crypto/pqc/mldsa/sign', { message, privateKey })
}

export function mlDsaVerify(message: string, signature: string, publicKey: string) {
  return api.post<{ valid: boolean }>('/crypto/pqc/mldsa/verify', { message, signature, publicKey })
}

// --- Hashing (Module 2) ---

export type HashAlgorithm = 'sha256' | 'bcrypt' | 'pbkdf2' | 'argon2'

export function hash(algorithm: HashAlgorithm, plainText: string) {
  return api.post<{ algorithm: string; hash: string }>(`/crypto/hash/${algorithm}`, { plainText })
}

export function verifyHash(algorithm: Exclude<HashAlgorithm, 'sha256'>, plainText: string, hashValue: string) {
  return api.post<{ valid: boolean }>(`/crypto/hash/${algorithm}/verify`, {
    plainText,
    hash: hashValue,
  })
}

// --- Benchmark / Research (Modules 9-11) ---

export interface BenchmarkResult {
  algorithm: string
  operation: string
  iterations: number
  avgTimeMs: number
  minTimeMs: number
  maxTimeMs: number
  keyGenerationTimeMs: number
  keySizeBits: number
  outputSizeBytes: number
  approxMemoryDeltaBytes: number
  runByEmail: string
  timestamp: string
}

export function runBenchmark(algorithm: string, iterations: number) {
  return api.post<BenchmarkResult>('/research/benchmark/run', { algorithm, iterations })
}

export interface BenchmarkComparison {
  algorithm: string
  runsIncluded: number
  avgTimeMs: number
  avgKeyGenerationTimeMs: number
  keySizeBits: number
  avgOutputSizeBytes: number
}

export function getBenchmarkComparison() {
  return api.get<BenchmarkComparison[]>('/research/benchmark/compare')
}

export interface SecurityScore {
  algorithm: string
  category: string
  classicalSecurityBits: number
  quantumSafe: boolean
  quantumImpact: string
  overallScore: number
}

export function getSecurityScores() {
  return api.get<SecurityScore[]>('/research/benchmark/security-score')
}

export interface HeatmapRow {
  algorithm: string
  avgTimeMs: number
  avgTimeMsNormalized: number
  avgKeyGenerationTimeMs: number
  avgKeyGenerationTimeMsNormalized: number
  keySizeBits: number
  keySizeBitsNormalized: number
  avgOutputSizeBytes: number
  avgOutputSizeBytesNormalized: number
}

export function getBenchmarkHeatmap() {
  return api.get<HeatmapRow[]>('/research/benchmark/heatmap')
}

export function getBenchmarkResults(algorithm?: string) {
  return api.get<BenchmarkResult[]>('/research/benchmark/results', { params: { algorithm } })
}

// Blob-returning endpoints (image/PDF/CSV) go through the same
// authenticated `api` instance -- responseType 'blob' instead of the
// default JSON parsing, since the interceptors (Bearer token, auto
// refresh) apply exactly the same way regardless of response type.

export function getBenchmarkChartBlob(metric: string) {
  return api.get<Blob>('/research/benchmark/chart', { params: { metric }, responseType: 'blob' })
}

export function getBenchmarkPdfBlob() {
  return api.get<Blob>('/research/benchmark/export/pdf', { responseType: 'blob' })
}

export function getBenchmarkCsvBlob() {
  return api.get<Blob>('/research/benchmark/export/csv', { responseType: 'blob' })
}

// --- Monitoring (Module 8) ---

export interface OperationLogEntry {
  email: string
  algorithm: string
  operationType: string
  path: string
  httpMethod: string
  statusCode: number
  durationMs: number
  ipAddress: string
  timestamp: string
}

// Spring Data's Page<T> JSON shape -- only the fields this page actually uses.
export interface PageResponse<T> {
  content: T[]
  totalElements: number
  totalPages: number
  number: number
}

export function getMyActivity(page = 0, size = 20) {
  return api.get<PageResponse<OperationLogEntry>>('/monitoring/my-activity', { params: { page, size } })
}

export interface Analytics {
  totalOperations: number
  successRatePercent: number
  operationsByAlgorithm: Record<string, number>
  requestsByDay: { date: string; count: number }[]
}

export function getAnalytics() {
  return api.get<Analytics>('/monitoring/analytics')
}

// --- Admin (Module 1 RBAC + Module 7 IP blocking) ---

export interface AuditLogEntry {
  email: string
  action: string
  success: boolean
  ipAddress: string
  details: string
  timestamp: string
}

export function getAuditLogs(email?: string, page = 0, size = 20) {
  return api.get<PageResponse<AuditLogEntry>>('/admin/audit-logs', { params: { email, page, size } })
}

// Backend returns a plain { "1.2.3.4": "2026-08-07T12:00:00Z" } map, not
// an array -- kept as-is here rather than reshaping, since it's small
// and the page just iterates Object.entries() on it.
export function getBlockedIps() {
  return api.get<Record<string, string>>('/admin/blocked-ips')
}

export function unblockIp(ip: string) {
  return api.delete<string>(`/admin/blocked-ips/${encodeURIComponent(ip)}`)
}

// --- Threat detection (Module 6) ---

export interface UrlScanResult {
  url: string
  riskScore: number
  verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING'
  indicators: string[]
}

export function scanUrl(url: string) {
  return api.post<UrlScanResult>('/threat/scan-url', { url })
}

export interface EmailScanResult {
  riskScore: number
  verdict: 'SAFE' | 'SUSPICIOUS' | 'PHISHING'
  indicators: string[]
  linksFound: UrlScanResult[]
}

export function scanEmail(subject: string, body: string, senderEmail: string) {
  return api.post<EmailScanResult>('/threat/scan-email', { subject, body, senderEmail })
}

export interface AttachmentScanResult {
  fileName: string
  fileSizeBytes: number
  riskScore: number
  verdict: 'SAFE' | 'SUSPICIOUS' | 'DANGEROUS'
  indicators: string[]
}

export function scanAttachment(file: File) {
  const formData = new FormData()
  formData.append('file', file)
  return api.post<AttachmentScanResult>('/threat/scan-attachment', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
}
