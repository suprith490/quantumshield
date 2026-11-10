import axios, { type AxiosError, type InternalAxiosRequestConfig } from 'axios'

// Every request goes through Vite's /api proxy (see vite.config.ts), which
// forwards to the real backend at localhost:9797. The browser only ever
// talks to ONE origin, so there's no CORS configuration to fight with.
export const api = axios.create({ baseURL: '/api' })

let accessToken: string | null = localStorage.getItem('qs_access_token')
let refreshToken: string | null = localStorage.getItem('qs_refresh_token')

export function setTokens(access: string | null, refresh: string | null) {
  accessToken = access
  refreshToken = refresh

  if (access) localStorage.setItem('qs_access_token', access)
  else localStorage.removeItem('qs_access_token')

  if (refresh) localStorage.setItem('qs_refresh_token', refresh)
  else localStorage.removeItem('qs_refresh_token')
}

export function getAccessToken() {
  return accessToken
}

export function getRefreshToken() {
  return refreshToken
}

// Attach the Bearer token to every outgoing request automatically -- this
// is the exact step you had to redo by hand in every new Postman tab.
api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  if (accessToken) {
    config.headers.Authorization = `Bearer ${accessToken}`
  }
  return config
})

// If a request comes back 401 (access token expired -- remember, yours is
// only valid for 15 minutes), silently exchange the refresh token for a
// new pair and retry the original request ONCE. The user never sees this
// happen; no more "wait, why is this suddenly Unauthorized" confusion.
let refreshInFlight: Promise<string | null> | null = null

api.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    const original = error.config as InternalAxiosRequestConfig & { _retried?: boolean }

    if (error.response?.status === 401 && !original._retried && refreshToken) {
      original._retried = true

      if (!refreshInFlight) {
        refreshInFlight = api
          .post('/users/refresh', { refreshToken })
          .then((res) => {
            const { token, refreshToken: newRefresh } = res.data
            setTokens(token, newRefresh)
            return token as string
          })
          .catch(() => {
            setTokens(null, null)
            return null
          })
          .finally(() => {
            refreshInFlight = null
          })
      }

      const newToken = await refreshInFlight
      if (newToken) {
        original.headers = original.headers ?? {}
        original.headers.Authorization = `Bearer ${newToken}`
        return api(original)
      }
    }

    return Promise.reject(error)
  },
)
