import { useCallback, useEffect, useRef, useState } from 'react'
import { ToolShell, ToolCard } from '../components/ToolShell'
import { getAccessToken } from '../api/client'
import { decryptAesGcm, importAesKey } from '../lib/webcrypto'

// Module 4 -- Secure Communication (the UI half).
//
// The backend already broadcasts AES-GCM ciphertext over /ws/chat; until
// now the only way to read a message was to copy the ciphertext into
// Postman and call /crypto/aes/decrypt by hand. This page is the real
// client: it connects, receives the room key, and decrypts locally.
//
// The screen deliberately shows BOTH the ciphertext and the plaintext for
// every message. That is the whole pedagogical point -- you can see with
// your own eyes that what crossed the network was unreadable, and that the
// readable version only ever existed inside your browser.

interface ChatEntry {
  id: number
  kind: 'message' | 'system' | 'error'
  sender?: string
  cipherText?: string
  iv?: string
  plainText: string
  at: string
}

// Two JSON shapes arrive on this socket, matching the records at the bottom
// of SecureChatHandler.java. System frames carry a `type` field; chat frames
// don't, they carry `cipherText`.
interface SystemFrame {
  type: 'ROOM_KEY' | 'SYSTEM'
  room: string
  roomKey: string | null
  message: string
}
interface ChatFrame {
  sender: string
  room: string
  cipherText: string
  iv: string
}

type ConnectionState = 'idle' | 'connecting' | 'open' | 'closed'

export default function SecureChatPage() {
  const [room, setRoom] = useState('research-lab')
  const [state, setState] = useState<ConnectionState>('idle')
  const [entries, setEntries] = useState<ChatEntry[]>([])
  const [draft, setDraft] = useState('')
  const [roomKey, setRoomKey] = useState<string | null>(null)
  const [error, setError] = useState('')

  // Refs, not state: these are mutable connection internals that must NOT
  // trigger a re-render when they change, and must stay stable across the
  // socket's lifetime.
  const socketRef = useRef<WebSocket | null>(null)
  const cryptoKeyRef = useRef<CryptoKey | null>(null)
  const nextId = useRef(0)
  const logEndRef = useRef<HTMLDivElement | null>(null)

  const append = useCallback((entry: Omit<ChatEntry, 'id' | 'at'>) => {
    setEntries((prev) => [
      ...prev,
      { ...entry, id: nextId.current++, at: new Date().toLocaleTimeString() },
    ])
  }, [])

  // Auto-scroll to the newest message.
  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [entries])

  // Close the socket if the user navigates away -- otherwise the connection
  // leaks and the server keeps the session in its room registry.
  useEffect(() => {
    return () => socketRef.current?.close()
  }, [])

  function connect() {
    const token = getAccessToken()
    if (!token) {
      setError('No access token. Sign in again.')
      return
    }
    if (!room.trim()) {
      setError('Room name is required.')
      return
    }

    setError('')
    setEntries([])
    setRoomKey(null)
    cryptoKeyRef.current = null
    setState('connecting')

    // Browsers cannot attach an Authorization header to a WebSocket, so the
    // JWT goes in the query string -- exactly what JwtHandshakeInterceptor
    // reads on the server. Note this is also why the token should be
    // short-lived: query strings are far more likely to end up in logs.
    //
    // The host is taken from window.location so this works unchanged behind
    // the Vite dev proxy (:5173) and behind NGINX in Docker (:80).
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
    const url = `${scheme}://${window.location.host}/ws/chat?token=${encodeURIComponent(
      token,
    )}&room=${encodeURIComponent(room.trim())}`

    const socket = new WebSocket(url)
    socketRef.current = socket

    socket.onopen = () => setState('open')

    socket.onmessage = async (event: MessageEvent<string>) => {
      const frame = JSON.parse(event.data) as SystemFrame | ChatFrame

      // System frame: either the one-time room key, or a join/leave notice.
      if ('type' in frame) {
        if (frame.type === 'ROOM_KEY' && frame.roomKey) {
          setRoomKey(frame.roomKey)
          cryptoKeyRef.current = await importAesKey(frame.roomKey)
          append({ kind: 'system', plainText: 'Room key received — messages will decrypt locally.' })
          return
        }
        append({ kind: 'system', plainText: frame.message })
        return
      }

      // Chat frame: decrypt in the browser, never on the server.
      if (!cryptoKeyRef.current) {
        append({ kind: 'error', plainText: 'Ciphertext arrived before the room key. Cannot decrypt.' })
        return
      }

      try {
        const plainText = await decryptAesGcm(cryptoKeyRef.current, frame.cipherText, frame.iv)
        append({
          kind: 'message',
          sender: frame.sender,
          cipherText: frame.cipherText,
          iv: frame.iv,
          plainText,
        })
      } catch {
        // GCM refused the auth tag -- the message was altered in transit,
        // or we're holding the wrong key.
        append({ kind: 'error', plainText: 'Decryption failed — message failed its integrity check.' })
      }
    }

    socket.onerror = () => setError('WebSocket error. Is the backend running on :9797?')

    socket.onclose = (event) => {
      setState('closed')
      // 1006 with no prior open state almost always means the handshake was
      // rejected by JwtHandshakeInterceptor (expired/invalid token).
      if (event.code === 1006 && !cryptoKeyRef.current) {
        setError('Handshake rejected — your token may have expired. Sign in again.')
      }
    }
  }

  function disconnect() {
    socketRef.current?.close()
    socketRef.current = null
  }

  function send(e: React.FormEvent) {
    e.preventDefault()
    const text = draft.trim()
    if (!text || socketRef.current?.readyState !== WebSocket.OPEN) return
    // We send PLAINTEXT up; the server encrypts and fans it out to everyone
    // (including us). So our own message appears in the log only once it
    // comes back down as ciphertext we then decrypt -- proving the round trip.
    socketRef.current.send(text)
    setDraft('')
  }

  const connected = state === 'open'

  return (
    <ToolShell
      title="Secure chat"
      subtitle="Messages are AES-256-GCM encrypted by the server and decrypted here in your browser."
    >
      <ToolCard title="Connection">
        <div className="flex flex-wrap gap-3 items-end">
          <div className="flex-1 min-w-[200px]">
            <label
              className="text-xs block mb-1"
              style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
            >
              Room
            </label>
            <input
              value={room}
              onChange={(e) => setRoom(e.target.value)}
              disabled={connected}
              className="w-full text-sm rounded-lg px-3 py-2"
              style={{
                backgroundColor: 'var(--color-surface-2)',
                border: '1px solid var(--color-line)',
                color: 'var(--color-ink)',
                fontFamily: 'var(--font-mono)',
              }}
            />
          </div>
          <button
            type="button"
            onClick={connected ? disconnect : connect}
            className="text-sm px-4 py-2 rounded-lg"
            style={{
              border: `1px solid ${connected ? 'var(--color-line)' : 'var(--color-quantum-dim)'}`,
              color: connected ? 'var(--color-ink-dim)' : 'var(--color-quantum)',
            }}
          >
            {connected ? 'Disconnect' : state === 'connecting' ? 'Connecting…' : 'Connect'}
          </button>
        </div>

        {error && (
          <p className="text-xs mt-3" style={{ color: '#f87171' }}>
            {error}
          </p>
        )}

        {roomKey && (
          <div className="mt-4">
            <span
              className="text-xs block mb-1"
              style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
            >
              Room key (AES-256, Base64) — held only in memory
            </span>
            <div
              className="text-xs rounded-lg px-3 py-2 break-all"
              style={{
                fontFamily: 'var(--font-mono)',
                backgroundColor: 'var(--color-surface-2)',
                border: '1px solid var(--color-line)',
                color: 'var(--color-ink)',
              }}
            >
              {roomKey}
            </div>
          </div>
        )}
      </ToolCard>

      <ToolCard title="Messages">
        <div className="max-h-[420px] overflow-y-auto pr-1">
          {entries.length === 0 && (
            <p className="text-xs" style={{ color: 'var(--color-ink-dim)' }}>
              Connect, then open this page in a second browser tab with a different
              account and the same room name to watch messages flow between them.
            </p>
          )}

          {entries.map((entry) => {
            if (entry.kind !== 'message') {
              return (
                <p
                  key={entry.id}
                  className="text-xs mb-2"
                  style={{
                    color: entry.kind === 'error' ? '#f87171' : 'var(--color-ink-dim)',
                    fontFamily: 'var(--font-mono)',
                  }}
                >
                  {entry.at} · {entry.plainText}
                </p>
              )
            }

            return (
              <div
                key={entry.id}
                className="rounded-lg px-3 py-2 mb-3"
                style={{ backgroundColor: 'var(--color-surface-2)', border: '1px solid var(--color-line)' }}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs" style={{ color: 'var(--color-quantum)', fontFamily: 'var(--font-mono)' }}>
                    {entry.sender}
                  </span>
                  <span className="text-[10px]" style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}>
                    {entry.at}
                  </span>
                </div>

                <p className="text-sm mb-2" style={{ color: 'var(--color-ink)' }}>
                  {entry.plainText}
                </p>

                {/* The receipt: this is what actually crossed the network. */}
                <details>
                  <summary
                    className="text-[10px] cursor-pointer"
                    style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
                  >
                    what was sent over the wire
                  </summary>
                  <p
                    className="text-[10px] break-all mt-1"
                    style={{ color: 'var(--color-ink-dim)', fontFamily: 'var(--font-mono)' }}
                  >
                    iv={entry.iv}
                    <br />
                    ct={entry.cipherText}
                  </p>
                </details>
              </div>
            )
          })}
          <div ref={logEndRef} />
        </div>

        <form onSubmit={send} className="flex gap-3 mt-4">
          <input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={connected ? 'Type a message…' : 'Connect first'}
            disabled={!connected}
            className="flex-1 text-sm rounded-lg px-3 py-2"
            style={{
              backgroundColor: 'var(--color-surface-2)',
              border: '1px solid var(--color-line)',
              color: 'var(--color-ink)',
            }}
          />
          <button
            type="submit"
            disabled={!connected}
            className="text-sm px-4 py-2 rounded-lg"
            style={{
              border: '1px solid var(--color-quantum-dim)',
              color: connected ? 'var(--color-quantum)' : 'var(--color-ink-dim)',
            }}
          >
            Send
          </button>
        </form>
      </ToolCard>
    </ToolShell>
  )
}
