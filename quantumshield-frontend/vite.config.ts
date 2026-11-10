import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    allowedHosts: ['.monkeycode-ai.live'],
    proxy: {
      // Anything the frontend calls under /api/* gets forwarded to the
      // Spring Boot backend on :9797, with /api stripped off. This avoids
      // CORS entirely during development -- the browser only ever talks to
      // one origin (this Vite dev server).
      '/api': {
        target: 'http://localhost:9797',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
      '/ws': {
        target: 'ws://localhost:9797',
        ws: true,
      },
    },
  },
})
