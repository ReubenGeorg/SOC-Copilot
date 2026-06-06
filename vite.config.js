import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // Proxy /ollama/* → http://localhost:11434/*
      // This avoids CORS issues when Ollama doesn't have CORS headers set
      '/ollama': {
        target: 'http://localhost:11434',
        rewrite: path => path.replace(/^\/ollama/, ''),
        changeOrigin: true,
      }
    }
  }
})
