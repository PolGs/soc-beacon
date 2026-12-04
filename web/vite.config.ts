import tailwind from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
const to = process.env.API || 'http://localhost:3000'
export default defineConfig({ plugins: [react(), tailwind()], build: { outDir: 'dist', emptyOutDir: true, chunkSizeWarningLimit: 900, assetsInlineLimit: 0 }, server: { proxy: { '/api': to, '/mcp': to } } })
