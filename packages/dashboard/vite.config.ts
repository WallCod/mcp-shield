import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5174,
    proxy: {
      '/api': { target: 'http://localhost:4010', changeOrigin: true },
      '/mcp': { target: 'http://localhost:4010', changeOrigin: true },
      '/metrics': { target: 'http://localhost:4010', changeOrigin: true },
      '/health': { target: 'http://localhost:4010', changeOrigin: true },
    },
  },
});
