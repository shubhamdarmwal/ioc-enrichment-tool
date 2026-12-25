// vite.config.js - Vite builds and serves the React page.
//
// In development the page runs on http://localhost:5173 and the API on
// http://127.0.0.1:4000. The proxy below forwards every /api/... call to the
// API, so the browser only ever talks to ONE address. That means no CORS
// setup is needed, and API keys never come near the browser (they stay in
// server/.env; never put a key in a VITE_ variable, Vite sends those to the browser).

import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:4000',
    },
  },
  test: {
    environment: 'jsdom', // a simulated browser, so components can render in tests
    setupFiles: ['./src/__tests__/setup.js'],
    // `npm run test:coverage`: CI fails below these minimums (set a little
    // under the level reached at the end of Phase 5).
    coverage: {
      provider: 'v8',
      include: ['src/**/*.{js,jsx}'],
      exclude: ['src/main.jsx', 'src/__tests__/**'],
      reporter: ['text-summary', 'text'],
      thresholds: { statements: 90, branches: 80, functions: 90, lines: 90 },
    },
  },
});
