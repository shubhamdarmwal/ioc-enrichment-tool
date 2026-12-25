// vitest.config.js - test settings for the server.
//
// `npm run test:coverage` also reports how much of the code the tests run.
// CI fails if coverage drops below the minimums below (set a little under
// the level reached at the end of Phase 5), so untested code can't slip in.

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    coverage: {
      provider: 'v8',
      include: ['src/**/*.js'],
      // index.js only starts the server; tests use app.js directly.
      exclude: ['src/index.js'],
      reporter: ['text-summary', 'text'],
      thresholds: { statements: 95, branches: 90, functions: 95, lines: 95 },
    },
  },
});
