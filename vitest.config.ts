import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Unit tests live in test/. Playwright specs in e2e/ must NOT be collected.
    include: ['test/**/*.test.ts'],
    exclude: ['e2e/**', 'node_modules/**', 'dist/**'],
    environment: 'node',
    // Several tests make large keys or run a whole attack. On a busy computer that takes longer
    // than the default of 5 seconds, without anything being wrong.
    testTimeout: 60_000,
  },
});
