import { defineConfig } from 'vitest/config'

/**
 * Root test config.
 *
 * Every workspace package keeps its tests under `packages/<name>/test/`, so a single
 * root project covers all of them. `pnpm -w test` builds `@dsh-link/shared` first so
 * downstream packages can import it from `dist/` while still resolving relative
 * imports inside `shared/test/**` straight from `src/`.
 *
 * File-level overrides (e.g. `// @vitest-environment jsdom`) are preferred over adding
 * per-package configs: the T0 skeleton deliberately has no per-package vitest config.
 */
export default defineConfig({
  test: {
    include: ['packages/*/test/**/*.test.{ts,tsx}'],
    environment: 'node',
    testTimeout: 10_000,
    hookTimeout: 10_000,
  },
})
