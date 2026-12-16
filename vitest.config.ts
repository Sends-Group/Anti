import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url))

export default defineConfig({
  resolve: {
    alias: {
      '@antibody/core': r('./packages/core/src/index.ts'),
      '@antibody/store': r('./packages/store/src/index.ts'),
      '@antibody/policy': r('./packages/policy/src/index.ts'),
      '@antibody/source': r('./packages/source/src/index.ts'),
      '@antibody/cases': r('./packages/cases/src/index.ts'),
      '@antibody/llm': r('./packages/llm/src/index.ts'),
      '@antibody/tools': r('./packages/tools/src/index.ts'),
      '@antibody/triage': r('./packages/triage/src/index.ts'),
      '@antibody/memory': r('./packages/memory/src/index.ts'),
      '@antibody/response': r('./packages/response/src/index.ts'),
      '@antibody/control': r('./packages/control/src/index.ts'),
      '@antibody/cli': r('./packages/cli/src/index.ts'),
      '@antibody/testkit': r('./packages/testkit/src/index.ts'),
    },
  },
  test: {
    include: ['packages/*/test/**/*.test.ts', 'tests/**/*.test.ts'],
    environment: 'node',
    testTimeout: 20000,
    hookTimeout: 20000,
  },
})
