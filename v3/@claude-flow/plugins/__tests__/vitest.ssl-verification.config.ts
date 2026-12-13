import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const here = path.dirname(fileURLToPath(import.meta.url));
const cliCore = path.resolve(here, '../../cli-core/src');

export default defineConfig({
  resolve: {
    alias: {
      '@claude-flow/cli-core/output': path.join(cliCore, 'output.ts'),
      '@claude-flow/cli-core/types': path.join(cliCore, 'types.ts'),
      '@claude-flow/cli-core': path.join(cliCore, 'index.ts'),
    },
  },
  test: {
    environment: 'node',
    include: ['__tests__/ruvector-tls-certificate-verification.test.ts'],
    testTimeout: 20000,
    hookTimeout: 20000,
  },
});
