import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: [
        'src/main/**',
        'src/infrastructure/persistence/postgres/**',
        'src/infrastructure/rate-limit/redis-*.ts',
      ],
      thresholds: { lines: 80, functions: 80, branches: 70 },
    },
  },
});
