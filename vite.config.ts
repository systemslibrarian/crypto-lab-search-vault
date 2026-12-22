import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'search-vault-python-kit.zip', prefix: 'search-vault-python-kit' }),
  ],
  base: '/crypto-lab-search-vault/',
  build: {
    target: 'es2022',
  },
  test: {
    // Colocated unit tests only — never collect the Playwright specs in e2e/.
    include: ['src/**/*.test.ts'],
  },
});
