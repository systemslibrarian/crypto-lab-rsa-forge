import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'rsa-forge-python-kit.zip', prefix: 'rsa-forge-python-kit' }),
  ],
  base: '/crypto-lab-rsa-forge/',
  build: { target: 'es2022' },
});
