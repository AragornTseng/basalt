import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(rootDir, 'dist');

// 1. Clean dist directory
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

// 2. Build UI pages (popup, warning, options) + copy public/ assets
await build({
  root: path.join(rootDir, 'src'),
  publicDir: path.join(rootDir, 'public'),
  base: './',
  build: {
    outDir: distDir,
    emptyOutDir: false,
    target: 'es2022',
    minify: 'esbuild',
    rollupOptions: {
      input: {
        popup: path.join(rootDir, 'src/ui/popup/popup.html'),
        warning: path.join(rootDir, 'src/ui/warning/warning.html'),
        options: path.join(rootDir, 'src/ui/options/options.html')
      }
    }
  }
});

// 3. Build self-contained IIFE content scripts (zero external chunks for instant document_start)
for (const entry of [
  { name: 'page-guard', file: 'src/content/page-guard.ts' },
  { name: 'isolated-bridge', file: 'src/content/isolated-bridge.ts' }
]) {
  await build({
    root: rootDir,
    publicDir: false,
    build: {
      outDir: distDir,
      emptyOutDir: false,
      target: 'es2022',
      minify: 'esbuild',
      lib: {
        entry: path.join(rootDir, entry.file),
        name: entry.name.replace(/-/g, '_'),
        formats: ['iife'],
        fileName: () => `${entry.name}.js`
      }
    }
  });
}

// 4. Build MV3 Service Worker as single ESM bundle
await build({
  root: rootDir,
  publicDir: false,
  build: {
    outDir: distDir,
    emptyOutDir: false,
    target: 'es2022',
    minify: 'esbuild',
    lib: {
      entry: path.join(rootDir, 'src/background/service-worker.ts'),
      formats: ['es'],
      fileName: () => 'service-worker.js'
    }
  }
});

// 5. Report bundle sizes to verify performance budget (< 20 KB per content script)
for (const f of ['page-guard.js', 'isolated-bridge.js', 'service-worker.js']) {
  const full = path.join(distDir, f);
  const sizeKb = (fs.statSync(full).size / 1024).toFixed(2);
  console.log(`[Basalt Build] ${f}: ${sizeKb} KB`);
}
