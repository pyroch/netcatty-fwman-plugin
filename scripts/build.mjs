import { build } from 'esbuild';
import { cp, mkdir } from 'node:fs/promises';

await mkdir('dist/package', { recursive: true });
await build({
  entryPoints: ['src/index.tsx'],
  outfile: 'dist/package/browser.js',
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  minify: true,
  legalComments: 'eof',
  loader: { '.css': 'text' },
  define: { 'process.env.NODE_ENV': '"production"' },
});
await Promise.all(['netcatty.plugin.json', 'README.md', 'LICENSE', 'NOTICE'].map(
  (file) => cp(file, `dist/package/${file}`),
));
