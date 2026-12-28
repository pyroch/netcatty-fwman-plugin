import { checkPluginCompatibility, packPlugin, validateTarget } from '@netcatty/plugin-cli';
import { writeFile } from 'node:fs/promises';

const { manifest } = await validateTarget('dist/package');
const compatibility = checkPluginCompatibility(manifest, {
  netcattyVersion: '2.0.1-rc.3',
  apiVersion: '0.2.0',
  features: ['views.host-drawn', 'views.host-drawn.v2', 'views.vault-pages', 'vault.host-actions',
    'vault.host-exec', 'vault.host-probe', 'host.interactions'],
});
if (!compatibility.compatible) throw new Error(compatibility.errors.join('\n'));
const name = `${manifest.name}-${manifest.version}.ncpkg`;
const result = await packPlugin('dist/package', `dist/${name}`);
await validateTarget(result.outputPath);
await writeFile('dist/SHA256SUMS', `${result.sha256}  ${name}\n`);
console.log(`Validated ${result.fileCount} files in dist/${name}\nSHA-256 ${result.sha256}`);
