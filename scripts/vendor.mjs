// Copies the pinned AI Connect browser bundles into public/vendor so the page loads no third-party script at
// runtime and the Content-Security-Policy can say script-src 'self'. The version is pinned in package.json and
// package-lock.json, so a change to the bundle shows up as a reviewed dependency bump.
import { copyFile, mkdir } from 'node:fs/promises';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const out = new URL('../public/vendor/', import.meta.url);
await mkdir(out, { recursive: true });
for (const file of ['aiconnect-elements.js', 'aiconnect-mcp.js']) {
  await copyFile(require.resolve(`@tensorpass/aiconnect-elements/${file}`), new URL(file, out));
}
console.log('AI Connect bundles copied to public/vendor');
