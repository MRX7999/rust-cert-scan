// Collect the notices for the release CLI, not unrelated workspace crates.
// Call after cargo build. No npm packages, host paths or private build data.
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readdirSync, readFileSync } from 'node:fs';

const target = process.argv[2];
if (!target) throw new Error('usage: node notices.mjs TARGET');
const root = fileURLToPath(new URL('../../', import.meta.url));
const cargo = args => execFileSync('cargo', args, {
  cwd: root, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024
});
const tree = cargo(['tree', '--locked', '-p', 'cli', '--target', target,
  '--edges', 'normal,no-proc-macro', '--format', '{p}', '--prefix', 'none']);
const selected = new Set(tree.trim().split(/\r?\n/).map(s => s.split(' ', 2).join(' ')));
const metadata = JSON.parse(cargo(['metadata', '--locked', '--format-version', '1',
  '--filter-platform', target]));
const sections = [];
for (const pkg of metadata.packages) {
  const key = pkg.name + ' v' + pkg.version;
  if (!selected.delete(key) || !pkg.source) continue;
  const dir = dirname(pkg.manifest_path);
  const files = readdirSync(dir);
  const primary = files.find(f => /^license-mit$/i.test(f))
    ?? files.find(f => /^license(\.txt)?$/i.test(f));
  if (!primary || !/\b(MIT|ISC|BSD-3-Clause)\b|Apache-2\.0/.test(pkg.license ?? '')) {
    throw new Error('review distribution terms for ' + key);
  }
  // ring: LICENSE-BoringSSL и LICENSE-other-bits — части условий поставки.
  const extra = files.filter(f =>
    /^(copyright|notice|license-unicode|license-boringssl|license-other-bits)$/i.test(f));
  const bodies = [primary, ...extra].map(f => readFileSync(join(dir, f), 'utf8').trim());
  sections.push([key, 'https://crates.io/crates/' + pkg.name + '/' + pkg.version,
    '', ...bodies].join('\n'));
}
if (selected.size || !sections.length) throw new Error('incomplete dependency metadata');
console.log('certscan | Third-party notices | ' + target + '\n');
console.log('Normal dependencies of the default binary. Where a choice is offered,');
console.log('the permissive option is used. Build-only and procedural macro crates are excluded.');
console.log('\n' + sections.sort().join('\n\n' + '='.repeat(72) + '\n\n'));
