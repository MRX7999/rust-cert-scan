// No npm dependencies. Only a pinned subset of the upstream file is run.
// Inputs are the fixed, public test certificates under tests/certs.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { cpus, release, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const { values: args } = parseArgs({ options: {
  source: { type: 'string' }, check: { type: 'boolean' }, fixtures: { type: 'boolean' },
  binary: { type: 'string' }, runs: { type: 'string', default: '21' }
}});
const runs = Number(args.runs);
assert(Number.isSafeInteger(runs) && runs >= 3 && runs <= 1000, 'Use --runs 3..1000');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const file = name => join(root, name);
const binary = args.binary ? resolve(args.binary) : file('target/release/certscan');
const script = readFileSync(args.source ?? 0);
const sha256 = data => createHash('sha256').update(data).digest('hex');
const upstream = {
  version: '3.2.5',
  commit: '4f17be931a9d60f3f987975aea8221f1a8eaf7aa',
  sha256: 'cf49497b6c43bd3b906a017a91ea87a8ca73d0f8682bf947f802f4df04acecb3'
};
assert.equal(sha256(script), upstream.sha256, 'Expected the exact testssl.sh v3.2.5 source (LF)');
const lines = script.toString('utf8').split('\n');
// Inclusive, one-based line ranges. Do not source the full application.
const functions = [
  [583, 585], [594, 594], [1242, 1259], [1261, 1278], [1280, 1285],
  [1288, 1292], [1294, 1311], [1313, 1361], [1363, 1379], [9084, 9103]
].map(([a, b]) => lines.slice(a - 1, b).join('\n')).join('\n');
const driver = functions + '\n' + readFileSync(file('tests/compat/driver.bash'), 'utf8');
const openssl = process.env.OPENSSL ?? 'openssl';
const opts = {
  cwd: root,
  env: { PATH: process.env.PATH, OPENSSL: openssl, LC_ALL: 'C', TZ: 'UTC' },
  encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe']
};
const inputs = ['leaf', 'expired', 'rsa'].map(s => 'tests/certs/' + s + '.pem');
const selected = 'cert_serialNumber,cert_fingerprintSHA1,cert_fingerprintSHA256';
const warmups = 3;
const work = mkdtempSync(join(tmpdir(), 'certscan-'));
let seq = 0;

function execute(which, format, count) {
  const files = inputs.slice(0, count);
  const dest = join(work, String(++seq) + '.json');
  const [program, argv] = which === 'upstream'
    ? ['/bin/bash', ['--noprofile', '--norc', '-c', driver, 'fixture', format, dest, ...files]]
    : [binary, [...files.flatMap(path => ['--cert', path]), '--only', selected,
        ...(count === 1 ? ['--host', 'api.example.test'] : []),
        '--ip', '192.0.2.27', '--port', '443', '--format', 'testssl-' + format, '-o', dest]];
  const start = process.hrtime.bigint();
  const stdout = execFileSync(program, argv, opts);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(stdout, '');
  return { ms, data: JSON.parse(readFileSync(dest, 'utf8')) };
}

function comparable(report, format, count) {
  if (format === 'flat') {
    assert.equal(report.length, count * 4 + 1);
    assert.equal(report.at(-1).id, 'scanTime');
    assert.match(report.at(-1).finding, /^[1-9][0-9]*$/);
    report.at(-1).finding = '<elapsed>';
  } else {
    assert.equal(report.scanResult.length, count);
    for (const field of ['Invocation', 'at', 'version', 'openssl', 'startTime']) {
      assert.equal(typeof report[field], 'string');
      assert(report[field].length > 0);
      if (field === 'startTime') assert.match(report[field], /^\d+$/);
      report[field] = '<metadata>';
    }
    assert(Number.isInteger(report.scanTime) && report.scanTime > 0);
    report.scanTime = 1;
  }
  return report;
}

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const rank = p => sorted[Math.ceil(p * sorted.length) - 1];
  return { p50_ms: rank(0.50), p95_ms: rank(0.95), min_ms: sorted[0], max_ms: sorted.at(-1), samples_ms: samples };
}

function measure(format, count) {
  const samples = { certscan: [], upstream: [] };
  // Alternate which implementation goes first within every pair. Each child
  // starts with a fresh output path. No build, download or validation is timed.
  const warm = args.check ? 0 : warmups;
  const repeats = args.check ? 1 : runs;
  for (let i = 0; i < warm + repeats; ++i) {
    const reports = {};
    const order = i % 2 ? ['certscan', 'upstream'] : ['upstream', 'certscan'];
    for (const which of order) {
      const { ms, data } = execute(which, format, count);
      reports[which] = comparable(data, format, count);
      if (i >= warm) samples[which].push(ms);
    }
    assert.deepStrictEqual(reports.certscan, reports.upstream, 'different report contents');
    if (count === 1) {
      const golden = JSON.parse(readFileSync(file('tests/compat/golden/' + format + '.json'), 'utf8'));
      assert.deepStrictEqual(reports.upstream, comparable(golden, format, count));
    }
  }
  const certscan = stats(samples.certscan);
  const reference = stats(samples.upstream);
  return { format, files: count, certscan, reference, p50_ratio: reference.p50_ms / certscan.p50_ms };
}

try {
  if (args.fixtures) {
    const golden = {};
    for (const format of ['flat', 'pretty']) golden[format] = execute('upstream', format, 1).data;
    console.log(JSON.stringify(golden, null, 2));
  } else {
    const version = (prog, argv) => execFileSync(prog, argv, opts).trim().split('\n')[0];
    const result = {
      date_utc: new Date().toISOString().slice(0, 10),
      scope: 'Offline serial, SHA-1, SHA-256 and JSON file; process creation included. No network or TLS session.',
      platform: { cpu: cpus()[0].model, os: process.platform, arch: process.arch, kernel: release(),
        node: process.version, bash: version('/bin/bash', ['--version']),
        openssl: version(openssl, ['version']), rustc: version('rustc', ['--version']) },
      upstream, certscan: version(binary, ['--version']), binary_sha256: sha256(readFileSync(binary)),
      fields: selected.split(','),
      inputs: inputs.map(path => ({ path, sha256: sha256(readFileSync(file(path))) })),
      runs, warmups, cases: []
    };
    for (const count of [1, 3]) {
      for (const format of ['flat', 'pretty']) result.cases.push(measure(format, count));
    }
    console.log(args.check ? 'All four offline comparisons passed.' : JSON.stringify(result, null, 2));
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
