// Runs certscan and the real testssl.sh 3.2.5 against the same local TLS servers.
// No npm dependencies. Servers listen on 127.0.0.1 only; keys live in a temp directory.
//   node benches/analyzer/compare.mjs --source /path/to/testssl.sh --binary ./certscan --runs 3 --out result.json
// --source must sit in a complete testssl.sh 3.2.5 checkout: the script reads its etc/ directory.
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import os from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

const SOURCE_SHA256 = "cf49497b6c43bd3b906a017a91ea87a8ca73d0f8682bf947f802f4df04acecb3";
const { values: arg } = parseArgs({ options: {
  source: { type: "string" }, binary: { type: "string", default: "target/release/certscan" },
  openssl: { type: "string", default: process.env.OPENSSL ?? "openssl" }, runs: { type: "string", default: "3" },
  stand: { type: "string" }, out: { type: "string" }, timeout: { type: "string", default: "900" },
} });
if (!arg.source) throw new Error("--source /path/to/testssl.sh is required");
const runs = Number(arg.runs);
if (!Number.isInteger(runs) || runs < 1) throw new Error("--runs must be a positive integer");
const sha = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
const source = realpathSync(arg.source), binary = realpathSync(arg.binary);
if (sha(source) !== SOURCE_SHA256) throw new Error("--source is not the pinned testssl.sh 3.2.5");
const openssl = execFileSync("/bin/sh", ["-c", 'command -v "$1"', "sh", arg.openssl], { encoding: "utf8" }).trim();

const tmp = mkdtempSync(join(os.tmpdir(), "certscan-analyzer-"));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));
const file = (name) => join(tmp, name);
const ssl = (...a) => execFileSync(openssl, a, { cwd: tmp, stdio: ["ignore", "ignore", "pipe"] });
const san = "subjectAltName=DNS:localhost,IP:127.0.0.1";
const EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], RSA = ["-newkey", "rsa:2048"];
ssl("req", "-x509", ...EC, "-noenc", "-keyout", "ca.key", "-out", "ca.pem", "-days", "365", "-subj", "/O=Local test/CN=Local test CA");
for (const [name, key] of [["ec", EC], ["rsa", RSA]]) {
  ssl("req", "-x509", ...key, "-noenc", "-keyout", `${name}.key`, "-out", `${name}.pem`, "-days", "90", "-subj", "/CN=localhost",
    "-CA", "ca.pem", "-CAkey", "ca.key", "-addext", san, "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth");
}
ssl("req", "-x509", ...RSA, "-noenc", "-keyout", "self.key", "-out", "self.pem", "-days", "90", "-subj", "/CN=localhost", "-addext", san);

const hsts = { "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "X-Content-Type-Options": "nosniff" };
const stands = [
  { name: "modern", about: "TLS 1.2 and 1.3, ECDSA P-256, AEAD only, HSTS, trusted local CA", cert: "ec", ca: true, headers: hsts,
    tls: { minVersion: "TLSv1.2", maxVersion: "TLSv1.3", ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256", honorCipherOrder: true } },
  { name: "tls13-only", about: "TLS 1.3 only, RSA 2048, trusted local CA", cert: "rsa", ca: true, headers: hsts,
    tls: { minVersion: "TLSv1.3", maxVersion: "TLSv1.3" } },
  { name: "legacy", about: "TLS 1.0 to 1.3, RSA 2048, CBC and static RSA, self-signed, no HSTS", cert: "self", ca: false, headers: {},
    tls: { minVersion: "TLSv1", maxVersion: "TLSv1.3", ciphers: "ALL:!aNULL:!eNULL:@SECLEVEL=0", honorCipherOrder: false, dhparam: "auto" } },
].filter((s) => !arg.stand || s.name === arg.stand);

const listen = (s) => new Promise((resolve, reject) => {
  const server = https.createServer({ key: readFileSync(file(`${s.cert}.key`)), cert: readFileSync(file(`${s.cert}.pem`)), ...s.tls },
    (_, res) => { res.writeHead(200, { "Content-Type": "text/plain", Server: "stand", ...s.headers }); res.end("ok\n"); });
  server.accepted = 0;
  server.on("connection", () => { server.accepted++; });
  server.on("tlsClientError", () => {});
  server.on("clientError", (_, socket) => socket.destroy());
  server.on("error", reject);
  server.listen(0, "127.0.0.1", () => resolve(server));
});

function run(tool, stand, port, n) {
  const json = file(`${stand.name}-${tool}-${n}.json`);
  const common = ["--warnings", "batch", "--color", "0", "--nodns", "none", "--ip", "127.0.0.1", ...(stand.ca ? ["--add-ca", file("ca.pem")] : []), "--jsonfile", json];
  const [cmd, args] = tool === "certscan" ? [binary, [...common, `localhost:${port}`]]
    : ["/bin/bash", [source, "--openssl", openssl, ...common, `localhost:${port}`]];
  return new Promise((resolve, reject) => {
    const start = process.hrtime.bigint();
    const child = spawn(cmd, args, { cwd: tmp, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, TERM: "dumb", COLUMNS: "120" } });
    let text = "", err = "";
    child.stdout.on("data", (d) => { text += d; });
    child.stderr.on("data", (d) => { err += d; });
    const timer = setTimeout(() => child.kill("SIGKILL"), Number(arg.timeout) * 1000);
    child.on("error", reject);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const seconds = Number(process.hrtime.bigint() - start) / 1e9;
      let findings;
      try { findings = JSON.parse(readFileSync(json, "utf8")); } catch (e) { return reject(new Error(`${tool} ${stand.name}: exit ${code} ${signal}, unreadable JSON: ${e.message}\n${err}`)); }
      if (signal || findings.some((f) => f.id === "scanProblem" || /connect problem/i.test(f.finding))) return reject(new Error(`${tool} ${stand.name}: incomplete scan, exit ${code} ${signal}\n${err}`));
      resolve({ seconds, code, findings, text, stderr: err.trim() });
    });
  });
}

// Repeated ids are paired in order of appearance.
function index(findings) {
  const seen = new Map(), out = new Map();
  for (const f of findings) {
    if (f.id === "scanTime") continue;
    const k = (seen.get(f.id) ?? 0) + 1;
    seen.set(f.id, k);
    out.set(k === 1 ? f.id : `${f.id}#${k}`, f);
  }
  return out;
}
function compare(reference, ours) {
  const a = index(reference), b = index(ours), r = { same: [], text_differs: [], severity_differs: [], only_testssl: [], only_certscan: [] };
  for (const [id, f] of a) {
    const g = b.get(id);
    if (!g) r.only_testssl.push({ id, severity: f.severity, finding: f.finding });
    else if (f.severity !== g.severity) r.severity_differs.push({ id, testssl: [f.severity, f.finding], certscan: [g.severity, g.finding] });
    else if (f.finding !== g.finding) r.text_differs.push({ id, severity: f.severity, testssl: f.finding, certscan: g.finding });
    else r.same.push(id);
  }
  for (const [id, g] of b) if (!a.has(id)) r.only_certscan.push({ id, severity: g.severity, finding: g.finding });
  return r;
}
const median = (v) => { const s = [...v].sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const round = (v) => Number(v.toFixed(3));

const result = {
  measured_at: new Date().toISOString(),
  environment: { cpu: os.cpus()[0].model, cores: os.cpus().length, arch: os.arch(), os: `${os.type()} ${os.release()}`, node: process.version, stand_openssl: process.versions.openssl,
    bash: execFileSync("/bin/bash", ["-c", "echo $BASH_VERSION"], { encoding: "utf8" }).trim(), testssl_openssl: execFileSync(openssl, ["version"], { encoding: "utf8" }).trim() },
  certscan: { version: execFileSync(binary, ["--version"], { encoding: "utf8" }).trim(), sha256: sha(binary) },
  testssl: { version: "3.2.5", sha256: SOURCE_SHA256 },
  runs, stands: [],
};
for (const stand of stands) {
  const server = await listen(stand), port = server.address().port, got = { certscan: [], testssl: [] };
  for (let i = 0; i < runs; i++) for (const tool of i % 2 ? ["testssl", "certscan"] : ["certscan", "testssl"]) {
    const before = server.accepted, r = await run(tool, stand, port, i);
    r.connections = server.accepted - before;
    r.load = os.loadavg()[0];
    got[tool].push(r);
    console.error(`${stand.name} ${tool} run ${i + 1}: ${r.seconds.toFixed(2)} s, ${r.findings.length} findings, ${r.connections} connections, exit ${r.code}`);
  }
  server.closeAllConnections();
  server.close();
  const clean = (list) => list.map(({ id, severity, finding }) => ({ id, severity, finding: finding.replaceAll(tmp, "<tmp>") }));
  const time = (list) => ({ median_s: round(median(list.map((r) => r.seconds))), samples_s: list.map((r) => round(r.seconds)), exit_codes: list.map((r) => r.code), findings: list.map((r) => r.findings.length), connections: list.map((r) => r.connections), load_1m: list.map((r) => round(r.load)) });
  const comparisons = got.testssl.map((r, i) => compare(clean(r.findings), clean(got.certscan[i].findings)));
  const last = comparisons.at(-1);
  result.stands.push({ name: stand.name, about: stand.about, certscan: time(got.certscan), testssl: time(got.testssl),
    counts_per_run: comparisons.map((c) => Object.fromEntries(Object.entries(c).map(([k, v]) => [k, v.length]))),
    comparison: last, findings: { testssl: clean(got.testssl.at(-1).findings), certscan: clean(got.certscan.at(-1).findings) } });
}
const text = `${JSON.stringify(result, null, 1)}\n`;
if (arg.out) writeFileSync(arg.out, text); else process.stdout.write(text);
