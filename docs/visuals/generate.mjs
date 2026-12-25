// Рисует SVG для README. Зависимостей нет.
//   node docs/visuals/generate.mjs           записать файлы
//   node docs/visuals/generate.mjs --check   проверить, что они актуальны
// Время берётся из сырых замеров benches/, остальные данные перечислены ниже.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const bench = JSON.parse(readFileSync(
  join(here, "../../benches/certificate/results/2026-12-22-darwin-arm64.json"), "utf8"));

// Прогон анализатора и настоящего testssl.sh на локальных серверах.
const live = JSON.parse(readFileSync(
  join(here, "../../benches/analyzer/results/2026-12-25-darwin-arm64.json"), "utf8"));

// Размеры архивов релиза v0.2.0, байты (GitHub Releases API).
const archives = [
  ["macOS · Apple Silicon", 1111446], ["Windows · x86-64", 1133847],
  ["Linux · arm64 glibc", 1204573], ["macOS · Intel", 1225908],
  ["Linux · x86-64 glibc", 1284003], ["Linux · x86-64 musl", 1350631],
];

// Строки терминала: находки certscan на стенде modern из того же прогона.
const shown = ["TLS1_2", "TLS1_3", "FS_KEMs", "HSTS_time", "LUCKY13", "overall_grade"].map((id) => {
  const f = live.stands.find((s) => s.name === "modern").findings.certscan.find((x) => x.id === id);
  if (!f) throw new Error(`no finding ${id}`);
  return [f.severity, id, f.finding];
});

const C = {
  bg: "#0f1014", card: "#17181d", line: "#2b2d36", text: "#f2f4f8", mute: "#a9afbd", dim: "#7f8696",
  orange: "#ff9f43", teal: "#4fd1c5", pink: "#f472b6", yellow: "#facc15", green: "#4ade80", blue: "#8ab4ff", red: "#f87171",
};
const SANS = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif";
const MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const n = (v) => Number(v.toFixed(2));
const T = (x, y, s, { size = 16, fill = C.mute, weight = 400, anchor = "start", mono = false } = {}) =>
  `<text x="${n(x)}" y="${n(y)}" font-size="${size}" fill="${fill}" font-weight="${weight}" text-anchor="${anchor}"${mono ? ` font-family="${MONO}"` : ""} xml:space="preserve">${esc(s)}</text>`;
const R = (x, y, w, h, fill, rx = 0, extra = "") =>
  `<rect x="${n(x)}" y="${n(y)}" width="${n(w)}" height="${n(h)}" rx="${rx}" fill="${fill}" ${extra}/>`;
const L = (x1, y1, x2, y2, stroke, w = 1, extra = "") =>
  `<path d="M${n(x1)} ${n(y1)}L${n(x2)} ${n(y2)}" stroke="${stroke}" stroke-width="${w}" fill="none" ${extra}/>`;
const arrow = (x1, x2, y, color = C.dim) =>
  L(x1, y, x2 - 7, y, color, 2) + `<path d="M${x2 - 9} ${y - 5}L${x2} ${y}L${x2 - 9} ${y + 5}Z" fill="${color}"/>`;
const svg = (w, h, title, body, defs = "") =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" font-family="${SANS}">\n<title>${esc(title)}</title>\n${defs}${R(0, 0, w, h, defs ? "url(#bg)" : C.bg, 18)}\n${body.join("\n")}\n</svg>\n`;
const card = (x, y, w, h, color, title, lines) => [
  R(x, y, w, h, C.card, 12, `stroke="${color}" stroke-width="2"`), R(x + 16, y + 15, 34, 4, color, 2),
  T(x + 16, y + 47, title, { size: 19, weight: 700, fill: C.text }),
  ...lines.map((s, i) => T(x + 16, y + 77 + i * 25, s, { size: 15 })),
].join("\n");

function banner() {
  const defs = `<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0d1020"/><stop offset="1" stop-color="#0c2027"/></linearGradient></defs>\n`;
  const b = [];
  for (let x = 40; x < 1200; x += 40) b.push(L(x, 0, x, 380, "#ffffff", 1, 'opacity="0.025"'));
  for (let y = 40; y < 380; y += 40) b.push(L(0, y, 1200, y, "#ffffff", 1, 'opacity="0.025"'));
  b.push(R(56, 58, 38, 4, C.teal, 2), T(56, 96, "CERTSCAN", { size: 19, fill: C.mute, weight: 600 }));
  b.push(T(54, 168, "Host in.", { size: 58, weight: 800, fill: C.text }));
  b.push(T(54, 234, "Report out.", { size: 58, weight: 800, fill: C.teal }));
  b.push(T(56, 282, "testssl.sh 3.2.5 layout. No exploit probes.", { size: 21 }));
  b.push(T(56, 326, "Certificate reports stay behind --active", { size: 18, fill: C.mute }));
  const inputs = [["example.com", C.orange], ["192.0.2.1:8443", C.pink], ["leaf.pem", C.blue]];
  inputs.forEach(([s, c], i) => {
    const y = 82 + i * 80;
    b.push(`<path d="M786 ${y + 26}C820 ${y + 26} 820 188 856 188" stroke="${c}" stroke-width="2" fill="none"/>`);
    b.push(R(606, y, 180, 52, C.card, 12, `stroke="${c}" stroke-width="2"`), T(696, y + 32, s, { size: 17, fill: C.text, anchor: "middle", mono: true }));
  });
  b.push(`<path d="M916 108L978 130V190C978 232 950 258 916 272C882 258 854 232 854 190V130Z" fill="#12333a" stroke="${C.teal}" stroke-width="3"/>`);
  b.push(T(916, 204, "{ }", { size: 44, weight: 700, fill: C.text, anchor: "middle", mono: true }));
  b.push(arrow(982, 1022, 188, C.teal), R(1022, 108, 130, 160, C.card, 12, `stroke="${C.teal}" stroke-width="2"`));
  b.push(T(1087, 142, "report.json", { size: 15, fill: C.text, anchor: "middle", mono: true }));
  [[C.green, 74], [C.green, 58], [C.yellow, 80], [C.green, 48]].forEach(([c, w], i) =>
    b.push(`<circle cx="1044" cy="${168 + i * 23}" r="4" fill="${c}"/>`, R(1056, 165 + i * 23, w, 6, "#3a3d49", 3)));
  return svg(1200, 380, "certscan: a host in, a testssl.sh-layout report out", b, defs);
}

function workflow() {
  const steps = [
    [C.orange, "1  URI", ["name, IP, URL", "host:port", "--file list"]],
    [C.pink, "2  Resolve", ["system DNS", "--ip or all", "getent reverse"]],
    [C.yellow, "3  Probe", ["protocols", "ciphers, FS", "headers"]],
    [C.teal, "4  Assess", ["14 vuln checks", "clients, GREASE", "rating"]],
    [C.green, "5  Write", ["JSON, CSV", "HTML, log", "UTC banner"]],
  ];
  const b = steps.map(([c, t, l], i) => card(20 + i * 236, 20, 208, 148, c, t, l));
  for (let i = 0; i < 4; i++) b.push(arrow(231 + i * 236, 253 + i * 236, 94));
  b.push(T(600, 214, "--cert and --active never enter this path", { size: 16, fill: C.teal, anchor: "middle" }));
  return svg(1200, 246, "Analyzer path: URI, resolve, probe, assess, write", b);
}

function term() {
  const b = [R(1, 1, 998, 338, "#101218", 16, `stroke="${C.line}" stroke-width="2"`)];
  [C.red, C.yellow, C.green].forEach((c, i) => b.push(`<circle cx="${28 + i * 22}" cy="27" r="6.5" fill="${c}"/>`));
  b.push(T(500, 33, "selected findings, recorded run on a local test server", { size: 15, fill: C.dim, anchor: "middle" }), L(1, 52, 999, 52, C.line));
  b.push(T(28, 90, "$", { size: 17, fill: C.teal, mono: true }), T(50, 90, "certscan --jsonfile report.json localhost:PORT", { size: 17, fill: C.text, mono: true }));
  shown.forEach(([sev, id, text], i) => {
    const y = 130 + i * 33, c = sev === "OK" ? C.green : sev === "INFO" ? C.blue : C.yellow;
    b.push(R(28, y - 18, 58, 25, c, 6, 'opacity="0.16"'), T(57, y, sev, { size: 14, fill: c, weight: 700, anchor: "middle", mono: true }));
    b.push(T(106, y, id, { size: 16, mono: true }), T(300, y, text.length > 68 ? `${text.slice(0, 67)}…` : text, { size: 16, fill: C.text, mono: true }));
  });
  return svg(1000, 340, "Selected certscan findings from the recorded run against a local TLS server", b);
}

const secs = (v) => v < 10 ? `${v.toFixed(2)} s` : `${v.toFixed(0)} s`;

function analyzerSpeed() {
  const x0 = 170, lo = Math.log10(0.01), hi = Math.log10(1000), scale = (v) => x0 + (Math.log10(v) - lo) / (hi - lo) * 760, b = [];
  b.push(T(28, 42, "Full scan of a local TLS server: lower is better", { size: 22, weight: 700, fill: C.text }));
  b.push(R(28, 62, 16, 12, C.teal, 3), T(52, 74, "certscan", { size: 15 }), R(148, 62, 16, 12, C.orange, 3), T(172, 74, "testssl.sh 3.2.5", { size: 15 }));
  b.push(`<circle cx="322" cy="68" r="4" fill="${C.text}"/>`, T(334, 74, "one run", { size: 15 }));
  for (const v of [0.01, 0.1, 1, 10, 100, 1000]) b.push(L(scale(v), 94, scale(v), 332, C.line), T(scale(v), 356, `${v} s`, { size: 14, fill: C.dim, anchor: "middle" }));
  live.stands.forEach((s, i) => {
    const y = 106 + i * 78;
    b.push(T(x0 - 14, y + 31, s.name, { size: 16, anchor: "end", fill: C.text }));
    [[s.certscan, C.teal, 0], [s.testssl, C.orange, 28]].forEach(([t, c, dy]) => {
      b.push(R(x0, y + dy, scale(t.median_s) - x0, 23, c, 2));
      t.samples_s.forEach((v) => b.push(`<circle cx="${n(scale(v))}" cy="${y + dy + 11.5}" r="4" fill="${C.text}" stroke="${C.bg}"/>`));
      b.push(T(scale(Math.max(...t.samples_s)) + 12, y + dy + 17, secs(t.median_s), { size: 15, fill: c, weight: 700 }));
    });
  });
  b.push(T(550, 384, `Median of ${live.runs} runs, logarithmic scale · Apple M3 Pro, busy machine · loopback, no network delay`, { size: 15, fill: C.dim, anchor: "middle" }));
  return svg(1000, 404, "Full scan time, certscan against testssl.sh 3.2.5, on three local servers", b);
}

function analyzerMatch() {
  const x0 = 170, b = [T(28, 42, "Same server, finding by finding", { size: 22, weight: 700, fill: C.text })];
  const keys = [["same", "identical", C.teal], ["text_differs", "text differs", C.yellow], ["severity_differs", "severity differs", C.pink], ["only_testssl", "only testssl.sh", C.red], ["only_certscan", "only certscan", C.blue]];
  let lx = 28;
  keys.forEach(([, name, c]) => { b.push(R(lx, 62, 16, 12, c, 3), T(lx + 24, 74, name, { size: 15 })); lx += 52 + name.length * 8; });
  const max = Math.max(...live.stands.map((s) => keys.reduce((t, [k]) => t + s.comparison[k].length, 0)));
  live.stands.forEach((s, i) => {
    const y = 104 + i * 66;
    let x = x0;
    b.push(T(x0 - 14, y + 24, s.name, { size: 16, anchor: "end", fill: C.text }));
    keys.forEach(([k, , c]) => {
      const count = s.comparison[k].length, w = count / max * 790;
      if (!count) return;
      b.push(R(x, y, Math.max(w - 1.5, 2), 36, c, 2));
      if (w > 14) b.push(T(x + w / 2 - 0.75, y + 24, count, { size: 15, weight: 700, fill: "#101218", anchor: "middle" }));
      x += w;
    });
  });
  b.push(T(500, 314, "Number of findings in flat JSON, scanTime excluded · severity differed in " + live.stands.reduce((t, s) => t + s.comparison.severity_differs.length, 0), { size: 15, fill: C.dim, anchor: "middle" }));
  return svg(1000, 334, "Findings compared between certscan and testssl.sh 3.2.5 on three local servers", b);
}

const label = (c) => `${c.files} ${c.files === 1 ? "file" : "files"} · ${c.format === "flat" ? "flat" : "grouped"}`;

function speed() {
  const x0 = 190, max = 500, scale = (v) => x0 + (v / max) * 760, b = [];
  b.push(T(28, 42, "Local report time: lower is better", { size: 22, weight: 700, fill: C.text }));
  b.push(R(28, 62, 16, 12, C.teal, 3), T(52, 74, "certscan", { size: 15 }), R(148, 62, 16, 12, C.orange, 3), T(172, 74, "testssl.sh functions + OpenSSL", { size: 15 }));
  b.push(L(470, 68, 494, 68, C.text, 2), L(494, 62, 494, 74, C.text, 2), T(504, 74, "whisker = p95", { size: 15 }));
  for (let v = 0; v <= max; v += 100) b.push(L(scale(v), 94, scale(v), 398, C.line), T(scale(v), 422, v, { size: 14, fill: C.dim, anchor: "middle" }));
  bench.cases.forEach((c, i) => {
    const y = 106 + i * 74, r = c.certscan, o = c.reference;
    b.push(T(x0 - 14, y + 30, label(c), { size: 16, anchor: "end", fill: C.text }));
    b.push(R(x0, y, scale(r.p50_ms) - x0, 22, C.teal, 2), T(scale(r.p50_ms) + 10, y + 17, `${r.p50_ms.toFixed(2)} ms`, { size: 15, fill: C.teal, weight: 700 }));
    b.push(T(scale(r.p50_ms) + 100, y + 17, `${(o.p50_ms / r.p50_ms).toFixed(1)}× faster`, { size: 15, fill: C.text, weight: 700 }));
    b.push(R(x0, y + 27, scale(o.p50_ms) - x0, 22, C.orange, 2), L(scale(o.p50_ms), y + 38, scale(o.p95_ms), y + 38, C.text, 2), L(scale(o.p95_ms), y + 32, scale(o.p95_ms), y + 44, C.text, 2));
    b.push(T(scale(o.p95_ms) + 10, y + 44, `${o.p50_ms.toFixed(2)} ms`, { size: 15, fill: C.orange, weight: 700 }));
  });
  b.push(T(570, 448, "Median of 21 process launches, ms · Apple M3 Pro · no network or TLS", { size: 15, fill: C.dim, anchor: "middle" }));
  return svg(1000, 468, "Median local report time, certscan against testssl.sh functions with OpenSSL", b);
}

function spread() {
  const x0 = 190, lo = Math.log10(2), hi = Math.log10(1000), scale = (v) => x0 + (Math.log10(v) - lo) / (hi - lo) * 770, b = [];
  b.push(T(28, 42, "Every measured launch, not just the median", { size: 22, weight: 700, fill: C.text }));
  b.push(`<circle cx="36" cy="68" r="5" fill="${C.teal}"/>`, T(52, 74, "certscan", { size: 15 }), `<circle cx="156" cy="68" r="5" fill="${C.orange}"/>`, T(172, 74, "testssl.sh functions + OpenSSL", { size: 15 }));
  for (const v of [2, 5, 10, 20, 50, 100, 200, 500, 1000]) b.push(L(scale(v), 94, scale(v), 334, C.line), T(scale(v), 358, v, { size: 14, fill: C.dim, anchor: "middle" }));
  let shown = 0;
  bench.cases.forEach((c, i) => {
    const y = 124 + i * 60;
    b.push(T(x0 - 14, y + 5, label(c), { size: 16, anchor: "end", fill: C.text }));
    for (const [k, color] of [["certscan", C.teal], ["reference", C.orange]]) c[k].samples_ms.forEach((v, j) => {
      shown++;
      b.push(`<circle cx="${n(scale(v))}" cy="${y + ((j * 8) % 21) - 10}" r="4.5" fill="${color}" opacity="0.65"/>`);
    });
  });
  b.push(T(575, 384, `${shown} launches · milliseconds, logarithmic scale · vertical offset only separates dots`, { size: 15, fill: C.dim, anchor: "middle" }));
  return svg(1000, 404, "All measured launches on a logarithmic time scale", b);
}

function expiry() {
  const x0 = 250, scale = (d) => x0 + d * 8, b = [T(28, 42, "Days left → severity", { size: 22, weight: 700, fill: C.text })];
  const rows = [["Leaf certificate", 30, 60], ["Leaf · Let's Encrypt", 15, 30], ["Other chain certs", 20, 40]];
  rows.forEach(([name, high, warn], i) => {
    const y = 78 + i * 58;
    b.push(T(28, y + 25, name, { size: 16, fill: C.text }));
    [[-6, 0, C.red, ""], [0, high, C.orange, "HIGH"], [high, warn, C.yellow, "MEDIUM"], [warn, 85, C.green, "OK"]].forEach(([a, z, c, s]) => {
      b.push(R(scale(a) + 1, y, (z - a) * 8 - 2, 38, c, 4));
      if (s) b.push(T(scale((a + z) / 2), y + 25, s, { size: 15, fill: "#101218", weight: 700, anchor: "middle" }));
    });
  });
  for (const d of [0, 15, 20, 30, 40, 60]) b.push(L(scale(d), 250, scale(d), 257, C.dim), T(scale(d), 276, d, { size: 14, anchor: "middle" }));
  b.push(R(560, 27, 14, 14, C.red, 3), T(582, 40, "expired = CRITICAL", { size: 15 }));
  b.push(T(x0 + 340, 304, "Days until notAfter", { size: 15, fill: C.dim, anchor: "middle" }));
  return svg(1000, 324, "Certificate expiry thresholds and severities", b);
}

function sizes() {
  const x0 = 250, scale = (v) => x0 + v / 1.5e6 * 640, b = [T(28, 42, "Download size, v0.2.0", { size: 22, weight: 700, fill: C.text })];
  archives.forEach(([name, bytes], i) => {
    const y = 66 + i * 38, c = [C.blue, C.teal, C.orange][name.startsWith("macOS") ? 0 : name.startsWith("Windows") ? 1 : 2];
    b.push(T(x0 - 14, y + 19, name, { size: 16, fill: C.text, anchor: "end" }), R(x0, y, scale(bytes) - x0, 26, c, 4));
    b.push(T(scale(bytes) + 10, y + 19, `${(bytes / 1e6).toFixed(2)} MB`, { size: 15, weight: 700, fill: C.text }));
  });
  return svg(1000, 312, "Release archive size by platform", b);
}

function architecture() {
  const b = [
    card(20, 108, 250, 150, C.orange, "cli", ["host without --active", "--active keeps today", "--cert stays local"]),
    card(370, 20, 270, 150, C.teal, "parity", ["testssl.sh sections", "builtin TLS", "no exploit probes"]),
    card(370, 206, 270, 150, C.yellow, "engine", ["certificate report", "native JSON, NDJSON", "--fail-on, --preset"]),
    card(760, 20, 400, 150, C.green, "files", ["flat and pretty JSON", "CSV, HTML, log"]),
    card(760, 206, 400, 150, C.pink, "output", ["schema 1.0", "flat certificate JSON", "NDJSON"]),
    `<path d="M270 150C320 150 320 95 361 95" stroke="${C.teal}" stroke-width="2" fill="none"/>`, `<path d="M361 90L370 95L361 100Z" fill="${C.teal}"/>`,
    `<path d="M270 216C320 216 320 281 361 281" stroke="${C.yellow}" stroke-width="2" fill="none"/>`, `<path d="M361 276L370 281L361 286Z" fill="${C.yellow}"/>`,
    arrow(640, 760, 95, C.green),
    arrow(640, 760, 281, C.pink),
  ];
  return svg(1200, 386, "Two paths: the analyzer, or the certificate report behind --active", b);
}

function coverage() {
  const rows = [
    ["protocols, ciphers, preferences", "included", C.green],
    ["forward secrecy, server defaults", "included", C.green],
    ["HTTP headers", "included", C.green],
    ["vulnerabilities", "14 checks, probes not sent", C.yellow],
    ["cipher tests, clients, GREASE", "included", C.green],
    ["rating", "included; some caps differ", C.yellow],
    ["Heartbleed, CCS, Ticketbleed, ROBOT", "not sent", C.red],
  ];
  const b = [T(28, 42, "What the analyzer writes", { size: 22, weight: 700, fill: C.text })];
  b.push(T(28, 68, "Same section names as testssl.sh 3.2.5. Not a byte-identical scan.", { size: 15 }));
  rows.forEach(([name, status, color], i) => {
    const y = 88 + i * 42;
    b.push(R(28, y, 944, 34, C.card, 8));
    b.push(R(28, y, 8, 34, color, 3));
    b.push(T(52, y + 23, name, { size: 16, fill: C.text }));
    b.push(T(952, y + 23, status, { size: 15, fill: color, weight: 700, anchor: "end" }));
  });
  return svg(1000, 400, "Analyzer coverage against testssl.sh 3.2.5 sections. Four exploit probes are not sent.", b);
}

const files = { banner, workflow, terminal: term, speed, spread, expiry, sizes, architecture, coverage,
  "analyzer-speed": analyzerSpeed, "analyzer-match": analyzerMatch };
let stale = 0;
for (const [name, draw] of Object.entries(files)) {
  const path = join(here, `${name}.svg`), next = draw();
  if (process.argv.includes("--check")) {
    let old = "";
    try { old = readFileSync(path, "utf8"); } catch { /* файла ещё нет */ }
    if (old !== next) { stale++; console.error(`stale: ${name}.svg`); }
  } else writeFileSync(path, next);
}
process.exitCode = stale ? 1 : 0;
