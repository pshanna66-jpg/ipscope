"use strict";
// tests/test_single_view.py 가 node 로 실행한다. static/app.js 를 가짜 DOM·가짜 서버 응답 위에서 돌려
// 단일 조회 화면의 시각 표기와 사설·예약 대역 화면 정리를 확인한다. 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, document, byId } = require("./fake_dom");
const { withVerdict, compute: serverVerdict } = require("./fake_verdict");

const SOURCES = ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"];
const HOSTILE = '<img src=x onerror="alert(1)">';
const HOUR = 3600 * 1000;
const CACHED_AT = new Date(Date.now() - 3 * HOUR - 20 * 1000).toISOString(); // 3시간 전에 받아 둔 결과
const FRESH_AT = new Date().toISOString();
const requests = [];
let enabled = SOURCES;

const PUBLIC = {
  internetdb: { ok: true, cached: true, fetched_at: CACHED_AT, data: { found: true, ports: [53, 443], vulns: [], cpes: [], hostnames: ["dns.google"], tags: [] } },
  rdap: { ok: true, cached: false, fetched_at: FRESH_AT, data: { found: true, cidr: "8.8.8.0/24", cidrs: ["8.8.8.0/24"], org: `Google ${HOSTILE}`, country: "US" } },
  ipapi: { ok: false, error: "HTTP 503" },
  dnsbl: { ok: true, cached: false, fetched_at: FRESH_AT, data: [{ list: "bl.example", status: "clean", codes: [] }] },
  virustotal: { ok: true, cached: true, fetched_at: CACHED_AT, data: { found: true, analyzed: true, malicious: 0, suspicious: 0, harmless: 60, undetected: 32, engines: 92, reputation: 0, related_domains: null, related_files: null, tags: [] } },
};

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  requests.push(`${init.method} ${url}`);
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (url === "/api/recent") return reply(200, { ok: true, enabled: true, limit: 15, items: [] });
  if (url === "/api/config") {
    return reply(200, { ok: true, sources: enabled, deeplinks: [], pivot_links: {}, scan_scopes: [{ name: "common", label: "Common", ports: 30 }], batch: { max_ips: 50, passive_only: true } });
  }
  const classOf = (ip) => (ip.startsWith("192.168.") ? "private" : ip.startsWith("127.") ? "reserved" : "public");
  if (url === "/api/classify") return reply(200, { ok: true, ip: body.ip, ip_class: classOf(body.ip) });
  if (url === "/api/scan") return reply(202, { ok: true, job_id: "job1", total: 30 });
  if (url === "/api/scan/job1") {
    return reply(200, {
      ok: true, status: "done", scope: "common", progress: { done: 30, total: 30 }, started_at: FRESH_AT, finished_at: FRESH_AT, indicators: [],
      ports: [{ port: 22, service: "ssh", banner: `SSH-2.0-OpenSSH ${HOSTILE}`, latency_ms: 3.2, ssh: { key_type: "ssh-ed25519", fingerprint_md5: "aa:bb:cc", fingerprint_sha256: "SHA256:abc" } }],
    });
  }
  const name = decodeURIComponent(url.split("/").pop());
  const ipClass = classOf(body.ip);
  if (ipClass !== "public") return reply(200, { ok: false, skipped: ipClass === "private" ? "private_ip" : "reserved_ip", ip: body.ip, ip_class: ipClass });
  return reply(200, Object.assign({ ip: body.ip, ip_class: "public" }, PUBLIC[name]));
}

const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController,
  fetch: withVerdict(fakeFetch, { enabled: () => enabled, classOf: (ip) => (ip.startsWith("192.168.") ? "private" : ip.startsWith("127.") ? "reserved" : "public"), log: (line) => requests.push(line) }),
  Blob: class {},
  URL: { createObjectURL: () => "blob:fake", revokeObjectURL() {} },
  navigator: {},
  addEventListener() {},
});
context.window = context;
for (const file of ["retry.js", "app.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", file), "utf-8"), context, { filename: file });
}
const evaluate = (code) => vm.runInContext(code, context);
const settle = async (ms) => {
  if (ms) await new Promise((resolve) => setTimeout(resolve, ms));
  for (let i = 0; i < 30; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// ── 화면 읽기 ──
const CARDS = ["card-ports", "card-pivot", "card-cve", "card-reputation", "card-dnsbl", "card-rdap"];
const cardBody = (id) => byId(id).querySelector(".card-body");
const walk = (node, visit) => {
  visit(node);
  for (const child of node.children || []) walk(child, visit);
};
const find = (root, test) => {
  const found = [];
  walk(root, (node) => test(node) && found.push(node));
  return found;
};
const summary = () => {
  const body = cardBody("card-summary");
  const dl = body.children.find((node) => node.tagName === "DL");
  const list = body.children.find((node) => node.tagName === "UL");
  return {
    labels: dl ? dl.children.filter((node) => node.tagName === "DT").map((node) => node.textContent) : [],
    values: dl ? dl.children.filter((node) => node.tagName === "DD").map((node) => node.textContent) : [],
    status: list.children.map((li) => li.children.map((span) => span.textContent)),
    statusTitles: list.children.map((li) => li.getAttribute("title")),
    badges: body.children.find((node) => node.className === "badge-row").children.map((badge) => badge.textContent),
  };
};
const screen = () => ({
  visible: CARDS.filter((id) => !byId(id).hidden),
  hidden: CARDS.filter((id) => byId(id).hidden),
  notice: byId("notice").hidden ? null : byId("notice").textContent,
  summary: summary(),
  ports: cardBody("card-ports").textContent,
  exportReady: !byId("export-json").disabled,
});
const lookup = async (ip) => {
  byId("ip-input").value = ip;
  byId("lookup-form").dispatch("submit");
  await settle();
};
const scanLookup = async (ip) => {
  byId("active-toggle").checked = true;
  byId("active-toggle").dispatch("change");
  byId("scan-scope").value = "common";
  byId("ip-input").value = ip;
  byId("lookup-form").dispatch("submit");
  await settle();
  if (!byId("scan-modal").hidden) byId("modal-confirm").click();
  await settle(50);
  byId("active-toggle").checked = false;
  byId("active-toggle").dispatch("change");
};

(async () => {
  const out = {};
  await settle();

  // ── 시각 표기 규칙 (기준 시각을 넘겨서 확인한다) ──
  out.times = evaluate(`(() => {
    const now = new Date(2026, 11, 14, 10, 30, 0);
    const at = (...parts) => new Date(...parts).toISOString();
    return {
      today: formatShortTime(at(2026, 11, 14, 7, 11, 48), now),
      midnight: formatShortTime(at(2026, 11, 14, 0, 5, 9), now),
      yesterday: formatShortTime(at(2026, 11, 13, 23, 33, 5), now),
      singleDigits: formatShortTime(at(2026, 0, 5, 9, 7, 0), now),
      lastYear: formatShortTime(at(2025, 11, 14, 7, 11, 48), now),
      exact: formatExactTime(at(2026, 11, 13, 23, 33, 5)),
      exactPadded: formatExactTime(at(2026, 0, 5, 9, 7, 3)),
      bad: [formatShortTime("soon", now), formatShortTime(null, now) === formatShortTime(0, now), formatExactTime("x"), formatAge("x", now)],
      ages: [20, 59, 60, 61, 200 * 60, 23 * 3600 + 59 * 60, 25 * 3600, 72 * 3600].map((seconds) => formatAge(new Date(now.getTime() - seconds * 1000).toISOString(), now)),
      future: formatAge(new Date(now.getTime() + 60000).toISOString(), now),
    };
  })()`);

  // ── 공인 IP: 일부 캐시·일부 실패·일부 비활성. 카드별 표시는 그대로 ──
  enabled = SOURCES.filter((name) => name !== "abuseipdb");
  evaluate(`state.config.sources = ${JSON.stringify(enabled)}`);
  await lookup("8.8.8.8");
  out.public = screen();
  const badge = (id) => byId(id).querySelector(".card-meta").children.map((node) => ({ text: node.textContent, title: node.getAttribute("title"), cached: node.getAttribute("data-cached") }));
  out.publicBadges = { ports: badge("card-ports"), rdap: badge("card-rdap"), cve: badge("card-cve") };
  out.expected = evaluate(`({
    cachedShort: formatShortTime(${JSON.stringify(CACHED_AT)}), cachedExact: formatExactTime(${JSON.stringify(CACHED_AT)}),
    freshShort: formatShortTime(${JSON.stringify(FRESH_AT)}), freshExact: formatExactTime(${JSON.stringify(FRESH_AT)}),
  })`);
  out.cacheBar = { hidden: byId("cache-bar").hidden, text: byId("cache-text").textContent, title: byId("cache-text").getAttribute("title") };
  out.publicCards = { cve: cardBody("card-cve").textContent, rdap: cardBody("card-rdap").textContent, reputation: cardBody("card-reputation").textContent };
  // 내보내기 값은 서버가 준 시각 그대로다.
  out.exportTimes = evaluate(`(() => {
    const exported = buildExportObject();
    return { internetdb: exported.sources.internetdb.fetched_at, rdap: exported.sources.rdap.fetched_at, csvHasIso: buildCsv().includes(exported.sources.internetdb.fetched_at) };
  })()`);
  out.given = { cached: CACHED_AT, fresh: FRESH_AT };
  out.hostileAsText = out.publicCards.rdap.includes(HOSTILE);

  // ── 사설 IP, 패시브만 ──
  enabled = SOURCES;
  evaluate(`state.config.sources = ${JSON.stringify(enabled)}`);
  await lookup("192.168.0.1");
  out.private = screen();
  out.privateExport = evaluate(`Object.fromEntries(Object.entries(buildExportObject().sources).map(([name, item]) => [name, item.skipped]))`);

  // ── 예약 대역, 패시브만 ──
  await lookup("127.0.0.1");
  out.reserved = screen();

  // 키가 없는 소스는 "조회하지 않은 소스" 수에 넣지 않는다.
  enabled = SOURCES.filter((name) => !["virustotal", "abuseipdb"].includes(name));
  evaluate(`state.config.sources = ${JSON.stringify(enabled)}`);
  await lookup("192.168.0.1");
  out.privateWithoutKeys = { notice: byId("notice").textContent, status: summary().status };
  enabled = SOURCES;
  evaluate(`state.config.sources = ${JSON.stringify(enabled)}`);

  // ── 사설 IP + 능동 스캔: 포트·피벗 카드는 그대로 ──
  await scanLookup("192.168.0.1");
  out.privateScan = screen();
  out.privateScanPivot = cardBody("card-pivot").textContent;
  out.privateScanMeta = byId("card-ports").querySelector(".card-meta").children.map((node) => ({ text: node.textContent, title: node.getAttribute("title") }));
  out.scanFresh = evaluate(`({ short: formatShortTime(${JSON.stringify(FRESH_AT)}), exact: formatExactTime(${JSON.stringify(FRESH_AT)}) })`);
  out.bannerAsText = out.privateScan.ports.includes(HOSTILE);

  // ── 예약 대역 + 능동 스캔 체크: 스캔은 거부되고 안내에 함께 적힌다 ──
  await scanLookup("127.0.0.1");
  out.reservedScanRefused = screen();
  out.scanRequests = requests.filter((line) => line.startsWith("POST /api/scan")).length;

  // ── 다시 공인 IP: 숨겼던 카드가 돌아온다 ──
  await lookup("8.8.8.8");
  out.publicAgain = { visible: screen().visible, notice: screen().notice, labels: summary().labels.length };

  process.stdout.write(JSON.stringify(out));
  process.exit(0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
