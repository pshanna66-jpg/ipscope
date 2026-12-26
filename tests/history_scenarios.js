"use strict";
// tests/test_history.py 가 node 로 실행한다. static/app.js 를 가짜 DOM·가짜 서버 응답 위에서 돌려
// 최근 조회 목록, 달라진 점 표시, 주소(?ip=)로 조회하기를 확인한다. 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, document, byId } = require("./fake_dom");
const { withVerdict, compute: serverVerdict } = require("./fake_verdict");

const ALL = ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"];
const HOSTILE = '<img src=x onerror="alert(1)">';
const SCRIPT = "<script>alert(1)</script>";
const THEN = "2026-12-14T00:00:00Z";
const NOW = "2026-12-14T06:00:00Z";

const idb = (ports, vulns, hostnames) => ({ found: true, ports, vulns, cpes: [], hostnames, tags: [] });
const vt = (malicious, suspicious) => ({ found: true, analyzed: true, malicious, suspicious, harmless: 60, undetected: 30, engines: 92, reputation: 0, related_domains: null, related_files: null, tags: [] });
const abuse = (score) => ({ score, reports: 0, distinct_users: 0, max_age_days: 90 });
const bl = (...statuses) => statuses.map((status, i) => ({ list: `list${i}.example`, status, codes: [] }));
const ipapi = (as, org, reverse) => ({ as, org, reverse, country: "KR", city: "Seoul", isp: "ISP", hosting: false, proxy: false });
const rdap = { found: false };
const BASE = { internetdb: idb([53, 443], [], ["dns.example"]), rdap, ipapi: ipapi("AS64500 Example", "Example Org", "a.example"), dnsbl: bl("clean", "clean", "error"), virustotal: vt(0, 1), abuseipdb: abuse(0) };
const AFTER = {
  internetdb: idb([443, 8080, 22], ["CVE-2024-0001"], ["dns.example", HOSTILE]),
  rdap,
  ipapi: ipapi("AS64501 Other", "Other Org", "a.example"),
  dnsbl: bl("listed", "clean", "listed"), // list2 는 직전에 조회 불가였으므로 변화로 치지 않는다
  virustotal: vt(3, 0),
  abuseipdb: abuse(40),
};

// IP별 시나리오: (소스 이름, 요청 본문) → 응답 조각. previous 가 있으면 "새로 받은 결과"다.
const fresh = (data, previous) => ({ ok: true, data, fetched_at: NOW, cached: false, previous });
const cachedHit = (data) => ({ ok: true, data, fetched_at: THEN, cached: true });
const before = (data) => ({ fetched_at: THEN, data });
const SCENES = {
  "10.0.0.1": (name) => fresh(BASE[name], null), // 첫 조회
  "10.0.0.2": (name) => fresh(BASE[name], before(BASE[name])), // 같음
  "10.0.0.3": (name) => fresh(AFTER[name], before(BASE[name])), // 달라짐
  "10.0.0.4": (name, body) => (body.refresh ? fresh(AFTER[name], before(BASE[name])) : cachedHit(BASE[name])), // 캐시 → 새로 조회
  "10.0.0.5": (name) => (name === "virustotal" || name === "internetdb" ? { ok: false, error: "HTTP 500" } : fresh(BASE[name], before(BASE[name]))), // 조회 불가는 변화가 아님
  "10.0.0.6": (name) => (name === "virustotal" ? fresh(AFTER[name], null) : name === "abuseipdb" ? cachedHit(BASE[name]) : fresh(BASE[name], before(BASE[name]))), // 섞임
  "10.0.0.7": (name) => ({ ok: false, error: "HTTP 500" }), // 전부 실패
  "10.0.0.8": (name) => fresh(name === "virustotal" ? vt(2, 0) : BASE[name], before(name === "virustotal" ? { found: false } : BASE[name])), // VT 기록 없음 → 탐지
  "10.0.0.9": (name) => fresh(name === "internetdb" ? idb(Array.from({ length: 14 }, (_, i) => 8000 + i), [], ["dns.example"]) : BASE[name], before(name === "internetdb" ? { found: false } : BASE[name])),
};

const server = { cache: true, recent: "list", requests: [], gate: null };
const RECENT = [
  { ip: "10.0.0.3", last_fetched_at: NOW, sources: { internetdb: { ok: true, data: AFTER.internetdb }, dnsbl: { ok: true, data: bl("clean", "clean") }, virustotal: { ok: true, data: vt(6, 0) }, abuseipdb: { ok: true, data: abuse(0) } } },
  { ip: "10.0.0.2", last_fetched_at: THEN, sources: { internetdb: { ok: true, data: BASE.internetdb }, dnsbl: { ok: true, data: bl("listed", "clean") }, virustotal: { ok: true, data: vt(0, 0) } } },
  { ip: "10.0.0.1", last_fetched_at: THEN, sources: { internetdb: { ok: true, data: BASE.internetdb }, dnsbl: { ok: true, data: bl("clean", "clean") }, virustotal: { ok: true, data: vt(0, 0) }, abuseipdb: { ok: true, data: abuse(0) } } },
  { ip: "10.0.0.9", last_fetched_at: THEN, sources: { rdap: { ok: true, data: rdap } } }, // 평판 기록이 없다
  { ip: HOSTILE, last_fetched_at: "not-a-date", sources: null },
  { ip: 12345, last_fetched_at: THEN, sources: {} }, // 문자열이 아니면 버린다
  null,
];

// 진짜 서버처럼 저장된 결과로 계산한 판정을 항목에 붙인다.
const judged = (item) => (item && typeof item === "object" ? Object.assign({ verdict: serverVerdict("public", item.sources || {}, ALL, true) }, item) : item);

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  server.requests.push(`${init.method} ${url}${body.ip ? ` ${body.ip}` : ""}${body.refresh ? " refresh" : ""}`);
  if (Object.keys(init.headers).some((key) => key !== "X-IPScope-Token" && key !== "Content-Type")) throw new Error("unexpected header");
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (url === "/api/config") {
    return reply(200, {
      ok: true, sources: ALL, keys: { virustotal: true, abuseipdb: true, greynoise: false }, deeplinks: [], pivot_links: {},
      scan_scopes: [{ name: "common", label: "Common", ports: 30 }], batch: { max_ips: 3, passive_only: true },
      quota: {}, quota_limits: {}, cache: { enabled: server.cache, ttl_seconds: 21600 }, nmap: { available: false },
    });
  }
  if (url === "/api/recent") {
    if (server.recent === "error") return reply(500, { ok: false, error: "캐시를 읽을 수 없음" });
    if (server.recent === "disabled") return reply(200, { ok: true, enabled: false, limit: 15, items: [] });
    return reply(200, { ok: true, enabled: true, limit: 15, items: server.recent === "empty" ? [] : RECENT.map(judged) });
  }
  const valid = typeof body.ip === "string" && /^[0-9a-f.:]+$/.test(body.ip);
  const classOf = (ip) => (ip.startsWith("192.168.") ? "private" : "public");
  if (url === "/api/classify") {
    return valid ? reply(200, { ok: true, ip: body.ip, ip_class: classOf(body.ip) }) : reply(400, { ok: false, error: "올바른 IP 주소가 아님" });
  }
  if (url.startsWith("/api/scan")) return reply(202, { ok: true, job_id: "job", status: "running", ports: [] });
  if (!valid) return reply(400, { ok: false, error: "올바른 IP 주소가 아님" });
  const name = decodeURIComponent(url.split("/").pop());
  if (classOf(body.ip) === "private") return reply(200, { ok: false, skipped: "private_ip", ip: body.ip, ip_class: "private" });
  if (server.gate) await server.gate;
  const scene = SCENES[body.ip] || ((source) => fresh(BASE[source], null));
  return reply(200, Object.assign({ ip: body.ip, ip_class: "public", source: name, origin: "passive", indicators: [] }, scene(name, body)));
}

// ── 주소창·방문 기록 흉내 ──
const location = { pathname: "/", search: "?ip=10.0.0.1&scan=1&active=true&confirm=true&scope=nmap_all&token=abc" };
const pushes = [];
const history = {
  pushState(_state, _title, url) {
    pushes.push(url);
    const at = url.indexOf("?");
    location.search = at < 0 ? "" : url.slice(at);
  },
  replaceState() {
    throw new Error("replaceState 는 쓰지 않는다");
  },
};
const windowListeners = {};
const blobs = [];

byId("results").hidden = true;
byId("batch").hidden = true;
byId("scan-modal").hidden = true;
byId("active-toggle").checked = true; // 주소로 열 때 체크돼 있더라도 스캔은 시작되지 않아야 한다

const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController, URLSearchParams,
  fetch: withVerdict(fakeFetch, { enabled: () => ALL, classOf: (ip) => (ip.startsWith("192.168.") ? "private" : "public") }), location, history,
  Blob: class {
    constructor(parts) {
      this.text = parts.join("");
    }
  },
  URL: { createObjectURL: (blob) => (blobs.push(blob), "blob:fake"), revokeObjectURL() {} },
  navigator: {},
  addEventListener: (type, listener) => (windowListeners[type] = windowListeners[type] || []).push(listener),
});
context.window = context;
for (const file of ["retry.js", "app.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", file), "utf-8"), context, { filename: file });
}
const evaluate = (code) => vm.runInContext(code, context);
const settle = async () => {
  for (let i = 0; i < 40; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// ── 화면 읽기 ──
const screen = () => ({ welcome: !byId("welcome").hidden, results: !byId("results").hidden, batch: !byId("batch").hidden });
const changes = () => {
  const box = byId("changes");
  if (box.hidden) return { shown: false };
  return {
    shown: true,
    state: box.dataset.state,
    summary: byId("changes-summary").textContent,
    items: byId("changes-list").hidden ? [] : byId("changes-list").children.map((item) => [item.getAttribute("data-kind"), item.textContent]),
    note: byId("changes-note").hidden ? "" : byId("changes-note").textContent,
  };
};
const recent = () =>
  byId("recent-list").children.map((row) => {
    const button = row.children.find((child) => child.tagName === "BUTTON");
    if (!button) return { message: row.textContent, state: row.getAttribute("data-state") };
    const part = (name) => button.children.find((child) => child.className.split(" ").includes(name));
    return {
      ip: part("recent-ip").textContent, level: row.getAttribute("data-level"), label: part("verdict-level").textContent,
      time: part("recent-time").textContent, exact: part("recent-time").getAttribute("title"), title: button.getAttribute("title"),
      tags: button.children.map((child) => child.tagName).join(","),
    };
  });
const recentButton = (ip) => byId("recent-list").children.find((row) => row.getAttribute("data-ip") === ip).children[0];
const submit = async (text) => {
  byId("ip-input").value = text;
  byId("lookup-form").dispatch("submit");
  await settle();
};
const navigate = async (search) => {
  location.search = search;
  for (const listener of windowListeners.popstate || []) listener({});
  await settle();
};
const home = async () => {
  byId("home-button").click();
  await settle();
};
const since = (mark) => server.requests.slice(mark);
const sourceIps = (lines) => [...new Set(lines.filter((line) => line.startsWith("POST /api/source/")).map((line) => line.split(" ")[2]))];
const scans = (lines) => lines.filter((line) => line.includes("/api/scan"));

async function main() {
  const out = {};
  await settle();

  // ── 주소로 열기: ?ip=10.0.0.1&scan=1&… (능동 스캔 체크박스가 켜져 있던 상태) ──
  out.opened = {
    screen: screen(), input: byId("ip-input").value, ips: sourceIps(server.requests), scans: scans(server.requests),
    classify: server.requests.filter((line) => line.includes("/api/classify")), modalHidden: byId("scan-modal").hidden,
    toggle: byId("active-toggle").checked, badge: byId("mode-badge").textContent, pushes: pushes.slice(),
    activeScan: evaluate("JSON.stringify(state.result.active_scan)"), changes: changes(),
  };

  // ── 조회할 때마다 주소가 바뀐다 ──
  await submit("10.0.0.2");
  out.same = changes();
  await submit("10.0.0.2"); // 같은 주소면 기록을 또 쌓지 않는다
  await submit("10.0.0.3");
  out.changed = changes();
  byId("export-json").click();
  out.exported = { hasPrevious: blobs[blobs.length - 1].text.includes("previous"), hasSources: blobs[blobs.length - 1].text.includes('"internetdb"') };
  await submit("10.0.0.1, 10.0.0.2");
  await submit("2001:db8::1");
  await home();
  out.pushes = pushes.slice();
  out.pushedToken = pushes.some((url) => url.includes("test-token") || /token/i.test(url));

  // ── 뒤로·앞으로 가기 ──
  let mark = server.requests.length;
  let pushed = pushes.length;
  await navigate("?ip=10.0.0.3");
  out.back = { screen: screen(), input: byId("ip-input").value, ips: sourceIps(since(mark)), pushed: pushes.length - pushed, changes: changes().state };
  mark = server.requests.length;
  await navigate("?ip=10.0.0.1&ip=10.0.0.2,10.0.0.3");
  out.backBatch = { screen: screen(), input: byId("ip-input").value, classify: since(mark).filter((line) => line.includes("classify")).length, pushed: pushes.length - pushed };
  await navigate("");
  out.backHome = { screen: screen(), pushed: pushes.length - pushed, result: evaluate("state.result === null && state.batch === null") };
  await navigate("");
  out.backHomeTwice = screen();

  // 주소 값도 같은 검증을 거친다
  mark = server.requests.length;
  await navigate(`?ip=${encodeURIComponent(SCRIPT)}`);
  out.badAddress = { screen: screen(), error: byId("form-error").textContent, errorHidden: byId("form-error").hidden, input: byId("ip-input").value, scans: scans(since(mark)) };
  await navigate("?ip=10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4");
  out.tooMany = { error: byId("form-error").textContent, screen: screen() };
  await navigate("?ip=");
  out.emptyParam = screen();
  await navigate(`?ip=${"1".repeat(5000)}`);
  out.longAddress = byId("ip-input").value.length;

  // 체크박스를 켠 채 뒤로 가도 스캔은 시작되지 않는다
  await navigate("");
  byId("active-toggle").checked = true;
  byId("active-toggle").dispatch("change");
  mark = server.requests.length;
  await navigate("?ip=10.0.0.2&scan=true");
  out.backWithToggle = { scans: scans(since(mark)), classify: since(mark).filter((line) => line.includes("classify")).length, modalHidden: byId("scan-modal").hidden, toggle: byId("active-toggle").checked, activeScan: evaluate("state.result.active_scan.performed") };
  // 능동 스캔 확인 창이 떠 있을 때 뒤로 가면 창이 닫힌다
  byId("active-toggle").checked = true;
  await submit("10.0.0.3");
  const modalOpen = !byId("scan-modal").hidden;
  mark = server.requests.length;
  await navigate("?ip=10.0.0.2");
  out.backFromModal = { modalOpen, modalHidden: byId("scan-modal").hidden, scans: scans(since(mark)), request: evaluate("state.modalRequest === null") };
  // 확인 창을 거친 능동 스캔은 주소에 IP만 남긴다
  byId("active-toggle").checked = true;
  await submit("10.0.0.3");
  pushed = pushes.length;
  byId("modal-confirm").click();
  await settle();
  out.confirmedScan = { pushes: pushes.slice(pushed), scans: scans(server.requests).filter((line) => line.startsWith("POST")).length };
  await home();
  byId("active-toggle").checked = false;
  byId("active-toggle").dispatch("change");

  // ── 달라진 점 ──
  await submit("10.0.0.4");
  out.cachedOnly = changes();
  mark = server.requests.length;
  byId("cache-refresh").click();
  await settle();
  out.refreshed = { changes: changes(), refreshCalls: since(mark).filter((line) => line.endsWith("refresh")).length };
  await submit("10.0.0.5");
  out.failing = changes();
  await submit("10.0.0.6");
  out.mixed = changes();
  await submit("10.0.0.7");
  out.allFailed = changes();
  await submit("10.0.0.8");
  out.vtAppeared = changes();
  await submit("10.0.0.9");
  out.manyPorts = changes();
  await submit("192.168.0.10");
  out.privateIp = changes();
  let open;
  server.gate = new Promise((resolve) => (open = resolve));
  await submit("10.0.0.3");
  out.pending = changes();
  server.gate = null;
  open();
  await settle();
  out.afterPending = changes().state;
  // 일괄 조회에서 "자세히"를 눌러도 같은 비교가 나온다
  await submit("10.0.0.3 10.0.0.2");
  evaluate("showBatchDetail(0)");
  out.batchDetail = changes();
  evaluate("showBatchDetail(1)");
  out.batchDetailSame = changes().state;
  // 캐시가 꺼져 있으면 비교 묶음을 내지 않는다
  server.cache = false;
  await evaluate("loadConfig()");
  await submit("10.0.0.3");
  out.cacheOff = changes();
  server.cache = true;
  await evaluate("loadConfig()");

  // ── 최근 조회 목록 ──
  mark = server.requests.length;
  await home();
  out.recent = { rows: recent(), calls: since(mark).filter((line) => line === "GET /api/recent").length, text: byId("recent-list").textContent };
  mark = server.requests.length;
  pushed = pushes.length;
  recentButton("10.0.0.2").click();
  await settle();
  out.recentClick = { screen: screen(), input: byId("ip-input").value, ips: sourceIps(since(mark)), pushes: pushes.slice(pushed), scans: scans(since(mark)) };
  await home();
  byId("active-toggle").checked = true;
  mark = server.requests.length;
  recentButton("10.0.0.3").click();
  await settle();
  out.recentClickActive = { modalOpen: !byId("scan-modal").hidden, scans: scans(since(mark)), ips: sourceIps(since(mark)) };
  byId("modal-cancel").click();
  byId("active-toggle").checked = false;
  byId("active-toggle").dispatch("change");
  await home();
  for (const mode of ["disabled", "empty", "error"]) {
    server.recent = mode;
    await submit("10.0.0.1");
    await home();
    out[`recent_${mode}`] = recent();
  }
  server.recent = "list";

  out.constants = { listMax: evaluate("CHANGE_LIST_MAX"), addressMax: evaluate("ADDRESS_MAX_CHARS") };
  out.requestHeaders = "checked"; // fakeFetch 가 예상 밖 헤더를 보면 예외를 던진다
  process.stdout.write(JSON.stringify(out));
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
