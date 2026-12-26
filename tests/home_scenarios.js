"use strict";
// tests/test_home.py 가 node 로 실행한다. static/app.js 를 가짜 DOM·가짜 서버 응답 위에서 돌려
// 첫 화면(사용 안내 + 소스 상태판), 남은 하루 한도 표시, 서버가 끊긴 채 조회했을 때의 평판 카드를 확인한다.
// 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, Element, document, byId } = require("./fake_dom");
const { withVerdict, compute: serverVerdict } = require("./fake_verdict");

const ALL = ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"];
const AT = "2026-12-14T00:00:00Z";

// 서버 쪽 상태 흉내: 한도가 있는 소스는 실제로 호출될 때마다 남은 횟수가 준다.
const server = {
  network: "up", // up | down
  sources: ALL,
  keys: { virustotal: true, abuseipdb: true, greynoise: false },
  quota: { virustotal: 480, abuseipdb: 950 },
  cache: { enabled: true, ttl_seconds: 21600 },
  nmap: false,
  cachedIps: new Set(["9.9.9.9"]),
};
const gates = {};
const requests = [];

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  requests.push(`${init.method} ${url}`);
  if (server.network === "down") throw new TypeError("Failed to fetch");
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (url === "/api/config") {
    const quota = {};
    for (const name of Object.keys(server.quota)) if (server.sources.includes(name)) quota[name] = server.quota[name];
    return reply(200, {
      ok: true, sources: server.sources, keys: server.keys, deeplinks: [
        { name: "virustotal", label: "VirusTotal", url: "https://vt.example/{ip}" },
        { name: "abuseipdb", label: "AbuseIPDB", url: "https://abuse.example/{ip}" },
        { name: "greynoise", label: "GreyNoise", url: "https://gn.example/{ip}" },
      ],
      pivot_links: {}, scan_scopes: [{ name: "common", label: "Common", ports: 30 }], batch: { max_ips: 50, passive_only: true },
      quota, quota_limits: { virustotal: 480, abuseipdb: 950 }, cache: server.cache, nmap: { available: server.nmap },
    });
  }
  if (url === "/api/classify") {
    if (!/^[0-9.]+$/.test(body.ip)) return reply(400, { ok: false, error: "올바른 IP 주소가 아님" });
    return reply(200, { ok: true, ip: body.ip, ip_class: "public" });
  }
  if (url.startsWith("/api/scan/")) return reply(200, { ok: true, status: "cancelled", ports: [] });
  const name = decodeURIComponent(url.split("/").pop());
  if (!/^[0-9.]+$/.test(body.ip)) return reply(400, { ok: false, error: "올바른 IP 주소가 아님" });
  if (gates[body.ip]) await gates[body.ip].promise;
  const cached = server.cachedIps.has(body.ip);
  if (!cached && name in server.quota) server.quota[name] -= 1;
  const data = {
    virustotal: { found: false },
    abuseipdb: { score: 0, reports: 0, distinct_users: 0, max_age_days: 90 },
    internetdb: { found: true, ports: [53], vulns: [], cpes: [], hostnames: [], tags: [] },
    dnsbl: [{ list: "list.example", status: "clean", codes: [] }],
    ipapi: { as: "AS64500", org: "Example", country: "KR" },
  }[name] || { found: false };
  return reply(200, { ok: true, ip: body.ip, ip_class: "public", data, fetched_at: AT, cached });
}

// 실제 페이지에서는 결과 영역이 hidden 으로 시작한다.
byId("results").hidden = true;
byId("batch").hidden = true;

const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController,
  fetch: withVerdict(fakeFetch, { enabled: () => server.sources, before: () => { if (server.network === "down") throw new TypeError("Failed to fetch"); } }),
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
const settle = async () => {
  for (let i = 0; i < 40; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// ── 화면 읽기 ──
const classes = (node) => node.className.split(" ");
const find = (node, test, found = []) => {
  for (const child of node.children) {
    if (test(child)) found.push(child);
    find(child, test, found);
  }
  return found;
};
const byClass = (node, name) => find(node, (child) => classes(child).includes(name));
const board = () =>
  Object.fromEntries(
    byId("source-board").children.map((row) => [
      row.getAttribute("data-item") || "message",
      {
        state: row.getAttribute("data-state"),
        badge: (byClass(row, "board-state")[0] || { textContent: null }).textContent,
        detail: (byClass(row, "board-detail")[0] || { textContent: row.textContent }).textContent,
      },
    ])
  );
const reputation = () => {
  const body = byId("card-reputation").querySelector(".card-body");
  const quota = byClass(body, "quota-line")[0];
  return {
    text: body.textContent,
    loading: byClass(body, "skeleton").length + byClass(body, "skeleton-line").length,
    rows: find(body, (node) => node.tagName === "LI" && node.getAttribute("data-source")).map((row) => ({
      source: row.getAttribute("data-source"), state: row.getAttribute("data-state"), text: row.textContent,
    })),
    links: find(body, (node) => node.tagName === "A").length,
    unavailable: byClass(body, "unavailable").map((node) => node.textContent),
    quota: quota ? quota.textContent : null,
    quotaTitle: quota ? quota.getAttribute("title") : null,
    quotaEmpty: quota ? byClass(quota, "quota-item").filter((node) => node.getAttribute("data-empty")).map((node) => node.getAttribute("data-quota")) : [],
  };
};
const screen = () => ({ welcome: !byId("welcome").hidden, results: !byId("results").hidden, batch: !byId("batch").hidden });
const configCalls = () => requests.filter((line) => line === "GET /api/config").length;
const submit = async (text) => {
  byId("ip-input").value = text;
  byId("lookup-form").dispatch("submit");
  await settle();
};
const reload = async () => {
  await evaluate("loadConfig()");
  await settle();
};

async function main() {
  const out = {};
  await settle();

  // ── 첫 화면 ──
  out.first = { screen: screen(), board: board(), boardOrder: byId("source-board").children.map((row) => row.getAttribute("data-item")) };
  out.boardText = byId("source-board").textContent;

  // 설정이 다른 경우: 키 없음, ip-api 꺼짐, 캐시 꺼짐, nmap 있음, GreyNoise 키만 있음
  Object.assign(server, {
    sources: ["internetdb", "rdap", "dnsbl"], keys: { virustotal: false, abuseipdb: false, greynoise: true },
    cache: { enabled: false, ttl_seconds: 0 }, nmap: true,
  });
  await reload();
  out.bare = board();
  out.bareBatchQuota = byId("batch-quota").textContent;
  Object.assign(server, { cache: { enabled: true, ttl_seconds: 5400 } });
  await reload();
  out.ttl90 = board().cache.detail;
  Object.assign(server, { sources: ALL, keys: { virustotal: true, abuseipdb: true, greynoise: false }, cache: { enabled: true, ttl_seconds: 21600 }, nmap: false });
  await reload();

  // ── 조회하면 첫 화면이 사라지고, 한도 수치가 갱신된다 ──
  let before = configCalls();
  await submit("8.8.8.8");
  out.lookup = { screen: screen(), reputation: reputation(), configCalls: configCalls() - before, batchQuota: byId("batch-quota").textContent };
  await submit("8.8.4.4");
  out.second = reputation().quota;

  // 캐시에서 온 답은 한도를 쓰지 않으므로 다시 세지 않는다
  before = configCalls();
  await submit("9.9.9.9");
  out.cached = { quota: reputation().quota, configCalls: configCalls() - before };

  // ── 제목을 누르면 첫 화면으로 ──
  before = configCalls();
  byId("home-button").click();
  await settle();
  out.home = {
    screen: screen(), board: board(), configCalls: configCalls() - before,
    state: evaluate("JSON.stringify({ result: state.result, batch: state.batch, pending: state.pending.size })"),
    button: byId("lookup-button").textContent,
  };

  // 조회 도중에 누르면 늦게 온 응답은 버려진다
  let open;
  gates["7.7.7.7"] = { promise: new Promise((resolve) => (open = resolve)) };
  await submit("7.7.7.7");
  const during = screen();
  byId("home-button").click();
  await settle();
  open();
  await settle();
  out.homeDuring = { during, after: screen(), result: evaluate("state.result === null"), busy: byId("lookup-button").disabled };

  // 능동 스캔이 진행 중이면 취소 요청을 보낸다
  await submit("8.8.8.8");
  evaluate('state.scanJobId = "job-1"; state.scan = { status: "running", ports: [], done: 0, total: 30 };');
  requests.length = 0;
  byId("home-button").click();
  await settle();
  out.homeScan = { requests: requests.filter((line) => line.startsWith("DELETE")), screen: screen() };

  // 입력이 틀려 결과 화면이 닫히면 첫 화면이 다시 보인다
  await submit("8.8.8.8");
  await submit("not-an-ip");
  out.invalid = { screen: screen(), error: byId("form-error").textContent };

  // ── 일괄 조회 ──
  server.quota = { virustotal: 480, abuseipdb: 950 };
  await reload();
  await submit("8.8.8.8 8.8.4.4");
  out.batch = { screen: screen(), quota: byId("batch-quota").textContent };
  byId("home-button").click();
  await settle();
  out.batchHome = { screen: screen(), batch: evaluate("state.batch === null") };

  // ── 한도 소진 ──
  server.quota = { virustotal: 0, abuseipdb: 12 };
  await reload();
  out.emptyBoard = board();
  await submit("9.9.9.9");
  out.emptyQuota = reputation();
  server.quota = { virustotal: 480, abuseipdb: 950 };
  await reload();

  // ── 서버가 끊긴 채 조회: 평판 카드가 "조회 불가"로 끝난다 ──
  byId("home-button").click();
  await settle();
  server.network = "down";
  await submit("8.8.8.8");
  out.down = { reputation: reputation(), pending: evaluate("state.pending.size"), ipClass: evaluate("state.result.ip_class") };
  // 평판 소스가 하나도 켜져 있지 않을 때
  server.network = "up";
  server.sources = ["internetdb", "rdap", "dnsbl"];
  await reload();
  server.network = "down";
  await submit("8.8.8.8");
  out.downNoKeys = reputation();
  // 답이 오는 중에는 여전히 불러오는 중 표시
  server.network = "up";
  server.sources = ALL;
  await reload();
  gates["6.6.6.6"] = { promise: new Promise((resolve) => (open = resolve)) };
  await submit("6.6.6.6");
  out.loading = reputation().loading;
  open();
  await settle();
  out.loaded = reputation();

  // 서버 설정을 한 번도 못 받은 채 시작한 경우의 상태판
  evaluate("state.config = null; server.down = true; renderWelcome();");
  out.noConfig = board();
  evaluate("server.down = false;");
  await reload();

  // 출처 뱃지 class
  out.originBadge = evaluate('originBadge({ source: "internetdb", origin: "passive", cached: true, fetched_at: "2026-12-14T00:00:00Z" }).className');
  out.durations = evaluate("[600, 3600, 5400, 21600, 172800].map(formatDuration)");
  process.stdout.write(JSON.stringify(out));
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
