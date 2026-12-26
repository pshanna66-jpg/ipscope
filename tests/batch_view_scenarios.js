"use strict";
// tests/test_batch_view.py 가 node 로 실행한다. static/app.js 를 가짜 DOM·가짜 서버 응답 위에서 그대로 돌려
// 일괄 조회 표의 정렬·필터·내보내기를 확인하고, 결과를 JSON 한 줄로 내놓는다. 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const { Node, document, byId } = require("./fake_dom");
const { withVerdict, compute: serverVerdict } = require("./fake_verdict");

// ── 가짜 서버 ──
const dnsbl = (...statuses) => statuses.map((status, i) => ({ list: `list${i}.example`, status, codes: [] }));
const idb = (ports, vulns) => ({ found: true, ports, vulns, cpes: [], hostnames: [], tags: [] });
const vt = (malicious, suspicious) => ({
  found: true, analyzed: true, malicious, suspicious, harmless: 60, undetected: 30, engines: 94,
  reputation: 0, related_domains: null, related_files: null, tags: [],
});
const abuse = (score) => ({ score, reports: 0, distinct_users: 0, max_age_days: 90 });
const ok = (data) => ({ ok: true, data });
const fail = (error, extra) => Object.assign({ ok: false, error }, extra || {});
const HOSTILE = '<img src=x onerror="alert(1)">';

// 입력 순서가 곧 아래 순서다. 주의 항목: 1.1.1.1(CVE), 9.9.9.9(VT), 100.1.1.1(AbuseIPDB 딱 25), 45.33.32.156(블랙리스트)
const FIXTURES = {
  "8.8.8.8": { internetdb: ok(idb([53, 443], [])), dnsbl: ok(dnsbl("clean", "clean")), virustotal: ok(vt(0, 0)), abuseipdb: ok(abuse(0)) },
  "1.1.1.1": { internetdb: ok(idb([53, 80, 443, 8080], ["CVE-2024-0001", "CVE-2024-0002"])), dnsbl: ok(dnsbl("clean", "error")), virustotal: ok(vt(0, 0)), abuseipdb: ok(abuse(3)) },
  "9.9.9.9": { internetdb: ok(idb([], [])), dnsbl: ok(dnsbl("clean", "clean")), virustotal: ok(vt(2, 1)), abuseipdb: ok(abuse(10)) },
  "100.1.1.1": { internetdb: ok({ found: false }), dnsbl: ok(dnsbl("error", "error")), virustotal: ok({ found: false }), abuseipdb: ok(abuse(25)) },
  "45.33.32.156": { internetdb: ok(idb([22], [])), dnsbl: ok(dnsbl("listed", "listed", "clean")), virustotal: ok(vt(0, 0)), abuseipdb: ok(abuse(24)) },
  // 값이 하나도 없는 줄: 조회 실패 + 하루 한도(재시도하지 않음)
  "2.2.2.2": { internetdb: fail("HTTP 503"), dnsbl: fail("시간 초과"), virustotal: fail("요청 한도", { retry_after: 86400 }), abuseipdb: fail("HTTP 500") },
  "4.4.4.4": { internetdb: ok(idb([80], [])), dnsbl: ok(dnsbl("clean")), virustotal: ok(vt(0, 0)), abuseipdb: ok(abuse(24)) },
};
const INPUTS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "not-an-ip", "100.1.1.1", "45.33.32.156", "192.168.0.1", "2.2.2.2", "4.4.4.4"];
const SOURCES = ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"];

const gates = {}; // IP별 문: 열릴 때까지 그 IP의 소스 응답이 오지 않는다 (조회 진행 중 상태를 만든다)
const gate = (ip) => gates[ip] || (gates[ip] = (() => {
  let open;
  const promise = new Promise((resolve) => (open = resolve));
  return { promise, open };
})());
const requests = [];

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  requests.push(`${init.method} ${url}`);
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (url === "/api/recent") return reply(200, { ok: true, enabled: true, limit: 15, items: [] });
  if (url === "/api/config") {
    return reply(200, { ok: true, sources: SOURCES, deeplinks: [], pivot_links: {}, scan_scopes: [], batch: { max_ips: 50, passive_only: true } });
  }
  if (url === "/api/classify") {
    if (!/^[0-9.]+$/.test(body.ip)) return reply(400, { ok: false, error: `올바른 IP 주소가 아닙니다 ${HOSTILE}` });
    return reply(200, { ok: true, ip: body.ip, ip_class: body.ip.startsWith("192.168.") ? "private" : "public" });
  }
  const name = decodeURIComponent(url.split("/").pop());
  if (body.ip.startsWith("192.168.")) return reply(200, { ok: false, skipped: "private_ip", ip_class: "private" });
  await gate(body.ip).promise;
  const fixture = FIXTURES[body.ip][name];
  if (fixture) return reply(200, Object.assign({ fetched_at: "2026-12-14T00:00:00Z" }, fixture));
  if (name === "ipapi") return reply(200, ok({ as: `AS64500 ${HOSTILE}`, org: "Example", country: "대한민국" }));
  return reply(200, ok({ found: false }));
}

const blobs = [];
const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController,
  fetch: withVerdict(fakeFetch, { enabled: () => SOURCES, classOf: (ip) => (ip.startsWith("192.168.") ? "private" : "public"), log: (line) => requests.push(line) }),
  Blob: class {
    constructor(parts, options) {
      this.text = parts.join("");
      this.type = options.type;
    }
  },
  URL: { createObjectURL: (blob) => (blobs.push(blob), "blob:fake"), revokeObjectURL() {} },
  navigator: {},
  addEventListener() {},
});
context.window = context;
for (const file of ["retry.js", "app.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", file), "utf-8"), context, { filename: file });
}
const evaluate = (code) => vm.runInContext(code, context);
const settle = async () => {
  for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// ── 화면 읽기 ──
const head = () => byId("batch-head").children;
const sortButton = (key) => head().find((th) => th.getAttribute("data-column") === key).children[0];
const ariaSort = () => Object.fromEntries(head().filter((th) => th.getAttribute("aria-sort") !== null).map((th) => [th.getAttribute("data-column"), th.getAttribute("aria-sort")]));
const rows = () => byId("batch-rows").children;
const ips = () => rows().filter((tr) => tr.className !== "batch-empty").map((tr) => tr.children[0].textContent);
// 판정 열은 tests/verdict_scenarios.js 가 따로 본다. 여기서는 그 칸을 빼고 읽어 나머지 열의 자리가 그대로다.
const rowOf = (ip) => rows().find((tr) => tr.children[0].textContent === ip);
const cell = (ip, column) => rowOf(ip).children.find((td) => td.className.split(" ").includes(`col-${column}`));
const cellsOf = (ip) => {
  const row = rowOf(ip);
  return row ? row.children.filter((td) => td !== cell(ip, "verdict")).map((td) => td.textContent) : null;
};
const snapshot = () => ({ ips: ips(), sort: ariaSort(), view: byId("batch-view-status").textContent, status: byId("batch-status").textContent });
const setFilter = (on) => {
  byId("batch-attention").checked = on;
  byId("batch-attention").dispatch("change");
};
const exported = () => {
  blobs.length = 0;
  byId("batch-json").click();
  byId("batch-csv").click();
  const json = blobs[0] ? JSON.parse(blobs[0].text) : null;
  const csvIps = blobs[1] ? [...new Set(blobs[1].text.replace(/^﻿/, "").trim().split("\r\n").slice(1).map((line) => line.split(",")[0]))] : null;
  return { jsonIps: json && json.results.map((result) => result.ip), count: json && json.count, csvIps };
};

(async () => {
  const out = {};
  await settle(); // /api/config

  out.head = head().map((th) => ({
    column: th.getAttribute("data-column"),
    scope: th.getAttribute("scope"),
    button: th.children[0] && th.children[0].tagName === "BUTTON" ? th.children[0].getAttribute("type") : null,
    text: th.textContent,
  }));
  out.hint = byId("batch-attention-hint").textContent;

  // ── 순수 규칙 ──
  out.ipKeys = evaluate(`["9.9.9.9", "45.33.32.156", "100.1.1.1", "2001:db8::1", "::ffff:1.2.3.4", "::1", "not-an-ip", "1.2.3", "999.1.1.1", "1::2::3", ""].map(ipSortKey)`);
  out.ipOrder = evaluate(`["100.1.1.1", "2001:db8::2", "9.9.9.9", "45.33.32.156", "2001:db8::10", "9.9.9.10", "::1"].sort((a, b) => (ipSortKey(a) < ipSortKey(b) ? -1 : 1))`);
  out.metricsOfOddData = evaluate(`[
    {},
    { result: { ip_class: "private", sources: {} } },
    { result: { ip_class: "public", sources: {} } },
    { result: { ip_class: "public", sources: { internetdb: { ok: true, data: null }, dnsbl: { ok: true, data: "x" }, virustotal: { ok: true, data: { found: true, analyzed: true, malicious: "9", suspicious: null } }, abuseipdb: { ok: true, data: { score: "99" } } } } },
    { result: { ip_class: "public", sources: { virustotal: { ok: true, data: { found: true, analyzed: false, malicious: 5, suspicious: 5 } }, abuseipdb: { ok: false, data: { score: 99 } } } } },
  ].map((item) => [batchMetrics(item), batchNeedsAttention(item)])`);

  // ── 조회 진행 중 ──
  byId("ip-input").value = INPUTS.join(", ");
  byId("lookup-form").dispatch("submit");
  await settle();
  out.started = snapshot();
  out.exportDisabledWhileRunning = [byId("batch-json").disabled, byId("batch-csv").disabled];

  // 첫 IP가 조회 중일 때 정렬·필터를 켠다.
  sortButton("ports").click();
  out.sortedWhileFirstRunning = snapshot();
  setFilter(true);
  out.filteredWhileNothingMatches = { ...snapshot(), empty: rows().map((tr) => [tr.className, tr.textContent, tr.children[0].getAttribute("colspan")]) };

  gate("8.8.8.8").open();
  gate("1.1.1.1").open();
  await settle();
  out.midRunFiltered = snapshot(); // 1.1.1.1 만 (9.9.9.9 는 조회 중이라 아직 값이 없다)
  setFilter(false);
  out.midRunSorted = snapshot();
  gate("9.9.9.9").open();
  await settle();
  out.midRunAfterThird = snapshot(); // not-an-ip 는 오류, 100.1.1.1 이 조회 중
  out.invalidRow = cellsOf("not-an-ip");
  sortButton("ports").click(); // 오름차순
  out.midRunAscending = snapshot();

  for (const ip of Object.keys(FIXTURES)) gate(ip).open();
  await settle();
  out.finishedAscending = snapshot();
  out.running = evaluate("state.batch.running");
  out.itemOrderUntouched = evaluate("state.batch.items.map((item) => item.input)");

  // ── 끝난 뒤: 열마다 오름·내림, 세 번째에 입력 순서로 ──
  sortButton("ports").click(); // 입력 순서로 돌아간다
  out.unsorted = snapshot();
  out.cycles = {};
  for (const key of ["ip", "ports", "cves", "dnsbl", "virustotal", "abuseipdb"]) {
    const steps = [];
    for (let i = 0; i < 3; i += 1) {
      sortButton(key).click();
      steps.push(snapshot());
    }
    out.cycles[key] = steps;
  }
  // 다른 열로 옮기면 aria-sort 는 그 열 하나에만 남는다.
  sortButton("ip").click();
  sortButton("abuseipdb").click();
  out.switched = snapshot();

  // ── 필터 + 정렬, 내보내기는 전체 ──
  setFilter(true);
  out.filteredAndSorted = snapshot();
  out.attentionFlags = rows().map((tr) => tr.getAttribute("data-attention"));
  out.exportWhileFiltered = exported();
  setFilter(false);
  sortButton("abuseipdb").click();
  sortButton("abuseipdb").click();
  out.exportUnfiltered = exported();
  out.cells = { "1.1.1.1": cellsOf("1.1.1.1"), "45.33.32.156": cellsOf("45.33.32.156"), "2.2.2.2": cellsOf("2.2.2.2"), "100.1.1.1": cellsOf("100.1.1.1"), "192.168.0.1": cellsOf("192.168.0.1") };
  const spanOf = (ip) => cell(ip, "status").getAttribute("colspan");
  out.wideCells = { "not-an-ip": spanOf("not-an-ip"), "192.168.0.1": spanOf("192.168.0.1"), "8.8.8.8": spanOf("8.8.8.8") };
  const dnsblCell = cell("1.1.1.1", "dnsbl");
  out.dnsblLines = dnsblCell.children[0].children.map((span) => [span.className, span.textContent]);
  const statusCell = cell("2.2.2.2", "status");
  out.statusLines = statusCell.children[0].children.map((span) => [span.className, span.textContent]);

  // "자세히"는 정렬·필터된 표에서도 그 줄의 IP를 연다.
  sortButton("ip").click();
  sortButton("ip").click(); // IP 내림차순
  setFilter(true);
  const target = rows().find((tr) => tr.children[0].textContent === "9.9.9.9");
  target.children[target.children.length - 1].children[0].click();
  out.detail = { ip: evaluate("state.result.ip"), selected: rows().filter((tr) => tr.getAttribute("aria-selected") === "true").map((tr) => tr.children[0].textContent), view: snapshot() };

  // 새 일괄 조회는 입력 순서·전체 보기로 돌아간다.
  byId("ip-input").value = "8.8.8.8 1.1.1.1";
  byId("lookup-form").dispatch("submit");
  await settle();
  out.restarted = { ...snapshot(), checked: byId("batch-attention").checked };

  out.scanRequests = requests.filter((line) => line.includes("/api/scan")).length;
  out.hostileAsText = JSON.stringify(out.cells).includes("<img") && JSON.stringify(out.invalidRow).includes("<img");
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
