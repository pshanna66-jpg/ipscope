"use strict";
// tests/test_verdict.py 가 node 로 실행한다. static/app.js 를 가짜 DOM·가짜 서버 응답 위에서 돌려
// 종합 판정(단일·일괄·내보내기)과 상단 바의 서버 상태 표시를 확인한다. 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, document, byId } = require("./fake_dom");
const { withVerdict, compute: serverVerdict } = require("./fake_verdict");

const SOURCES = ["internetdb", "rdap", "ipapi", "dnsbl", "virustotal", "abuseipdb"];
const HOSTILE = '<img src=x onerror="alert(1)">';
const AT = "2026-12-14T00:00:00Z";

const dnsbl = (...statuses) => statuses.map((status, i) => ({ list: `list${i}.example`, status, codes: [] }));
const idb = (vulns) => ({ found: true, ports: [80], vulns, cpes: [], hostnames: [], tags: [] });
const vt = (malicious, suspicious, engines) => ({
  found: true, analyzed: true, malicious, suspicious, harmless: 60, undetected: 30, engines: engines === undefined ? 92 : engines,
  reputation: 0, related_domains: null, related_files: null, tags: [],
});
const abuse = (score) => ({ score, reports: 0, distinct_users: 0, max_age_days: 90 });
const ok = (data) => ({ ok: true, data, fetched_at: AT });
const fail = (error) => ({ ok: false, error });
const quiet = { internetdb: ok(idb([])), dnsbl: ok(dnsbl("clean", "clean")), virustotal: ok(vt(0, 0)), abuseipdb: ok(abuse(0)) };

// IP별 가짜 응답. 주석이 기대하는 판정이다.
const FIXTURES = {
  "8.8.8.8": quiet, // 특이 신호 없음
  "5.5.5.5": { ...quiet, virustotal: ok(vt(5, 0)) }, // 위험: VT 악성 5 (임계값)
  "6.6.6.6": { ...quiet, virustotal: ok(vt(4, 3)) }, // 주의: 악성 4 + 의심 3 — 악성만으로는 임계값 미만
  "7.7.7.7": { ...quiet, abuseipdb: ok(abuse(75)) }, // 위험: AbuseIPDB 75 (임계값)
  "7.7.7.4": { ...quiet, abuseipdb: ok(abuse(74)) }, // 주의
  "3.3.3.3": { ...quiet, virustotal: ok(vt(3, 0)), dnsbl: ok(dnsbl("listed", "clean", "error")), abuseipdb: fail("HTTP 500") }, // 주의 + 빠진 소스
  "1.1.1.1": { internetdb: ok(idb(["CVE-2024-0001"])), dnsbl: fail("시간 초과"), virustotal: fail("요청 한도"), abuseipdb: fail("HTTP 500") }, // 주의: CVE 만
  "2.2.2.2": { internetdb: ok(idb([])), dnsbl: ok(dnsbl("error", "error")), virustotal: fail("HTTP 503"), abuseipdb: fail("HTTP 500") }, // 판단 불가
  "4.4.4.4": { ...quiet, virustotal: ok({ found: false }), abuseipdb: ok(abuse(24)) }, // 특이 신호 없음 (24 는 기준 미만)
  "9.9.9.9": { ...quiet, virustotal: ok(vt(0, 1, HOSTILE)) }, // 주의: 의심 1. engines 에 이상한 값
};

// 특징 배지 확인용 (판정 규칙 표에는 넣지 않는다): 프록시이면서 호스팅, Shodan 태그에 스캐너와 이상한 값.
const EXTRA = {
  "6.6.6.7": { ...quiet, ipapi: ok({ as: "AS64500", org: "Example", country: "DE", proxy: true, hosting: true, mobile: false }), internetdb: ok({ ...idb([]), tags: ["scanner", HOSTILE] }), abuseipdb: ok({ ...abuse(0), usage_type: "Content Delivery Network", is_tor: false }) },
};
const traitsOf = (node) => node.children.filter((child) => child.className.split(" ").includes("trait")).map((badge) => [badge.getAttribute("data-trait"), badge.textContent, badge.className, badge.getAttribute("title")]);

let enabled = SOURCES;
let network = "up"; // up | down | rejected
const gates = {};
const gate = (ip) => gates[ip] || (gates[ip] = (() => {
  let open;
  const promise = new Promise((resolve) => (open = resolve));
  return { promise, open };
})());
const requests = [];

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  requests.push(`${init.method} ${url}`);
  if (network === "down") throw new TypeError("Failed to fetch");
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (network === "rejected") return reply(403, { ok: false, error: "세션 토큰이 올바르지 않음" });
  if (url === "/api/recent") return reply(200, { ok: true, enabled: true, limit: 15, items: [] });
  if (url === "/api/config") {
    return reply(200, { ok: true, sources: enabled, deeplinks: [], pivot_links: {}, scan_scopes: [{ name: "common", label: "Common", ports: 30 }], batch: { max_ips: 50, passive_only: true } });
  }
  const classOf = (ip) => (ip.startsWith("192.168.") ? "private" : ip.startsWith("127.") ? "reserved" : "public");
  if (url === "/api/classify") {
    if (!/^[0-9.]+$/.test(body.ip)) return reply(400, { ok: false, error: "올바른 IP 주소가 아닙니다" });
    return reply(200, { ok: true, ip: body.ip, ip_class: classOf(body.ip) });
  }
  const name = decodeURIComponent(url.split("/").pop());
  const ipClass = classOf(body.ip);
  if (ipClass !== "public") return reply(200, { ok: false, skipped: ipClass === "private" ? "private_ip" : "reserved_ip", ip: body.ip, ip_class: ipClass });
  if (gates[body.ip]) await gates[body.ip].promise;
  const fixture = (FIXTURES[body.ip] || EXTRA[body.ip])[name] || ok(name === "ipapi" ? { as: "AS64500", org: "Example", country: "KR" } : { found: false });
  return reply(200, Object.assign({ ip: body.ip, ip_class: "public" }, fixture));
}

const blobs = [];
const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController,
  fetch: withVerdict(fakeFetch, { enabled: () => enabled, classOf: (ip) => (ip.startsWith("192.168.") ? "private" : ip.startsWith("127.") ? "reserved" : "public"), log: (line) => requests.push(line), before: () => { if (network === "down") throw new TypeError("Failed to fetch"); return network === "rejected" ? { status: 403, json: async () => ({ ok: false, error: "세션 토큰이 올바르지 않음" }) } : undefined; } }),
  Blob: class {
    constructor(parts) {
      this.text = parts.join("");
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
  for (let i = 0; i < 30; i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const setSources = (names) => {
  enabled = names;
  evaluate(`state.config.sources = ${JSON.stringify(names)}`);
};

// ── 화면 읽기 ──
const summaryBody = () => byId("card-summary").querySelector(".card-body");
const verdictLine = () => {
  const children = summaryBody().children;
  const index = children.findIndex((node) => node.className === "verdict");
  const line = children[index];
  const part = (name) => {
    const node = line.children.find((child) => child.className.split(" ").includes(name));
    return node ? node.textContent : null;
  };
  return {
    after: children[index - 1].className, // 바로 위가 IP 여야 한다
    index,
    level: line.getAttribute("data-level"),
    label: part("verdict-level"),
    badgeLevel: line.children.find((child) => child.className === "verdict-level").getAttribute("data-level"),
    evidence: part("verdict-evidence"),
    missing: part("verdict-missing"),
    note: part("verdict-note"),
    title: line.getAttribute("title"),
    text: line.textContent,
  };
};
const lookup = async (ip) => {
  byId("ip-input").value = ip;
  byId("lookup-form").dispatch("submit");
  await settle();
};
const rows = () => byId("batch-rows").children;
const batchVerdicts = () =>
  rows().map((tr) => {
    const cell = tr.children.find((td) => td.className === "col-verdict");
    const badge = cell.children[0];
    return [tr.children[0].textContent, cell.textContent, badge ? badge.getAttribute("data-level") : null, badge ? badge.getAttribute("title") : null];
  });
const sortButton = (key) => byId("batch-head").children.find((th) => th.getAttribute("data-column") === key).children[0];
const ariaSort = () => Object.fromEntries(byId("batch-head").children.filter((th) => th.getAttribute("aria-sort") !== null).map((th) => [th.getAttribute("data-column"), th.getAttribute("aria-sort")]));
const serverStatus = () => ({
  state: byId("status").dataset.state,
  title: byId("status").getAttribute("title"),
  text: byId("status-text").textContent,
  alertHidden: byId("server-alert").hidden,
  alertText: byId("server-alert-text").textContent,
});

(async () => {
  const out = {};
  await settle();
  out.statusAtStart = serverStatus();
  out.constants = evaluate(`({ thresholds: thresholds(), levels: VERDICT_LEVELS, note: VERDICT_NOTE })`);

  // ── 규칙: 서버(verdict.py)가 내는 판정을 화면이 읽은 모습 ──
  const shown = (verdict) => evaluate(`computeVerdict(${JSON.stringify({ verdict })})`);
  const verdictOf = (ip, ipClass) => {
    const sources = {};
    for (const name of enabled) if (FIXTURES[ip][name]) sources[name] = FIXTURES[ip][name];
    return shown(serverVerdict(ipClass || "public", ipClass ? {} : sources, enabled));
  };
  out.rules = {};
  for (const ip of Object.keys(FIXTURES)) out.rules[ip] = verdictOf(ip);
  out.rules.private = verdictOf("8.8.8.8", "private");
  out.rules.reserved = verdictOf("8.8.8.8", "reserved");
  out.rules.oneSourceStillComing = shown(serverVerdict("public", { virustotal: FIXTURES["5.5.5.5"].virustotal }, enabled));
  out.rules.skippedSources = shown(serverVerdict("public", {
    internetdb: ok(idb([])), dnsbl: { ok: false, skipped: "ipv6_unsupported" }, virustotal: { ok: false, skipped: "no_api_key" }, abuseipdb: ok(abuse(0)),
  }, enabled));
  // 서버가 준 것이 판정 모양이 아니면 화면은 지어내지 않고 "조회 중"으로 둔다.
  out.rules.garbage = [null, "danger", { level: "safe" }, { level: "danger", evidence: "x", missing: [1, "a"], reason: 3 }].map(shown);
  // 키가 없는 설치: 평판 소스 둘은 판정에 빠진다.
  setSources(SOURCES.filter((name) => !["virustotal", "abuseipdb"].includes(name)));
  out.rules.noKeysQuiet = verdictOf("8.8.8.8");
  out.rules.noKeysListed = verdictOf("3.3.3.3");
  setSources(SOURCES);
  // 주의 항목 필터는 서버 판정을 그대로 따른다: 필터에 걸리는 것 = 위험·주의.
  out.attentionMatchesVerdict = Object.keys(FIXTURES).map((ip) => {
    const verdict = serverVerdict("public", FIXTURES[ip], enabled);
    const item = JSON.stringify({ result: { ip, ip_class: "public", sources: FIXTURES[ip], verdict } });
    return evaluate(`batchNeedsAttention(${item})`) === ["danger", "warn"].includes(verdict.level);
  });

  // ── 단일 조회: 도착하는 중에는 "조회 중", 끝난 뒤 판정 ──
  gate("5.5.5.5");
  await lookup("5.5.5.5");
  out.singlePending = verdictLine();
  gates["5.5.5.5"].open();
  await settle();
  out.singleDanger = verdictLine();
  await lookup("3.3.3.3");
  out.singleWarn = verdictLine();
  out.singleWarnBadges = summaryBody().children.find((node) => node.className === "badge-row").children.map((badge) => badge.textContent);
  await lookup("8.8.8.8");
  out.singleNone = verdictLine();
  await lookup("2.2.2.2");
  out.singleUnknown = verdictLine();
  await lookup("192.168.0.1");
  out.singlePrivate = verdictLine();
  await lookup("9.9.9.9");
  out.singleHostile = verdictLine();

  // ── IP 특징 배지: 상단 띠와 요약 카드 ──
  out.traitsQuiet = { band: traitsOf(byId("band-traits")), hidden: byId("band-traits").hidden };
  await lookup("192.168.0.1");
  out.traitsPrivate = traitsOf(byId("band-traits"));
  await lookup("6.6.6.7");
  out.traits = {
    band: traitsOf(byId("band-traits")), hidden: byId("band-traits").hidden,
    summary: traitsOf(summaryBody().children.find((node) => node.className === "badge-row")),
    exported: evaluate("buildExportObject().traits"),
    csv: evaluate("buildCsv()").split("\r\n").map((line) => line.split(",")).filter((row) => row[1] === "traits").map((row) => [row[6], row[7]]),
    level: verdictLine().level,
  };

  // 내보내기 (단일): 판정과 근거가 들어가고 나머지는 그대로다.
  await lookup("3.3.3.3");
  out.singleExport = evaluate(`(() => {
    const exported = buildExportObject();
    return { keys: Object.keys(exported), verdict: exported.verdict, sourcesSame: exported.sources === state.result.sources };
  })()`);
  const csvRows = (text) => text.replace(/^﻿/, "").trim().split("\r\n").map((line) => line.split(","));
  out.singleCsv = csvRows(evaluate("buildCsv()")).filter((row, index) => index === 0 || row[1] === "verdict");

  // ── 일괄 조회: 판정 열, 그 열로 정렬, 내보내기 ──
  const INPUTS = ["8.8.8.8", "6.6.6.6", "5.5.5.5", "not-an-ip", "2.2.2.2", "192.168.0.1", "3.3.3.3", "4.4.4.4"];
  gate("6.6.6.6");
  byId("ip-input").value = INPUTS.join(" ");
  byId("lookup-form").dispatch("submit");
  await settle();
  await settle();
  out.batchRunning = batchVerdicts(); // 8.8.8.8 은 끝났고 6.6.6.6 은 조회 중, 나머지는 대기
  sortButton("verdict").click();
  out.batchRunningSorted = { rows: batchVerdicts().map((row) => row[0]), sort: ariaSort() };
  sortButton("verdict").click();
  sortButton("verdict").click();
  gates["6.6.6.6"].open();
  await settle();
  out.batchDone = batchVerdicts();
  out.batchSpans = rows().filter((tr) => tr.children.length === 4).map((tr) => [tr.children[0].textContent, tr.children[2].getAttribute("colspan")]);
  out.batchTraits = rows().filter((tr) => tr.children.length > 4).map((tr) => {
    const cell = tr.children.find((td) => td.className === "col-asn");
    const row = cell.children.find((child) => child.className.split(" ").includes("trait-row"));
    return [tr.children[0].textContent, row ? traitsOf(row).map((trait) => trait[0]) : []];
  });
  out.batchTraitCell = traitsOf(evaluate(`batchTraits({ traits: [{ key: "tor", label: "Tor 출구", tone: "caution", basis: [] }, { key: "country", label: "DE" }, { key: 5 }, null, { key: "x", label: "${HOSTILE.replace(/"/g, '\\"')}", tone: "weird" }] })`)).map((trait) => trait.slice(0, 3));
  out.batchNoTraits = evaluate("batchTraits({ traits: [{ key: 'country', label: 'DE' }] })");
  out.batchHead = byId("batch-head").children.map((th) => th.getAttribute("data-column")).slice(0, 3);
  out.batchCycle = [];
  for (let i = 0; i < 3; i += 1) {
    sortButton("verdict").click();
    out.batchCycle.push({ ips: rows().map((tr) => tr.children[0].textContent), sort: ariaSort(), view: byId("batch-view-status").textContent });
  }
  byId("batch-attention").checked = true;
  byId("batch-attention").dispatch("change");
  out.batchAttention = rows().map((tr) => tr.children[0].textContent);
  blobs.length = 0;
  byId("batch-json").click();
  byId("batch-csv").click();
  const json = JSON.parse(blobs[0].text);
  out.batchJson = json.results.map((result) => [result.ip, result.verdict.level, result.verdict.label, result.verdict.evidence, result.verdict.missing, result.verdict.reason]);
  out.batchJsonExtras = { thresholds: json.results[0].verdict.thresholds, note: json.results[0].verdict.note };
  out.batchCsv = csvRows(blobs[1].text).filter((row) => row[1] === "verdict").map((row) => [row[0], row[2], row[5], row[6], row[7]]);

  // ── 서버 상태: 평소에는 점 하나, 끊기면 경고, 돌아오면 사라진다 ──
  out.statusConnected = serverStatus();
  network = "down";
  await lookup("8.8.8.8");
  out.statusDown = serverStatus();
  out.verdictWhileDown = verdictLine(); // 소스가 모두 "연결할 수 없음"으로 끝났다 — "조회 중"에 머물면 안 된다
  out.recheckScheduled = evaluate("server.timer !== null");
  byId("server-recheck").click(); // 아직 끊겨 있다
  await settle();
  out.statusStillDown = serverStatus();
  network = "up";
  byId("server-recheck").click();
  await settle();
  out.statusBack = serverStatus();
  out.recheckStopped = evaluate("server.timer === null && server.down === false");
  // 앱을 다시 켜서 토큰이 바뀐 경우: 서버는 답하지만 요청을 거부한다.
  network = "down";
  await lookup("8.8.8.8");
  network = "rejected";
  byId("server-recheck").click();
  await settle();
  out.statusRejected = serverStatus();
  network = "up";

  out.hostileAsText = out.singleHostile.text.includes("<img") === false; // engines 의 문자열은 숫자가 아니면 버린다
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
