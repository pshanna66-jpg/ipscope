"use strict";
// tests/test_bulk_scan.py 가 node 로 실행한다. static/app.js + static/bulk.js 를 가짜 DOM·가짜 서버 위에서 돌려
// 대량 포트 스캔 화면을 확인한다: 확인 창을 거쳐야만 시작하는지, 서버 값이 글자로만 들어가는지 등. 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, document, byId } = require("./fake_dom");
const { withVerdict } = require("./fake_verdict");

const HOSTILE = '<img src=x onerror="alert(1)">';
const server = {
  available: true,
  requests: [],
  bodies: [],
  job: null, // { status, hostsDone, hosts: [...], cancelRequested }
  busyWith: null,
};
const reply = (status, payload) => ({ status, json: async () => payload });
const classOf = (ip) => (ip.startsWith("10.") ? "private" : ip.startsWith("127.") ? "reserved" : "public");

function snapshot(after) {
  const job = server.job;
  return {
    ok: job.status !== "error", job_id: "job1", origin: "active", engine: "go", scope: "common", ports: 30, status: job.status,
    progress: { done: job.hostsDone * 30, total: job.total * 30 }, hosts_done: job.hostsDone, hosts_total: job.total, private: job.private,
    open_hosts: job.hosts.length, hosts: job.hosts.slice(after), partial: job.partial || [], next: job.hosts.length, cancel_requested: job.cancelRequested,
    started_at: "2026-12-26T00:00:00Z", finished_at: job.status === "running" ? null : "2026-12-26T00:01:00Z", error: job.error || null,
  };
}

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  server.requests.push(`${init.method} ${url}`);
  server.bodies.push(body);
  if (url === "/api/config") {
    return reply(200, {
      ok: true, sources: ["internetdb"], keys: {}, deeplinks: [], pivot_links: {}, scan_scopes: [{ name: "common", label: "Common", ports: 30 }],
      batch: { max_ips: 50, passive_only: true }, quota: {}, quota_limits: {}, cache: { enabled: false, ttl_seconds: 0 }, nmap: { available: false },
      bulk_scan: { available: server.available, max_ips: 5, scopes: [{ name: "common", label: "Common", ports: 30 }, { name: "top100", label: "Top 100", ports: 100 }] },
    });
  }
  if (url === "/api/recent") return reply(200, { ok: true, enabled: false, limit: 15, items: [] });
  if (url === "/api/classify") return reply(200, { ok: true, ip: body.ip, ip_class: "public" });
  if (url === "/api/bulk-scan/check") {
    const bad = body.ips.filter((ip) => !/^[0-9.]+$/.test(ip));
    if (bad.length) return reply(400, { ok: false, error: `올바른 IP 주소가 아닌 항목이 ${bad.length}개 있음`, reason: "invalid", items: bad });
    if (body.ips.length > 5) return reply(400, { ok: false, error: "IP 가 너무 많음 (한 번에 최대 5개)", reason: "too_many", items: [] });
    const ports = body.scope === "top100" ? 100 : 30;
    return reply(200, {
      ok: true, available: true, scope: body.scope, ports, hosts_total: body.ips.length, total: body.ips.length * ports,
      private: body.ips.filter((ip) => classOf(ip) === "private").length,
    });
  }
  if (url === "/api/bulk-scan") {
    if (server.busyWith) return reply(409, { ok: false, error: "이미 진행 중인 대량 스캔이 있음", job_id: server.busyWith });
    if (body.confirm !== true) return reply(400, { ok: false, error: "확인 없음" });
    server.job = { status: "running", total: body.ips.length, private: 0, hostsDone: 0, hosts: [], cancelRequested: false };
    return reply(202, { ok: true, job_id: "job1", status: "running", scope: body.scope, ports: 30, hosts_total: body.ips.length, total: body.ips.length * 30, private: 0 });
  }
  if (url.startsWith("/api/bulk-scan/job1")) {
    if (!server.job) return reply(404, { ok: false, error: "스캔 작업을 찾을 수 없음" });
    if (init.method === "DELETE") {
      server.job.cancelRequested = true;
      server.job.status = "cancelled";
      return reply(200, snapshot(0));
    }
    return reply(200, snapshot(Number(url.split("after=")[1] || 0)));
  }
  return reply(200, { ok: true, ip: body.ip, ip_class: "public", origin: "passive", cached: false, indicators: [], data: { found: true, ports: [], vulns: [], cpes: [], hostnames: [], tags: [] } });
}

const blobs = [];
for (const id of ["results", "batch", "scan-modal", "bulk-modal", "bulk-status", "bulk-result", "bulk-error", "bulk-error-items", "bulk-unavailable", "bulk-more"]) byId(id).hidden = true;
const context = vm.createContext({
  document, Node, console, clearTimeout, setInterval, clearInterval, AbortController, URLSearchParams,
  setTimeout: (fn, ms) => setTimeout(fn, Math.min(ms, 2)), // 1초 간격의 진행 확인을 기다리지 않는다
  fetch: withVerdict(fakeFetch, { enabled: () => ["internetdb"] }),
  Blob: class {
    constructor(parts) {
      this.text = parts.join("");
    }
  },
  URL: { createObjectURL: (blob) => (blobs.push(blob), "blob:fake"), revokeObjectURL() {} },
  location: { pathname: "/", search: "" }, history: { pushState() {} }, navigator: {},
  addEventListener() {},
});
context.window = context;
for (const file of ["retry.js", "app.js", "bulk.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", file), "utf-8"), context, { filename: file });
}
const evaluate = (code) => vm.runInContext(code, context);
const settle = async (rounds) => {
  for (let i = 0; i < (rounds || 60); i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const starts = () => server.requests.filter((line) => line === "POST /api/bulk-scan").length;
const panel = () => ({
  summary: byId("bulk-summary").textContent, unavailableHidden: byId("bulk-unavailable").hidden,
  inputDisabled: byId("bulk-input").disabled, startDisabled: byId("bulk-start").disabled,
  error: byId("bulk-error").hidden ? null : byId("bulk-error").textContent,
  errorItems: byId("bulk-error-items").hidden ? [] : byId("bulk-error-items").children.map((li) => li.textContent),
  modalOpen: !byId("bulk-modal").hidden, statusHidden: byId("bulk-status").hidden, text: byId("bulk-text").textContent, percent: byId("bulk-percent").textContent,
  cancelHidden: byId("bulk-cancel").hidden, resultHidden: byId("bulk-result").hidden, resultText: byId("bulk-result-text").textContent,
  exportDisabled: [byId("bulk-json").disabled, byId("bulk-csv").disabled],
  rows: byId("bulk-rows").children.map((tr) => tr.children.map((td) => td.textContent)),
});
const prepare = async (text, scope) => {
  byId("bulk-input").value = text;
  byId("bulk-input").dispatch("input");
  if (scope) byId("bulk-scope").value = scope;
  byId("bulk-start").click();
  await settle();
};
const agree = (checked) => {
  byId("bulk-modal-agree").checked = checked;
  byId("bulk-modal-agree").dispatch("change");
};

(async () => {
  const out = {};
  // ── 엔진이 없는 설치 ──
  server.available = false;
  await evaluate("refreshQuota()");
  await settle();
  out.unavailable = panel();
  byId("bulk-start").click();
  await settle();
  out.unavailableRequests = server.requests.filter((line) => line.includes("bulk-scan")).length;

  // ── 엔진이 있는 설치 ──
  server.available = true;
  await evaluate("refreshQuota()");
  await settle();
  out.available = panel();
  out.scopes = byId("bulk-scope").children.map((option) => [option.getAttribute("value"), option.textContent]);
  byId("bulk-scope").value = "common";

  await prepare("");
  out.empty = panel();
  await prepare(`8.8.8.8, ${HOSTILE} example.com`);
  out.invalid = panel();
  await prepare("1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5 1.1.1.6");
  out.tooMany = { panel: panel(), count: byId("bulk-count").textContent };
  out.startsBeforeConfirm = starts();

  // ── 확인 창 ──
  await prepare("8.8.8.8\n1.1.1.1, 10.0.0.5 8.8.8.8");
  out.modal = {
    open: !byId("bulk-modal").hidden, hosts: byId("bulk-modal-hosts").textContent, scope: byId("bulk-modal-scope").textContent,
    total: byId("bulk-modal-total").textContent, internal: byId("bulk-modal-internal").hidden ? null : byId("bulk-modal-internal").textContent,
    confirmDisabled: byId("bulk-modal-confirm").disabled, agreeChecked: byId("bulk-modal-agree").checked, count: byId("bulk-count").textContent,
  };
  byId("bulk-modal-confirm").dispatch("click"); // 꺼진 버튼을 억지로 눌러도
  await settle();
  out.startsWithoutAgree = starts();
  byId("bulk-modal-cancel").click();
  out.afterCancel = { modalOpen: !byId("bulk-modal").hidden, starts: starts() };
  agree(true); // 창을 닫은 뒤에는 체크해도 실행할 요청이 없다
  byId("bulk-modal-confirm").dispatch("click");
  await settle();
  out.startsAfterClosedModal = starts();

  // ── 실행 → 진행 → 완료 ──
  await prepare("8.8.8.8\n1.1.1.1, 10.0.0.5 8.8.8.8");
  out.agreeResetOnReopen = byId("bulk-modal-agree").checked;
  agree(true);
  out.confirmEnabledAfterAgree = !byId("bulk-modal-confirm").disabled;
  byId("bulk-modal-confirm").click();
  await settle();
  out.startBody = server.bodies[server.requests.lastIndexOf("POST /api/bulk-scan")];
  out.running = panel();
  server.job.hostsDone = 2;
  server.job.hosts = [
    { ip: "8.8.8.8", ip_class: "public", open: [{ port: 53, latency_ms: 3.1 }, { port: 443, latency_ms: 4 }] },
    { ip: HOSTILE, ip_class: HOSTILE, open: [{ port: 80, latency_ms: 1 }, { port: "81" }, { port: 70000 }] },
    { ip: "9.9.9.9", open: "nope" }, { ip: 5, open: [] }, null,
  ];
  server.job.partial = [{ ip: "10.0.0.5", ip_class: "private", open: [{ port: 22, latency_ms: 0.5 }] }, { ip: "7.7.7.7", open: [] }, null];
  await wait(30);
  await settle();
  out.midway = panel();
  out.pollUsesAfter = server.requests.filter((line) => line.startsWith("GET /api/bulk-scan/job1")).slice(-1)[0];
  server.job.hostsDone = 3;
  server.job.hosts.push({ ip: "10.0.0.5", ip_class: "private", open: [{ port: 22, latency_ms: 0.5 }] });
  server.job.partial = [];
  server.job.status = "done";
  await wait(30);
  await settle();
  out.done = panel();
  const pollsAtDone = server.requests.length;
  await wait(30);
  out.pollingStopped = server.requests.length === pollsAtDone;
  blobs.length = 0;
  byId("bulk-json").click();
  byId("bulk-csv").click();
  out.json = JSON.parse(blobs[0].text);
  out.csv = blobs[1].text.replace(/^﻿/, "").trim().split("\r\n");
  out.csvFormulaGuard = evaluate(`(() => { const keep = bulk.hosts; bulk.hosts = [{ ip: "=cmd()", ip_class: "public", ports: [1] }]; const text = bulkCsv(); bulk.hosts = keep; return text; })()`).split("\r\n")[1];

  // 결과의 IP 를 누르면 그 IP 를 패시브로 조회한다 (스캔 요청은 없다).
  const before = server.requests.length;
  byId("bulk-rows").dispatch("click", { target: { closest: () => ({ getAttribute: () => "8.8.8.8" }) } });
  await settle();
  const after = server.requests.slice(before);
  out.rowClick = { input: byId("ip-input").value, lookups: after.filter((line) => line.includes("/api/source/")).length, scans: after.filter((line) => line.includes("scan")).length };

  // ── 취소 ──
  server.job = null;
  await prepare("8.8.8.8 1.1.1.1");
  agree(true);
  byId("bulk-modal-confirm").click();
  await settle();
  byId("bulk-cancel").click();
  await settle();
  await wait(20);
  out.cancelled = panel();
  out.cancelRequest = server.requests.includes("DELETE /api/bulk-scan/job1");

  // ── 이미 돌고 있는 작업이 있으면 새로 시작하지 않고 이어서 보여 준다 ──
  server.job = { status: "running", total: 4, private: 0, hostsDone: 1, hosts: [{ ip: "4.4.4.4", ip_class: "public", open: [{ port: 80, latency_ms: 1 }] }], cancelRequested: false };
  server.busyWith = "job1";
  await prepare("8.8.8.8");
  agree(true);
  byId("bulk-modal-confirm").click();
  await settle();
  await wait(20);
  await settle();
  out.adopted = panel();
  server.job.status = "error";
  server.job.error = `엔진 오류 ${HOSTILE}`;
  await wait(30);
  await settle();
  out.failed = panel();

  // ── 화면을 새로 열었을 때: 서버에 남아 있는 작업을 이어 받는다 (한 번만) ──
  server.busyWith = null;
  server.job = {
    status: "cancelled", total: 4, private: 0, hostsDone: 1, cancelRequested: true,
    hosts: [{ ip: "4.4.4.4", ip_class: "public", open: [{ port: 80, latency_ms: 1 }] }, { ip: "5.5.5.5", ip_class: "public", open: [{ port: 22, latency_ms: 1 }], partial: true }],
  };
  evaluate(`bulk.seq += 1; bulk.jobId = null; bulk.snapshot = null; bulk.hosts = []; bulk.partial = []; bulk.resumed = false; state.config.bulk_scan.job_id = "job1"; renderBulk();`);
  await settle();
  await wait(20);
  await settle();
  out.resumed = panel();
  out.resumedExport = evaluate("bulkExport().hosts.map((host) => host.complete)");
  out.resumedCsv = evaluate("bulkCsv()").split("\r\n")[2];
  const pollsBefore = server.requests.length;
  evaluate(`bulk.jobId = null; renderBulk();`);
  await settle();
  out.resumeOnlyOnce = server.requests.length === pollsBefore;

  out.hostileAsText = JSON.stringify(out).includes("<img") && true; // 글자로는 남아 있고 (요소로 만들어지면 fake_dom 이 예외를 낸다)
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
