"use strict";
// tests/test_custom_ports.py 가 node 로 실행한다. 포트 직접 입력 화면: 입력칸 표시, 확인 창, 서버로 보내는 값.
// 실제 네트워크는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, document, byId } = require("./fake_dom");

const requests = [];
let classify = null; // 다음 /api/classify 응답 [status, body]
byId("scan-modal").hidden = true;

async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : null;
  requests.push({ line: `${init.method} ${url}`, body });
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (url === "/api/recent") return reply(200, { ok: true, enabled: true, limit: 15, items: [] });
  if (url === "/api/config") {
    return reply(200, {
      ok: true, sources: [], keys: {}, deeplinks: [], pivot_links: {}, batch: { max_ips: 50, passive_only: true },
      scan_scopes: [{ name: "common", label: "Common", ports: 30 }], custom_scan: { name: "custom", label: "직접 입력" },
    });
  }
  if (url === "/api/classify") return reply(...classify);
  if (url === "/api/scan") return reply(202, { ok: true, job_id: "job1", total: 102 });
  if (url === "/api/scan/job1") {
    return reply(200, {
      ok: true, status: "done", scope: "custom", port_spec: "3306,8000-8100", progress: { done: 102, total: 102 },
      started_at: new Date().toISOString(), finished_at: new Date().toISOString(), indicators: [], ports: [],
    });
  }
  return reply(200, { ok: true, verdict: null, traits: [] });
}

const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController, fetch: fakeFetch,
  Blob: class {}, URL: { createObjectURL: () => "blob:fake", revokeObjectURL() {} }, navigator: {}, addEventListener() {},
});
context.window = context;
for (const file of ["retry.js", "app.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", file), "utf-8"), context, { filename: file });
}
const settle = async () => {
  await new Promise((resolve) => setTimeout(resolve, 30));
  for (let i = 0; i < 30; i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const choose = (scope) => {
  byId("scan-scope").value = scope;
  byId("scan-scope").dispatch("change");
  return byId("scan-ports").hidden;
};
const submit = async (ports) => {
  byId("ip-input").value = "8.8.8.8";
  byId("scan-ports").value = ports;
  byId("lookup-form").dispatch("submit");
  await settle();
};
const modal = () => ({
  open: !byId("scan-modal").hidden,
  scope: byId("modal-scope").textContent,
  slow: byId("modal-slow").hidden ? null : byId("modal-slow").textContent,
});
const bodies = (line) => requests.filter((item) => item.line === line).map((item) => item.body);

(async () => {
  const out = {};
  await settle();
  out.options = byId("scan-scope").children.map((option) => option.textContent);
  out.hiddenWhenPassive = choose("custom");
  byId("active-toggle").checked = true;
  byId("active-toggle").dispatch("change");
  out.hiddenForCommon = choose("common");
  out.hiddenForCustom = choose("custom");

  classify = [400, { ok: false, error: "포트는 1–65535 사이여야 함" }];
  await submit("70000");
  out.bad = { modal: modal().open, error: byId("form-error").textContent, scans: bodies("POST /api/scan").length };

  const ok = (ports) => [200, { ok: true, ip: "8.8.8.8", ip_class: "public", ports }];
  classify = ok({ spec: "1-65535", count: 65535, max_seconds: 984 });
  await submit("1-65535");
  out.full = modal();
  byId("modal-cancel").click();

  classify = ok({ spec: "3306,8000-8100", count: 102, max_seconds: 3 });
  await submit("3306, 8000-8100");
  out.custom = modal();
  out.scansBeforeConfirm = bodies("POST /api/scan").length;
  byId("modal-confirm").click();
  await settle();
  out.classifyBody = bodies("POST /api/classify").pop();
  out.scanBodies = bodies("POST /api/scan");
  out.statusText = byId("scan-text").textContent;
  out.csv = vm.runInContext("buildCsv()", context);

  // 정해진 범위로 돌아가면 입력칸에 남은 포트를 보내지 않는다.
  choose("common");
  classify = [200, { ok: true, ip: "8.8.8.8", ip_class: "public" }];
  await submit("3306");
  out.commonModal = modal();
  byId("modal-confirm").click();
  await settle();
  out.commonClassify = bodies("POST /api/classify").pop();
  out.commonScan = bodies("POST /api/scan").pop();
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
