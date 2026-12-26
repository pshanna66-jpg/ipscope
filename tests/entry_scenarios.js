"use strict";
// tests/test_hardening.py 가 node 로 실행한다: node entry_scenarios.js <external|direct>
// 다른 사이트의 링크로 열린 페이지(external)는 주소의 ?ip= 를 입력창에 채우기만 하고 조회하지 않는지 본다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Node, document, byId } = require("./fake_dom");
const { withVerdict, compute: serverVerdict } = require("./fake_verdict");

const entry = process.argv[2];
document.querySelector = (selector) => ({ content: selector.includes("ipscope-entry") ? entry : "test-token" });
const requests = [];
async function fakeFetch(url, init) {
  const body = init.body ? JSON.parse(init.body) : {};
  requests.push(`${init.method} ${url}${body.ip ? ` ${body.ip}` : ""}`);
  const reply = (status, payload) => ({ status, json: async () => payload });
  if (url === "/api/config") {
    return reply(200, {
      ok: true, sources: ["internetdb"], keys: {}, deeplinks: [], pivot_links: {}, scan_scopes: [],
      batch: { max_ips: 50, passive_only: true }, quota: {}, quota_limits: {}, cache: { enabled: false, ttl_seconds: 0 }, nmap: { available: false },
    });
  }
  if (url === "/api/recent") return reply(200, { ok: true, enabled: false, limit: 15, items: [] });
  if (url === "/api/classify") return reply(200, { ok: true, ip: body.ip, ip_class: "public" });
  return reply(200, { ok: true, ip: body.ip, ip_class: "public", origin: "passive", cached: false, indicators: [], data: { found: true, ports: [], vulns: [], cpes: [], hostnames: [], tags: [] } });
}
const location = { pathname: "/", search: "?ip=10.0.0.1&ip=10.0.0.2" };
const history = { pushState(_s, _t, url) { location.search = url.includes("?") ? url.slice(url.indexOf("?")) : ""; } };
const listeners = {};
byId("results").hidden = true;
byId("batch").hidden = true;
byId("scan-modal").hidden = true;
byId("entry-note").hidden = true;
const context = vm.createContext({
  document, Node, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController, URLSearchParams,
  fetch: withVerdict(fakeFetch, { enabled: () => ["internetdb"] }), location, history, navigator: {},
  addEventListener: (type, listener) => (listeners[type] = listeners[type] || []).push(listener),
});
context.window = context;
for (const file of ["retry.js", "app.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", file), "utf-8"), context, { filename: file });
}
const settle = async () => {
  for (let i = 0; i < 40; i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const lookups = () => requests.filter((line) => line.includes("/api/source/") || line.includes("/api/classify")).length;
const snapshot = () => ({
  lookups: lookups(), input: byId("ip-input").value, noteHidden: byId("entry-note").hidden, note: byId("entry-note").textContent,
  welcome: !byId("welcome").hidden, batch: !byId("batch").hidden, results: !byId("results").hidden,
});

async function main() {
  const out = {};
  await settle();
  out.opened = snapshot();
  byId("lookup-form").dispatch("submit"); // 사람이 "조회"를 누른다
  await settle();
  out.submitted = snapshot();
  const before = lookups();
  location.search = "?ip=10.0.0.3"; // 이 앱 안에서 뒤로·앞으로 가기
  for (const listener of listeners.popstate || []) listener({});
  await settle();
  out.popstate = { asked: lookups() - before, results: !byId("results").hidden, noteHidden: byId("entry-note").hidden };
  process.stdout.write(JSON.stringify(out));
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
