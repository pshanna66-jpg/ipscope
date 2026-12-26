"use strict";
// 화면 시험의 가짜 서버가 쓰는 판정. 따로 흉내 내지 않고 진짜 verdict.py 를 불러 계산한다 —
// 그래서 화면 시험이 보는 판정은 실제 서버가 내는 것과 같다. 같은 입력은 한 번만 계산한다.
const path = require("path");
const { spawnSync } = require("child_process");

const ROOT = path.join(__dirname, "..");
const PYTHON = process.env.IPSCOPE_TEST_PYTHON || "python3";
const CODE = [
  "import json, sys",
  "import traits",
  "import verdict",
  "import config",
  "ask = json.load(sys.stdin)",
  "if ask['what'] == 'config':",
  "    out = {'thresholds': config.VERDICT_THRESHOLDS, 'levels': verdict.LEVELS, 'sources': list(verdict.SOURCES), 'note': verdict.NOTE}",
  "elif ask['what'] == 'traits':",
  "    out = traits.compute(ask['ip_class'], ask['sources'])",
  "else:",
  "    out = verdict.compute(ask['ip_class'], ask['sources'], ask['enabled'], stored=ask['stored'])",
  "json.dump(out, sys.stdout)",
].join("\n");

const seen = new Map();
function ask(question) {
  const key = JSON.stringify(question);
  if (!seen.has(key)) {
    const env = Object.assign({}, process.env);
    for (const name of Object.keys(env)) if (name.startsWith("IPSCOPE_VERDICT_")) delete env[name];
    const run = spawnSync(PYTHON, ["-c", CODE], { cwd: ROOT, input: key, encoding: "utf-8", env });
    if (run.status !== 0) throw new Error(`verdict.py 실행 실패: ${run.stderr}`);
    seen.set(key, run.stdout);
  }
  return JSON.parse(seen.get(key));
}

// /api/config 의 verdict 항목.
const verdictConfig = () => ask({ what: "config" });
// verdict.compute 그대로. sources: {소스 이름: 결과}, enabled: 켜져 있는 소스 이름.
const compute = (ipClass, sources, enabled, stored) =>
  ask({ what: "verdict", ip_class: ipClass, sources: sources || {}, enabled: enabled || [], stored: stored === true });

// traits.compute 그대로 (IP 특징 배지).
const traits = (ipClass, sources) => ask({ what: "traits", ip_class: ipClass, sources: sources || {} });

// 서버의 장부(Ledger) 흉내: 가짜 서버가 내놓은 소스 결과를 IP별로 적어 두고 그것으로 판정한다.
function makeLedger() {
  const items = {};
  return {
    put(ip, name, result) {
      (items[ip] || (items[ip] = {}))[name] = result;
    },
    verdict(ip, ipClass, enabled) {
      return compute(ipClass, items[ip] || {}, enabled, false);
    },
    traits(ip, ipClass) {
      return traits(ipClass, items[ip] || {});
    },
  };
}

module.exports = { verdictConfig, compute, traits, makeLedger };

// 가짜 서버(fetch 흉내)에 판정을 붙인다: /api/config 에 verdict 항목을 더하고, 소스 답을 장부에 적고,
// POST /api/verdict 에 그 장부로 계산한 판정을 돌려준다.
// options: enabled() 켜져 있는 소스 이름, classOf(ip) IP 분류, before(url, init) 먼저 끼어들 답(끊김·거부 흉내), log(text).
function withVerdict(inner, options) {
  const ledger = makeLedger();
  const reply = (status, payload) => ({ status, json: async () => payload });
  return async function fakeFetch(url, init) {
    if (url === "/api/verdict") {
      if (options.log) options.log(`${init.method} ${url}`);
      const early = options.before ? await options.before(url, init) : undefined;
      if (early) return early;
      const ip = JSON.parse(init.body).ip;
      const ipClass = options.classOf ? options.classOf(ip) : "public";
      return reply(200, { ok: true, ip, ip_class: ipClass, verdict: ledger.verdict(ip, ipClass, options.enabled()), traits: ledger.traits(ip, ipClass) });
    }
    const answer = await inner(url, init);
    if (answer.status !== 200) return answer;
    const payload = await answer.json();
    if (url === "/api/config") return reply(200, Object.assign({ verdict: verdictConfig(), traits: { note: "소스가 그렇게 분류했다는 뜻이며 틀릴 수 있습니다." } }, payload));
    if (url.startsWith("/api/source/")) {
      ledger.put(JSON.parse(init.body).ip, decodeURIComponent(url.split("/").pop()), payload);
    }
    return reply(200, payload);
  };
}

module.exports.withVerdict = withVerdict;
