"use strict";

// 서버가 페이지에 넣어 준 세션 토큰. 모든 /api/* 요청에 헤더로 실어 보낸다.
const TOKEN = document.querySelector('meta[name="ipscope-token"]').content;
const REQUEST_TIMEOUT_MS = 20000;
const SCAN_POLL_MS = 400;
// 요청 한도 재시도 규칙(횟수·최대 대기 상한)은 static/retry.js 에 있다. 단일·새로 조회·일괄이 함께 쓴다.
const Retry = window.IPScopeRetry;

const SOURCE_LABELS = {
  internetdb: "Shodan InternetDB", rdap: "RDAP", ipapi: "ip-api", dnsbl: "DNSBL",
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", portscan: "내 스캔",
};
// 평판 소스: API 키가 있을 때만 서버가 켜 준다. 키가 없으면 외부 링크 버튼으로 대체한다.
const REPUTATION_SOURCES = ["virustotal", "abuseipdb"];
const PASSIVE_SOURCES = ["internetdb", "rdap", "ipapi", "dnsbl", ...REPUTATION_SOURCES];
const REPUTATION_SHORT = { virustotal: "VT", abuseipdb: "AbuseIPDB" };
// 판정은 서버가 계산한다(verdict.py). 화면은 /api/verdict 가 준 결과를 보여 주기만 하고, 기준값도 서버 설정
// (/api/config 의 verdict.thresholds)에서 받아 쓴다 — 평판 뱃지의 주의 색과 안내 문구에만 쓰인다.
function thresholds() {
  return (state.config && state.config.verdict && state.config.verdict.thresholds) || {};
}
// 판정 단계. "신호가 없다"는 것이 문제없다는 뜻은 아니므로 그런 뜻의 낱말은 쓰지 않는다.
// rank 는 일괄 조회 표의 정렬 순서(클수록 심각). "조회 중"은 아직 판정이 아니다.
const VERDICT_LEVELS = {
  danger: { label: "위험", rank: 3 },
  warn: { label: "주의", rank: 2 },
  none: { label: "특이 신호 없음", rank: 1 },
  unknown: { label: "판단 불가", rank: 0 },
  pending: { label: "조회 중", rank: null },
};
const VERDICT_NOTE = "참고용 판정입니다. 수집된 신호만으로 기계적으로 매긴 것이며, 신호가 없다는 것이 안전을 보증하지 않습니다.";
// 판정에 쓰는 소스와, 근거·빠진 소스 목록에 적는 이름.
const VERDICT_SOURCES = { virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", dnsbl: "블랙리스트", internetdb: "추정 CVE" };
const SKIP_TEXT = {
  private_ip: "사설 IP — 외부 조회를 하지 않습니다",
  reserved_ip: "루프백·예약 대역 — 조회 대상이 아닙니다",
  disabled: "설정에서 꺼져 있음",
  no_api_key: "API 키 없음",
  ipv6_unsupported: "IPv6 주소는 DNSBL 조회를 지원하지 않음",
};
// 포트 번호로 짐작한 통상 서비스 이름. 실제 확인된 값이 아니다.
const PORT_NAMES = {
  21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
  123: "ntp", 135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
  445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql",
  1521: "oracle", 2375: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
  6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
};

const state = {
  config: null,
  seq: 0, // 조회 번호. 이전 조회의 늦은 응답을 버리는 데 쓴다.
  result: null, // 내보내기 대상 객체 (스펙 5장 결과 객체)
  pending: new Set(),
  scan: null, // 능동 스캔의 최신 폴링 응답
  scanJobId: null,
  scanPortsKey: "", // 포트 목록이 바뀌었을 때만 카드를 다시 그리려고 기억해 둔다
  scanRefused: false,
  modalRequest: null,
  batch: null, // 여러 IP 일괄 조회 상태 (패시브 전용)
  // 일괄 조회 표를 보는 방법. 표시만 바꾼다 — batch.items(조회 순서·내보내기 대상)는 건드리지 않는다.
  batchView: { sortKey: null, sortDir: null, attentionOnly: false, errorOnly: false },
  waiting: {}, // 요청 한도에 걸려 자동 재시도를 기다리는 소스: { 이름: { attempt, seconds, until } }
  waitTimers: new Set(),
  waitTicker: null,
};

// ── DOM 도구 ─────────────────────────────────────────────────────────
// 외부에서 온 값(배너, 인증서 필드, RDAP 문자열 등)은 텍스트 노드로만 화면에 들어간다.
function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = String(value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

const $ = (id) => document.getElementById(id);

function externalLink(url, label, className) {
  return h("a", { href: url, target: "_blank", rel: "noopener noreferrer", class: className }, label, " ↗");
}

function skeleton(lines) {
  const box = h("div", { class: "skeleton", "aria-busy": "true", "aria-label": "불러오는 중" });
  for (let i = 0; i < lines; i += 1) box.append(h("span", { class: "skeleton-line" }));
  return box;
}

function fillCard(id, meta, ...nodes) {
  const card = $(id);
  card.querySelector(".card-body").replaceChildren(...nodes.flat().filter(Boolean));
  const metaBox = card.querySelector(".card-meta");
  if (metaBox) metaBox.replaceChildren(...[meta].flat().filter(Boolean));
}

// ── 시각 표기 ────────────────────────────────────────────────────────
// 화면에는 짧게 쓰고(오늘이면 "07:11", 다른 날이면 "12. 13. 23:33"), 정확한 시각은 title 로 남긴다.
// 내보내기 파일에는 서버가 준 값(fetched_at)이 그대로 들어간다 — 여기 함수들은 표시에만 쓴다.
function pad2(value) {
  return String(value).padStart(2, "0");
}

function formatShortTime(iso, now) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const today = now === undefined ? new Date() : new Date(now);
  const clock = `${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  return date.toDateString() === today.toDateString() ? clock : `${date.getMonth() + 1}. ${date.getDate()}. ${clock}`;
}

// 날짜와 초까지 적은 정확한 시각 (title 용): "2026. 12. 13. 23:33:05"
function formatExactTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const day = `${date.getFullYear()}. ${date.getMonth() + 1}. ${date.getDate()}.`;
  return `${day} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

function formatAge(iso, now) {
  const base = now === undefined ? Date.now() : new Date(now).getTime();
  const minutes = Math.round((base - new Date(iso).getTime()) / 60000);
  if (!Number.isFinite(minutes)) return "";
  if (minutes < 1) return "방금 전";
  if (minutes < 60) return `${minutes}분 전`;
  const hours = Math.floor(minutes / 60);
  if (hours >= 24) return `${Math.floor(hours / 24)}일 전`;
  const rest = minutes % 60;
  return rest ? `${hours}시간 ${rest}분 전` : `${hours}시간 전`;
}

function formatDate(iso) {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? String(iso) : date.toLocaleDateString("ko-KR");
}

function dot(active) {
  return h("span", { class: `dot ${active ? "dot-active" : "dot-passive"}`, "aria-hidden": "true" });
}

// 출처 뱃지: 실시간(내 스캔)과 캐시·제3자를 색으로 구분한다.
function originBadge(result) {
  const active = result.origin === "active";
  // "로컬 캐시"는 이 앱이 저장해 둔 이전 조회 결과다. 시각은 그 결과를 실제로 받아 온 때.
  const label = active ? "실시간" : result.cached ? "로컬 캐시" : "제3자";
  const cachedHit = !active && result.cached;
  const time = formatShortTime(result.fetched_at);
  // 캐시에서 온 결과는 얼마나 묵은 것인지도 함께 적는다.
  const suffix = time ? (cachedHit ? ` · ${time} 조회 (${formatAge(result.fetched_at)})` : ` · ${time}`) : "";
  return h(
    "span",
    {
      class: `badge ${active ? "badge-active" : "badge-passive"} badge-origin`,
      "data-cached": cachedHit ? "true" : null,
      title: time ? `${formatExactTime(result.fetched_at)} ${active ? "스캔" : "조회"}` : null,
    },
    dot(active),
    `${label} · ${SOURCE_LABELS[result.source] || result.source}${suffix}`
  );
}

function failureText(result) {
  if (result.skipped) return `생략 — ${SKIP_TEXT[result.skipped] || result.skipped}`;
  const reason = result.error || "알 수 없는 오류";
  // 요청 한도에 걸렸지만 자동 재시도를 하지 않은(그만둔) 경우, 그 이유를 덧붙인다.
  if (result.retry_stopped === "too_long") {
    return `조회 불가 (${reason} · 대기가 길어 자동 재시도하지 않음 — 약 ${Retry.formatWait(result.retry_after)} 뒤에 다시 조회하세요)`;
  }
  if (result.retry_stopped === "exhausted") {
    return `조회 불가 (${reason} · ${Retry.MAX_RETRIES}번 시도했지만 한도가 풀리지 않음)`;
  }
  return `조회 불가 (${reason})`;
}

// ── 요청 한도 대기 표시 ──────────────────────────────────────────────
// 한도에 걸린 소스의 자리에 남은 시간을 보여 준다. 1초마다 이 글자만 바꾸고 카드는 다시 그리지 않는다.
function waitText(info, short) {
  const left = Math.max(0, Math.ceil((info.until - Date.now()) / 1000));
  if (left <= 0) return short ? "다시 시도 중…" : "요청 한도 대기 끝 — 다시 시도하는 중…";
  return short
    ? `한도 대기 ${left}초`
    : `요청 한도 대기 중 — ${left}초 후 자동 재시도 (${info.attempt + 1}/${Retry.MAX_RETRIES}번째 시도)`;
}

function waitNotice(name, short) {
  const info = state.waiting[name];
  if (!info) return null;
  return h(
    short ? "span" : "p",
    { class: "rate-wait", "data-source": name, "data-until": info.until, "data-attempt": info.attempt, "data-short": short ? "1" : null },
    waitText(info, short)
  );
}

// 아직 응답이 없는 소스의 자리: 한도 대기 중이면 남은 시간, 아니면 스켈레톤.
function loading(name, lines) {
  return waitNotice(name, false) || skeleton(lines);
}

function tickWaits() {
  for (const node of document.querySelectorAll(".rate-wait")) {
    const info = { until: Number(node.dataset.until), attempt: Number(node.dataset.attempt) };
    node.textContent = waitText(info, node.dataset.short === "1");
  }
  if (Object.keys(state.waiting).length === 0 && state.waitTicker !== null) {
    clearInterval(state.waitTicker);
    state.waitTicker = null;
  }
}

// 취소할 수 있는 대기. cancelWaits() 가 불리면 이 약속은 끝나지 않고 버려진다.
function waitSleep(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      state.waitTimers.delete(timer);
      resolve();
    }, ms);
    state.waitTimers.add(timer);
  });
}

// 다른 조회를 시작할 때: 이전 조회의 한도 대기를 모두 취소한다. 대기 뒤의 재요청도 나가지 않는다.
function cancelWaits() {
  for (const timer of state.waitTimers) clearTimeout(timer);
  state.waitTimers.clear();
  state.waiting = {};
  tickWaits();
}

function unavailable(result) {
  return h("p", { class: result.skipped ? "muted" : "unavailable" }, failureText(result));
}

function chips(values, className) {
  return h("ul", { class: "chips" }, values.map((value) => h("li", { class: `chip ${className || ""}` }, value)));
}

function definitionList(rows) {
  const list = h("dl", { class: "kv" });
  for (const [label, value] of rows) {
    if (value === null || value === undefined || value === "") continue;
    list.append(h("dt", null, label), h("dd", null, value));
  }
  return list;
}

// 넓은 화면에서 두 열로 나뉘는 키-값 목록 (WHOIS)
function wideList(rows) {
  const list = definitionList(rows);
  list.className = "kv kv-wide";
  return list;
}

// ── 서버 호출 ────────────────────────────────────────────────────────
async function api(path, options) {
  const opts = options || {};
  const headers = { "X-IPScope-Token": TOKEN };
  const controller = new AbortController();
  const init = { method: opts.method || "GET", headers, signal: controller.signal };
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(path, init);
    markServer(true);
    let body = null;
    try {
      body = await response.json();
    } catch (error) {
      body = null;
    }
    if (!body || typeof body !== "object") body = { ok: false, error: "응답을 읽을 수 없음" };
    return { status: response.status, body };
  } catch (error) {
    const aborted = error && error.name === "AbortError";
    if (!aborted) markServer(false); // 시간 초과는 느린 소스일 수도 있어 끊김으로 보지 않는다
    const message = aborted ? "시간 초과" : "서버에 연결할 수 없음";
    return { status: 0, body: { ok: false, error: message } };
  } finally {
    clearTimeout(timer);
  }
}

// ── 서버 상태 ────────────────────────────────────────────────────────
// 상단 바의 점과 짧은 글자("서버 연결됨" / "연결 끊김")다. 자세한 문구는 title 과 화면 낭독기용 글자에 있고,
// 연결이 끊기면 상단 바 아래에 경고를 낸다.
const SERVER_RECHECK_MS = 5000;
const server = { down: false, timer: null };

function setStatus(text, stateName) {
  const el = $("status");
  el.dataset.state = stateName;
  el.setAttribute("title", text);
  setTextIfChanged($("status-text"), text);
  setTextIfChanged($("status-label"), stateName === "ok" ? "서버 연결됨" : stateName === "error" ? "연결 끊김" : "확인 중…");
  const failed = stateName === "error";
  setTextIfChanged($("server-alert-text"), failed ? text : "");
  $("server-alert").hidden = !failed;
}

// 모든 /api 요청의 성패로 연결 상태를 안다. 끊긴 동안에는 몇 초마다 다시 확인하고, 돌아오면 경고를 거둔다.
function markServer(up) {
  if (up === !server.down) return;
  server.down = !up;
  if (server.timer !== null) clearTimeout(server.timer);
  server.timer = null;
  if (up) {
    setStatus("서버 연결됨", "ok");
    return;
  }
  setStatus("서버에 연결할 수 없습니다. IPScope 앱(python app.py)이 켜져 있는지 확인하세요. 다시 연결되면 이 경고는 사라집니다.", "error");
  server.timer = setTimeout(recheckServer, SERVER_RECHECK_MS);
}

function recheckServer() {
  if (server.timer !== null) clearTimeout(server.timer);
  server.timer = null;
  return loadConfig().then(() => {
    if (server.down && server.timer === null) server.timer = setTimeout(recheckServer, SERVER_RECHECK_MS);
  });
}

function loadConfig() {
  return api("/api/config").then(({ status, body }) => {
    if (status === 200 && body.ok) {
      state.config = body;
      const select = $("scan-scope");
      const chosen = select.value;
      select.replaceChildren(
        ...(body.scan_scopes || []).map((scope) => h("option", { value: scope.name }, `${scope.label} (${scope.ports}개 포트)`)),
        ...(body.custom_scan ? [h("option", { value: body.custom_scan.name }, `포트 ${body.custom_scan.label}`)] : [])
      );
      if (chosen && [...(body.scan_scopes || []), body.custom_scan].some((scope) => scope && scope.name === chosen)) select.value = chosen;
      syncMode();
      setStatus("서버 연결됨", "ok");
    } else if (status !== 0) {
      // 서버는 답했지만 이 페이지를 받아 주지 않는다 (앱을 다시 켜서 세션 토큰이 바뀐 경우 등).
      setStatus(`서버가 요청을 거부했습니다 (${body.error || `HTTP ${status}`}). 페이지를 새로고침하세요.`, "error");
    }
    renderQuota(); // 첫 화면의 상태판과, 결과 화면에 작게 적힌 남은 한도를 새 값으로 바꾼다
  });
}

// ── 하루 한도 (남은 호출 횟수) ───────────────────────────────────────
// 수치는 서버가 센 값(/api/config 의 quota)이다. 한도가 있는 소스의 응답이 올 때마다 다시 받아 온다.
const QUOTA_TITLE = "이 앱이 최근 24시간 동안 센 호출 수 기준입니다. 캐시에서 꺼낸 결과는 세지 않습니다.";
const quotaSync = { busy: false, again: false };

function quotaInfo(name) {
  const quota = (state.config && state.config.quota) || {};
  if (typeof quota[name] !== "number") return null;
  const total = (state.config.quota_limits || {})[name];
  return { left: quota[name], total: typeof total === "number" ? total : null };
}

function quotaText(info) {
  const number = (value) => Math.round(value).toLocaleString("ko-KR");
  return info.total === null ? `${number(info.left)}회` : `${number(info.left)}/${number(info.total)}회`;
}

// "남은 하루 한도 — VirusTotal 478/480회 · AbuseIPDB 949/950회". 한도가 있는 소스가 없으면 null.
function quotaLine(tag) {
  const names = Object.keys(SOURCE_LABELS).filter((name) => quotaInfo(name));
  if (!names.length) return null;
  const line = h(tag, { class: "quota-line muted small", title: QUOTA_TITLE }, "남은 하루 한도 — ");
  names.forEach((name, index) => {
    const info = quotaInfo(name);
    if (index) line.append(" · ");
    line.append(h("span", { class: "quota-item", "data-quota": name, "data-empty": info.left <= 0 ? "true" : null }, `${SOURCE_LABELS[name]} ${quotaText(info)}`));
  });
  return line;
}

function renderQuota() {
  renderWelcome();
  $("batch-quota").replaceChildren(...[state.config ? quotaLine("span") : null].filter(Boolean));
  if (state.config && state.result) renderReputation();
}

// 여러 소스가 잇달아 끝나도 요청은 한 번에 하나만 보낸다. 도중에 또 불리면 끝난 뒤 한 번 더 받는다.
function refreshQuota() {
  if (quotaSync.busy) {
    quotaSync.again = true;
    return Promise.resolve();
  }
  quotaSync.busy = true;
  return loadConfig().then(() => {
    quotaSync.busy = false;
    if (!quotaSync.again) return undefined;
    quotaSync.again = false;
    return refreshQuota();
  });
}

// 한도를 쓰는 소스가 실제로 서버를 거쳐 답했을 때만 다시 센다 (캐시에서 온 답은 한도를 쓰지 않는다).
function quotaTouched(name, status, body) {
  return status !== 0 && quotaInfo(name) !== null && !(body && body.cached === true);
}

// ── 첫 화면: 사용 안내(index.html 에 고정) + 소스 상태판 ─────────────
// 상태판은 /api/config 가 알려 준 것만 쓴다. 키는 등록 여부(true/false)만 오고 값은 오지 않는다.
const BOARD_SOURCES = [
  { name: "internetdb", about: "열린 포트 · 추정 CVE" },
  { name: "rdap", about: "등록 정보 (WHOIS)" },
  { name: "ipapi", about: "위치 · ASN · 호스팅 여부" },
  { name: "dnsbl", about: "스팸 블랙리스트 등재" },
  { name: "virustotal", about: "보안 엔진 탐지 수", keyed: true },
  { name: "abuseipdb", about: "악용 신고 점수", keyed: true },
  { name: "greynoise", label: "GreyNoise", about: "인터넷 스캐너 여부", keyed: true, linkOnly: true },
];

function formatDuration(seconds) {
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}분`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (!rest && hours >= 48 && hours % 24 === 0) return `${hours / 24}일`;
  return rest ? `${hours}시간 ${rest}분` : `${hours}시간`;
}

// 상태는 색만이 아니라 글자(켜짐 / 꺼짐 / 키 없음 …)로 적는다.
function boardRow(item, label, about, stateName, stateText, details) {
  return h(
    "li",
    { "data-item": item, "data-state": stateName },
    h("span", { class: "board-name" }, label, about ? h("span", { class: "board-about" }, about) : null),
    h("span", { class: "badge board-state" }, stateText),
    h("span", { class: "board-detail" }, details.filter(Boolean).join(" · "))
  );
}

function boardSourceRow(entry) {
  const config = state.config;
  const label = entry.label || SOURCE_LABELS[entry.name] || entry.name;
  const hasKey = Boolean(config.keys && config.keys[entry.name] === true);
  const row = (stateName, stateText, ...details) => boardRow(entry.name, label, entry.about, stateName, stateText, details);
  if (entry.linkOnly) {
    return row("link", "링크 전용", hasKey ? "키 등록됨" : "키 없음", "아직 연동되지 않아 외부 링크로만 확인합니다");
  }
  if (config.sources.includes(entry.name)) {
    const info = quotaInfo(entry.name);
    return row(
      info && info.left <= 0 ? "empty" : "on",
      info && info.left <= 0 ? "한도 소진" : "켜짐",
      entry.keyed ? "키 등록됨" : "키 불필요",
      info ? `하루 한도 남은 횟수 ${quotaText(info)}` : null
    );
  }
  if (entry.keyed && !hasKey) return row("nokey", "키 없음", "아래 \"API 키\"에서 넣으면 켜집니다 — 지금은 외부 링크로 대체");
  return row("off", "꺼짐", "설정에서 꺼 둠");
}

// 접어 둔 상태판의 한 줄 요약: "소스 6/6 켜짐 · VT 남은 한도 478/480회 · Abuse 남은 한도 949/950회"
const BOARD_SHORT = { virustotal: "VT", abuseipdb: "Abuse" };
function boardSummaryText(config) {
  const countable = BOARD_SOURCES.filter((entry) => !entry.linkOnly);
  const on = countable.filter((entry) => config.sources.includes(entry.name)).length;
  const parts = [`소스 ${on}/${countable.length} 켜짐`];
  for (const name of REPUTATION_SOURCES) {
    const info = quotaInfo(name);
    if (info) parts.push(`${BOARD_SHORT[name]} 남은 한도 ${quotaText(info)}`);
    else if (!config.sources.includes(name)) parts.push(`${BOARD_SHORT[name]} ${config.keys && config.keys[name] === true ? "꺼짐" : "키 없음"}`);
  }
  return parts.join(" · ");
}

function renderWelcome() {
  syncHome();
  const board = $("source-board");
  const config = state.config;
  if (!config) {
    const text = server.down ? "서버 설정을 불러오지 못했습니다. 연결되면 다시 표시됩니다." : "불러오는 중…";
    board.replaceChildren(h("li", { class: "muted", "data-state": server.down ? "error" : "loading" }, text));
    setTextIfChanged($("board-summary"), server.down ? "불러오지 못함" : "불러오는 중…");
    return;
  }
  setTextIfChanged($("board-summary"), boardSummaryText(config));
  renderKeys();
  if (typeof renderBulk === "function") renderBulk(); // 대량 포트 스캔 칸 (bulk.js)
  const cache = config.cache || {};
  const nmap = Boolean(config.nmap && config.nmap.available);
  board.replaceChildren(
    ...BOARD_SOURCES.map(boardSourceRow),
    cache.enabled
      ? boardRow("cache", "캐시", "저장해 둔 결과 재사용", "on", "사용 중", [
          `같은 IP는 ${formatDuration(cache.ttl_seconds)} 동안 저장해 둔 결과를 씁니다`, "\"새로 조회\"로 건너뜁니다",
        ])
      : boardRow("cache", "캐시", "저장해 둔 결과 재사용", "off", "꺼짐", ["매번 새로 조회합니다"]),
    nmap
      ? boardRow("nmap", "nmap", "전체 포트 능동 스캔", "on", "사용 가능", ["능동 스캔 범위에서 고를 수 있습니다"])
      : boardRow("nmap", "nmap", "전체 포트 능동 스캔", "off", "사용 불가", ["nmap을 찾지 못함 — 전체 포트는 포트 직접 입력에 1-65535를 적어 스캔할 수 있습니다"]),
    // 서버의 Python 이 TLS 1.3 을 못 쓸 때만 나오는 경고 줄
    config.tls13 === false
      ? boardRow("tls13", "TLS 1.3", "능동 스캔의 인증서 수집", "empty", "미지원", [
          "이 Python 은 TLS 1.3 을 지원하지 않아, TLS 1.3 전용 서버의 인증서를 읽지 못합니다", "Python 3.12 이상으로 실행하세요",
        ])
      : null
  );
}

// ── API 키 넣기 (첫 화면) ────────────────────────────────────────────
// 키 값은 저장 요청에만 실어 보내고, 보낸 뒤에는 입력칸을 비운다. 서버는 값을 돌려주지 않는다.
// 줄은 한 번만 만들고 그 뒤로는 상태 글자만 바꾼다 — 화면이 다시 그려져도 쓰던 입력이 지워지지 않게.
const keyRows = {};
const keyPanel = { opened: false };
function keyStateText(config, slot) {
  if (!(config.keys && config.keys[slot.name] === true)) return "없음";
  return slot.stored ? "등록됨" : "등록됨 (.env)";
}

function buildKeyRow(slot) {
  const input = h("input", {
    type: "password", class: "key-input", autocomplete: "off", spellcheck: "false", maxlength: "200",
    placeholder: "API 키 붙여넣기", "aria-label": `${slot.label} API 키`,
  });
  const save = h("button", { type: "button", class: "button button-small button-primary" }, "저장");
  const remove = h("button", { type: "button", class: "button button-small" }, "지우기");
  const badge = h("span", { class: "badge board-state" });
  const note = h("span", { class: "muted small key-message", role: "status" });
  save.addEventListener("click", () => saveKey(slot.name));
  remove.addEventListener("click", () => removeKey(slot.name));
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") saveKey(slot.name);
  });
  const row = h(
    "li",
    { "data-key": slot.name },
    h("span", { class: "board-name" }, slot.label, h("span", { class: "board-about" }, externalLink(slot.signup, "키 발급받기"))),
    badge,
    h("span", { class: "key-form" }, input, save, remove),
    note
  );
  keyRows[slot.name] = { row, input, save, remove, badge, note };
  return row;
}

function renderKeys() {
  const config = state.config;
  const list = $("key-list");
  if (!config || !Array.isArray(config.key_slots)) return;
  if (config.key_slots.some((slot) => !keyRows[slot.name])) list.replaceChildren(...config.key_slots.map(buildKeyRow));
  const parts = [];
  for (const slot of config.key_slots) {
    const entry = keyRows[slot.name];
    const has = Boolean(config.keys && config.keys[slot.name] === true);
    entry.row.dataset.state = has ? "on" : "nokey";
    setTextIfChanged(entry.badge, keyStateText(config, slot));
    entry.remove.hidden = !slot.stored;
    entry.input.setAttribute("placeholder", has ? "새 키로 바꾸려면 붙여넣기" : "API 키 붙여넣기");
    parts.push(`${slot.label} ${has ? "등록됨" : "없음"}`);
  }
  setTextIfChanged($("keys-summary"), parts.join(" · "));
  // 키가 하나도 없는 첫 실행에서는 펼쳐서 보여 준다 (한 번만 — 사용자가 접으면 그대로 둔다).
  if (!keyPanel.opened) {
    keyPanel.opened = true;
    if (config.key_slots.every((slot) => !(config.keys && config.keys[slot.name] === true))) $("keys-panel").setAttribute("open", "");
  }
}

function keyMessage(name, text, isError) {
  const entry = keyRows[name];
  entry.note.textContent = text;
  entry.note.dataset.state = isError ? "error" : "ok";
}

async function saveKey(name) {
  const entry = keyRows[name];
  const value = entry.input.value.trim();
  if (!value) {
    keyMessage(name, "키를 붙여 넣은 뒤 저장을 누르세요.", true);
    return;
  }
  entry.save.disabled = true;
  const { status, body } = await api(`/api/keys/${encodeURIComponent(name)}`, { method: "PUT", body: { key: value } });
  entry.save.disabled = false;
  if (status === 200 && body.ok) {
    entry.input.value = "";
    keyMessage(name, "저장했습니다. 이제 조회하면 이 서비스의 수치가 함께 나옵니다.", false);
    await loadConfig();
  } else {
    keyMessage(name, `저장하지 못했습니다 — ${body.error || `HTTP ${status}`}`, true);
  }
}

async function removeKey(name) {
  const entry = keyRows[name];
  entry.remove.disabled = true;
  const { status, body } = await api(`/api/keys/${encodeURIComponent(name)}`, { method: "DELETE" });
  entry.remove.disabled = false;
  if (status === 200 && body.ok) {
    keyMessage(name, "지웠습니다.", false);
    await loadConfig();
  } else {
    keyMessage(name, `지우지 못했습니다 — ${body.error || `HTTP ${status}`}`, true);
  }
}

// 첫 화면은 결과 화면(단일·일괄)이 하나도 없을 때만 보인다.
const home = { shown: null, recentSeq: 0 };
function syncHome() {
  const show = $("results").hidden && $("batch").hidden;
  $("welcome").hidden = !show;
  document.body.dataset.view = show ? "home" : "results"; // 첫 화면에서는 검색창이 가운데 크게 놓인다 (style.css)
  if (show && home.shown !== true) loadRecent(); // 첫 화면이 다시 나올 때마다 목록을 새로 받는다
  home.shown = show;
}

// ── 최근 조회 목록 ───────────────────────────────────────────────────
// 서버의 캐시 스냅샷에서 가져온다(/api/recent). 브라우저 저장소에는 아무것도 남기지 않는다.
function loadRecent() {
  home.recentSeq += 1;
  const seq = home.recentSeq;
  return api("/api/recent").then(({ status, body }) => {
    if (seq === home.recentSeq) renderRecent(status === 200 && body.ok ? body : null, body.error);
  });
}

function recentRow(item) {
  // 그때 저장된 결과로 계산한 판정. 캐시에는 공인 IP의 성공 결과만 들어 있다.
  const verdict = computeVerdict(item);
  const when = item.last_fetched_at;
  const button = h(
    "button",
    { type: "button", class: "recent-item", title: verdictDetailText(verdict) || null },
    h("span", { class: "recent-ip mono" }, item.ip),
    verdictBadge(verdict),
    h("span", { class: "recent-time muted small", title: formatExactTime(when) || null }, formatShortTime(when) ? `${formatShortTime(when)} (${formatAge(when)})` : "시각 모름")
  );
  button.addEventListener("click", () => lookupAgain(item.ip));
  return h("li", { "data-ip": item.ip, "data-level": verdict.level }, button);
}

function renderRecent(body, error) {
  const message = (stateName, text) => [h("li", { class: "muted", "data-state": stateName }, text)];
  let rows;
  if (!body) rows = message("error", `최근 조회 목록을 불러오지 못했습니다 (${error || "알 수 없는 오류"}).`);
  else if (!body.enabled) rows = message("disabled", "캐시가 꺼져 있어 최근 조회 목록이 없습니다. 캐시를 켜면 조회한 IP가 이 PC에 저장되고 여기에 나옵니다.");
  else {
    const items = (Array.isArray(body.items) ? body.items : []).filter((item) => item && typeof item.ip === "string");
    rows = items.length ? items.map(recentRow) : message("empty", "아직 조회한 IP가 없습니다.");
  }
  $("recent-list").replaceChildren(...rows);
}

// 목록에서 고른 IP: 입력창에 넣고 "조회"를 누른 것과 똑같이 처리한다 (능동 스캔은 여전히 확인 창을 거친다).
function lookupAgain(ip) {
  $("ip-input").value = ip;
  onSubmit();
}

// ── 주소(?ip=)와 조회를 맞춘다 ───────────────────────────────────────
// 조회할 때마다 주소를 ?ip=… 로 바꿔 북마크·뒤로 가기가 되게 한다. 주소에는 IP만 들어간다 —
// 세션 토큰이나 능동 스캔 여부는 넣지도 읽지도 않는다.
const ADDRESS_MAX_CHARS = 4000; // 입력창의 maxlength 와 같다
// 이 페이지에 어떻게 들어왔는지 서버가 적어 준 값(Sec-Fetch-Site 기준). "external" 이면 다른 사이트의
// 링크·리다이렉트로 열린 것이라, 주소의 IP 를 입력창에 채우기만 하고 조회는 사람이 누르게 한다.
const ENTRY_META = document.querySelector('meta[name="ipscope-entry"]');
const ENTRY_EXTERNAL = Boolean(ENTRY_META) && ENTRY_META.content === "external";
const ENTRY_NOTE = "외부 링크로 들어왔습니다 — 자동으로 조회하지 않았습니다. 입력창의 IP를 확인한 뒤 \"조회\"를 누르세요.";

function addressIps() {
  if (!window.location || typeof URLSearchParams === "undefined") return null;
  return new URLSearchParams(window.location.search).getAll("ip").join(",").slice(0, ADDRESS_MAX_CHARS);
}

function writeAddress(tokens) {
  if (!window.location || !window.history) return;
  const query = tokens.length ? `?ip=${tokens.map(encodeURIComponent).join(",")}` : "";
  const target = window.location.pathname + query;
  if (window.location.pathname + window.location.search !== target) window.history.pushState(null, "", target);
}

// 주소의 IP를 조회한다 (페이지를 열 때, 뒤로·앞으로 갈 때). 입력창에 넣어 평소와 같은 검증을 거치게 하고,
// 항상 패시브로만 조회한다. 능동 스캔은 체크박스와 확인 창을 직접 거쳐야만 시작된다.
// options.initial: 페이지를 처음 열 때. 뒤로·앞으로 가기(popstate)는 이 앱 안에서의 이동이라 그대로 조회한다.
function applyAddress(options) {
  const text = addressIps();
  if (text === null) return;
  if (state.modalRequest) closeModal();
  resetMode(); // 화면의 모드 표시도 "패시브 전용"으로 맞춘다
  const tokens = parseIpList(text);
  if (!tokens.length) {
    if (state.result || state.batch || !$("results").hidden || !$("batch").hidden) goHome({ fromAddress: true });
    return;
  }
  $("ip-input").value = tokens.join(", ");
  if (options && options.initial === true && ENTRY_EXTERNAL) {
    $("entry-note").textContent = ENTRY_NOTE;
    $("entry-note").hidden = false;
    return;
  }
  submitTokens(tokens, { fromAddress: true });
}

// ── 달라진 점: 새로 받은 결과와 직전 스냅샷의 비교 (스펙 13.7 변경 추적의 화면 표시 부분) ──
// 서버는 실제로 새로 받은 성공 결과에만 previous(직전 스냅샷 또는 null)를 붙여 준다.
// 화면 표시에만 쓰므로 결과 객체에는 넣지 않고 따로 둔다 — 내보내기에 섞이지 않는다.
const PREVIOUS = new WeakMap(); // 결과 객체 → { 소스 이름: { fetched_at, data } | null }
const CHANGE_LIST_MAX = 10;

function keepPrevious(result, name, body) {
  const known = PREVIOUS.get(result) || {};
  delete known[name]; // 같은 소스를 다시 받았으면 예전 비교 대상은 버린다
  if (!body || typeof body !== "object" || !("previous" in body)) return body;
  known[name] = body.previous !== null && typeof body.previous === "object" ? body.previous : null;
  PREVIOUS.set(result, known);
  const rest = Object.assign({}, body);
  delete rest.previous;
  return rest;
}

function listText(values) {
  const shown = values.slice(0, CHANGE_LIST_MAX).join(", ");
  return values.length > CHANGE_LIST_MAX ? `${shown} 외 ${values.length - CHANGE_LIST_MAX}건` : shown;
}

// 목록 두 개의 차이를 "추가"와 "사라짐" 항목으로 적는다. 어느 한쪽이 목록이 아니면 비교하지 않는다.
function diffList(items, label, before, after, numeric) {
  if (!Array.isArray(before) || !Array.isArray(after)) return;
  const sorted = (values) => [...new Set(values.map(String))].sort(numeric ? (a, b) => Number(a) - Number(b) : undefined);
  const old = sorted(before);
  const now = sorted(after);
  const added = now.filter((value) => !old.includes(value));
  const removed = old.filter((value) => !now.includes(value));
  if (added.length) items.push({ kind: "added", text: `${label} 추가: ${listText(added)}` });
  if (removed.length) items.push({ kind: "removed", text: `${label} 사라짐: ${listText(removed)}` });
}

function diffValue(items, label, before, after, unit) {
  const usable = (value) => (typeof value === "number" && Number.isFinite(value)) || (typeof value === "string" && value !== "");
  if (!usable(before) || !usable(after) || before === after) return;
  items.push({ kind: "changed", text: `${label}: ${before}${unit || ""} → ${after}${unit || ""}` });
}

// 소스별 비교 규칙: (직전 data, 지금 data, 항목 목록). 둘 다 성공한 결과일 때만 불린다.
const CHANGE_RULES = {
  internetdb(before, after, items) {
    const lists = (data) => (data.found === false ? { ports: [], vulns: [], hostnames: [] } : data);
    diffList(items, "열린 포트", lists(before).ports, lists(after).ports, true);
    diffList(items, "추정 CVE", lists(before).vulns, lists(after).vulns);
    diffList(items, "호스트명", lists(before).hostnames, lists(after).hostnames);
  },
  virustotal(before, after, items) {
    const counted = (data) => data.found === true && data.analyzed === true;
    if (counted(before) && counted(after)) {
      diffValue(items, "VirusTotal 악성", before.malicious, after.malicious);
      diffValue(items, "VirusTotal 의심", before.suspicious, after.suspicious);
    } else if (counted(before) !== counted(after)) {
      const text = (data) => (counted(data) ? `악성 ${data.malicious} · 의심 ${data.suspicious}` : "분석 기록 없음");
      items.push({ kind: "changed", text: `VirusTotal: ${text(before)} → ${text(after)}` });
    }
  },
  abuseipdb(before, after, items) {
    const score = (data) => (typeof data.score === "number" ? Math.round(data.score) : null);
    diffValue(items, "AbuseIPDB 점수", score(before), score(after), "%");
  },
  dnsbl(before, after, items) {
    if (!Array.isArray(before) || !Array.isArray(after)) return;
    const listed = [];
    const cleared = [];
    for (const entry of after) {
      const old = before.find((item) => item && entry && item.list === entry.list);
      // 어느 한쪽이 조회 불가(error)였던 목록은 변화로 치지 않는다.
      if (!old || !["listed", "clean"].includes(old.status) || !["listed", "clean"].includes(entry.status)) continue;
      if (old.status !== entry.status) (entry.status === "listed" ? listed : cleared).push(String(entry.list));
    }
    if (listed.length) items.push({ kind: "added", text: `블랙리스트 새로 등재: ${listText(listed)}` });
    if (cleared.length) items.push({ kind: "removed", text: `블랙리스트 등재 해제: ${listText(cleared)}` });
  },
  ipapi(before, after, items) {
    diffValue(items, "ASN", before.as, after.as);
    diffValue(items, "조직", before.org, after.org);
    diffValue(items, "역방향 DNS", before.reverse, after.reverse);
  },
};

// { state, items[], since, compared[], first[], cached[] }
//   none: 새로 받은 결과가 없어 비교하지 않음 · first: 이전 기록 없음 · same: 달라진 것 없음 · changed: 달라짐
function computeChanges(result) {
  const known = (result && PREVIOUS.get(result)) || {};
  const isObject = (value) => value !== null && typeof value === "object";
  const sources = result ? result.sources : {};
  // 실제로 새로 받은 성공 결과만 비교 대상이다. 캐시에서 꺼낸 것과 조회 불가였던 것은 빠진다.
  const fresh = Object.keys(CHANGE_RULES).filter((name) => {
    const item = sources[name];
    return name in known && item && item.ok === true && item.cached !== true && isObject(item.data);
  });
  const cached = Object.keys(CHANGE_RULES).filter((name) => sources[name] && sources[name].ok === true && sources[name].cached === true);
  const compared = fresh.filter((name) => known[name] && isObject(known[name].data));
  const first = fresh.filter((name) => !compared.includes(name));
  const base = { items: [], since: null, compared, first, cached };
  if (!fresh.length) return Object.assign(base, { state: "none" });
  if (!compared.length) return Object.assign(base, { state: "first" });
  for (const name of compared) CHANGE_RULES[name](known[name].data, sources[name].data, base.items);
  // 비교한 직전 스냅샷 가운데 가장 최근 시각
  const times = compared.map((name) => known[name].fetched_at).filter((value) => !Number.isNaN(new Date(value).getTime()));
  base.since = times.sort((a, b) => new Date(b).getTime() - new Date(a).getTime())[0] || null;
  return Object.assign(base, { state: base.items.length ? "changed" : "same" });
}

function renderChanges() {
  const box = $("changes");
  const result = state.result;
  const cacheOn = Boolean(state.config && state.config.cache && state.config.cache.enabled);
  if (!result || !cacheOn || passiveSkipped()) {
    box.hidden = true;
    return;
  }
  const show = (stateName, summary, items, note) => {
    box.hidden = false;
    box.dataset.state = stateName;
    setTextIfChanged($("changes-summary"), summary);
    $("changes-list").replaceChildren(...items.map((item) => h("li", { "data-kind": item.kind }, item.text)));
    $("changes-list").hidden = items.length === 0;
    setTextIfChanged($("changes-note"), note || "");
    $("changes-note").hidden = !note;
  };
  if ([...state.pending].some((name) => PASSIVE_SOURCES.includes(name))) {
    show("pending", "조회가 끝나면 직전 기록과 비교합니다.", [], "");
    return;
  }
  const changes = computeChanges(result);
  const names = (list) => list.map((name) => SOURCE_LABELS[name] || name).join(", ");
  const notes = [];
  if (changes.compared.length) notes.push(`비교한 소스: ${names(changes.compared)}`);
  if (changes.first.length && changes.compared.length) notes.push(`이전 기록 없음: ${names(changes.first)}`);
  if (changes.cached.length && changes.state !== "none") notes.push(`캐시에서 꺼내 비교하지 않음: ${names(changes.cached)}`);
  const note = notes.join(" · ");
  const since = changes.since ? `${formatShortTime(changes.since)}, ${formatAge(changes.since)}` : "시각 모름";
  $("changes-summary").setAttribute("title", changes.since ? `직전 기록: ${formatExactTime(changes.since)} 조회` : "");
  if (changes.state === "none") {
    if (!changes.cached.length) {
      box.hidden = true; // 새로 받은 것도 저장해 둔 것도 없다 (전부 조회 불가)
      return;
    }
    show("none", "저장해 둔 결과를 표시 중이라 비교하지 않았습니다. \"새로 조회\"를 누르면 새로 받아 직전 기록과 비교합니다.", [], "");
  } else if (changes.state === "first") {
    show("first", "첫 조회 — 이 IP의 이전 기록이 없습니다.", [], note);
  } else if (changes.state === "same") {
    show("same", `이전 조회(${since})와 같음`, [], note);
  } else {
    show("changed", `이전 조회(${since}) 이후 달라진 점 ${changes.items.length}건`, changes.items, note);
  }
}

// 제목을 누르면 첫 화면으로 돌아간다. 하던 조회는 버리고, 진행 중인 능동 스캔은 취소한다.
function goHome(options) {
  cancelScan();
  state.seq += 1;
  cancelWaits();
  if (state.batch) state.batch.stopped = true;
  state.batch = null;
  state.result = null;
  state.pending = new Set();
  state.scan = null;
  state.scanJobId = null;
  state.scanPortsKey = "";
  state.scanRefused = false;
  $("results").hidden = true;
  $("batch").hidden = true;
  showFormError("");
  setBusy(false);
  renderWelcome();
  refreshQuota(); // 돌아올 때마다 상태판의 수치를 새로 받는다
  if (!(options && options.fromAddress)) writeAddress([]);
  $("ip-input").focus();
}

// ── 상태 읽기 ────────────────────────────────────────────────────────
function source(name) {
  return state.result ? state.result.sources[name] : undefined;
}

function isEnabled(name) {
  return state.config.sources.includes(name);
}

// 공인 IP가 아니어서(사설·루프백·예약 대역) 패시브 소스를 통째로 생략한 결과인가.
// 이때는 카드마다 "생략"을 되풀이하지 않고 안내 한 줄로 묶는다. 분류는 서버가 한 것을 그대로 쓴다.
function passiveSkipped() {
  const ipClass = state.result ? state.result.ip_class : null;
  return Boolean(ipClass) && ipClass !== "public";
}

// 그 때문에 조회하지 않은(않을) 패시브 소스 이름들. 켜져 있는 소스만 센다.
function skippedPassiveNames() {
  return state.config.sources.filter((name) => {
    const item = source(name);
    return PASSIVE_SOURCES.includes(name) && (!item || Boolean(item.skipped));
  });
}

function scanPerformed() {
  return Boolean(state.result && state.result.active_scan.performed);
}

function scanPorts() {
  return state.scan && Array.isArray(state.scan.ports) ? state.scan.ports : [];
}

function isCustomScope(name) {
  return Boolean(state.config && state.config.custom_scan && state.config.custom_scan.name === name);
}

function scopeInfo(name) {
  if (isCustomScope(name)) return state.config.custom_scan;
  return (state.config.scan_scopes || []).find((scope) => scope.name === name) || { name, label: name, ports: 0 };
}

// ── 포트/서비스 카드: InternetDB(캐시)와 내 스캔(실시간)을 한 목록에 합친다 ──
function portCard(port, passive, entry) {
  const service = entry && entry.service
    ? entry.service
    : PORT_NAMES[port]
      ? `${PORT_NAMES[port]} (통상)`
      : "서비스 미확인";
  const badges = h("div", { class: "badge-row" });
  if (entry) badges.append(h("span", { class: "badge badge-active" }, dot(true), "내 스캔"));
  if (passive) badges.append(h("span", { class: "badge badge-passive" }, dot(false), "Shodan 캐시"));

  const card = h(
    "li",
    { class: "port-card" },
    h("span", { class: "port-number mono" }, port),
    h("span", { class: "port-service" }, service)
  );
  if (entry) {
    if (entry.banner) card.append(h("span", { class: "port-banner mono" }, entry.banner));
    if (typeof entry.latency_ms === "number") {
      card.append(h("span", { class: "port-detail" }, `응답시간 ${Math.round(entry.latency_ms)} ms`));
    }
    if (entry.tls) {
      const parts = ["TLS", entry.tls.subject_cn || "CN 없음"];
      if (entry.tls.self_signed) parts.push("자체 서명");
      card.append(h("span", { class: "port-detail" }, parts.join(" · ")));
    }
    if (entry.ssh) card.append(h("span", { class: "port-detail" }, `SSH 호스트 키 · ${entry.ssh.key_type}`));
  }
  card.append(badges);
  return card;
}

function renderPorts() {
  const idb = source("internetdb");
  const idbData = idb && idb.ok && idb.data.found ? idb.data : null;
  const scanned = scanPorts();
  const scanOn = scanPerformed();
  const scanResult = source("portscan");
  const scanRunning = scanOn && !scanResult;

  const merged = new Map();
  for (const port of idbData ? idbData.ports : []) merged.set(port, { passive: true, entry: null });
  for (const entry of scanned) {
    const item = merged.get(entry.port) || { passive: false, entry: null };
    item.entry = entry;
    merged.set(entry.port, item);
  }

  // 사설·예약 대역이면 Shodan 생략은 위쪽 안내 한 줄이 이미 말한다. 여기서는 내 스캔 결과만 다룬다.
  const idbRelevant = !passiveSkipped();
  const nodes = [];
  if (scanResult && !scanResult.ok && !scanResult.data) {
    nodes.push(h("p", { class: "unavailable" }, `내 스캔: ${failureText(scanResult)}`));
  }
  if (!idbRelevant) {
    // 아무것도 적지 않는다
  } else if (idb && !idb.ok) {
    nodes.push(h("p", { class: idb.skipped ? "muted" : "unavailable" }, `Shodan InternetDB: ${failureText(idb)}`));
  } else if (idb && idb.ok && !idb.data.found) {
    nodes.push(h("p", { class: "muted" }, "Shodan에 이 IP의 기록이 없습니다."));
  } else if (!idb && !isEnabled("internetdb")) {
    nodes.push(h("p", { class: "muted" }, "Shodan InternetDB: 생략 — 설정에서 꺼져 있음"));
  }

  if (merged.size) {
    const ports = [...merged.keys()].sort((a, b) => a - b);
    nodes.push(
      h("ul", { class: "port-grid" }, ports.map((port) => portCard(port, merged.get(port).passive, merged.get(port).entry)))
    );
  } else if (idbRelevant && !idb && isEnabled("internetdb")) {
    nodes.push(loading("internetdb", 3));
  } else if (scanRunning) {
    nodes.push(h("p", { class: "muted" }, "아직 발견된 열린 포트가 없습니다."));
  } else if (idbData || (scanResult && scanResult.ok)) {
    nodes.push(h("p", { class: "muted" }, "열린 포트가 확인되지 않았습니다."));
  }
  if (idbData && idbData.cpes.length) nodes.push(h("h3", null, "CPE (Shodan 캐시)"), chips(idbData.cpes, "mono"));
  if (idbData && idbData.tags.length) nodes.push(h("h3", null, "태그 (Shodan 캐시)"), chips(idbData.tags));

  const meta = [];
  if (scanResult && scanResult.data) meta.push(originBadge(scanResult));
  if (idb && idb.ok) meta.push(originBadge(idb));
  fillCard("card-ports", meta, nodes);
}

function renderCve() {
  const result = source("internetdb");
  if (!result) {
    fillCard("card-cve", null, isEnabled("internetdb") ? loading("internetdb", 2) : h("p", { class: "muted" }, "생략 — 설정에서 꺼져 있음"));
    return;
  }
  if (!result.ok) {
    fillCard("card-cve", null, unavailable(result));
    return;
  }
  const data = result.data;
  if (!data.found) {
    fillCard("card-cve", originBadge(result), h("p", { class: "muted" }, "Shodan에 이 IP의 기록이 없습니다."));
    return;
  }
  if (!data.vulns.length) {
    fillCard("card-cve", originBadge(result), h("p", { class: "muted" }, "버전에서 추정된 취약점이 없습니다."));
    return;
  }
  const items = data.vulns.map((cve) => {
    const safe = /^CVE-\d{4}-\d{4,}$/.test(cve);
    const content = safe
      ? externalLink(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`, cve, "mono")
      : h("span", { class: "mono" }, cve);
    return h("li", { class: "chip chip-warn" }, content);
  });
  fillCard(
    "card-cve",
    originBadge(result),
    h("p", { class: "muted" }, `추정 ${data.vulns.length}건 — 소프트웨어 버전에서 유추한 값입니다.`),
    h("ul", { class: "chips" }, items)
  );
}

// ── 스캔 진행률 (제자리에서 갱신한다. 취소 버튼이 폴링마다 다시 만들어지면 클릭을 놓친다) ──
function renderScanStatus() {
  const box = $("scan-status");
  const scanResult = source("portscan");
  if (!scanPerformed() || (scanResult && !scanResult.data)) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  const scan = state.scan;
  const progress = scan && scan.progress ? scan.progress : { done: 0, total: 0 };
  const status = scan ? scan.status : "starting";
  const open = scanPorts().length;
  const scope = scopeInfo(state.result.active_scan.scope).label;
  box.dataset.state = status;

  const bar = $("scan-progress");
  bar.max = Math.max(progress.total, 1);
  bar.value = progress.done;
  bar.hidden = status !== "running" && status !== "starting";

  const cancel = $("scan-cancel");
  cancel.hidden = status !== "running";
  const cancelling = Boolean(scan && scan.cancel_requested);
  cancel.disabled = cancelling;
  cancel.textContent = cancelling ? "취소 중…" : "취소";

  let text = "스캔 시작 중…";
  if (status === "running") text = `스캔 중 · ${progress.done}/${progress.total} 포트 · 열린 포트 ${open}개`;
  else if (status === "done") text = `스캔 완료 · ${scope} ${progress.total}개 포트 확인 · 열린 포트 ${open}개`;
  else if (status === "cancelled") text = `스캔 취소됨 · ${progress.done}/${progress.total} 포트까지 확인 · 열린 포트 ${open}개`;
  else if (status === "error") text = `스캔 오류 (${(scan && scan.error) || "알 수 없는 오류"})`;
  $("scan-text").textContent = text;
}

// ── 피벗 지표 카드 (스펙 4.3): 값 + 복사 버튼 + 검색 딥링크. API 호출은 없다 ──
async function copyText(button, text) {
  let copied = false;
  try {
    await navigator.clipboard.writeText(text);
    copied = true;
  } catch (error) {
    const area = h("textarea", { class: "sr-only", readonly: true });
    area.value = text;
    document.body.append(area);
    area.select();
    try {
      copied = document.execCommand("copy");
    } catch (inner) {
      copied = false;
    }
    area.remove();
  }
  button.textContent = copied ? "복사됨" : "복사 실패";
  setTimeout(() => {
    button.textContent = "복사";
  }, 1500);
}

function pivotLinks(kind, variables) {
  const templates = (state.config.pivot_links || {})[kind] || [];
  const links = [];
  for (const template of templates) {
    if (typeof template.url !== "string" || !template.url.startsWith("https://")) continue;
    let complete = true;
    const url = template.url.replace(/\{(\w+)\}/g, (match, key) => {
      const value = variables[key];
      if (value === null || value === undefined || value === "") {
        complete = false;
        return "";
      }
      return encodeURIComponent(value); // 값은 반드시 인코딩해서 넣는다
    });
    if (complete) links.push(externalLink(url, template.label, "button button-small button-link"));
  }
  return links;
}

function pivotRow(label, value, kind, extraVariables) {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value);
  const copy = h("button", { type: "button", class: "button button-small" }, "복사");
  copy.addEventListener("click", () => copyText(copy, text));
  // 검색어 따옴표 안에 들어가는 값이라 큰따옴표는 뺀다.
  const variables = Object.assign({ value: text.replace(/"/g, "") }, extraVariables || {});
  return h(
    "div",
    { class: "pivot-row" },
    h("span", { class: "pivot-label" }, label),
    h("code", { class: "pivot-value mono" }, text),
    h("div", { class: "pivot-actions" }, copy, kind ? pivotLinks(kind, variables) : null)
  );
}

function serialDecimal(hex) {
  try {
    return /^[0-9a-f]+$/i.test(hex) ? BigInt(`0x${hex}`).toString(10) : null;
  } catch (error) {
    return null;
  }
}

function groupBy(entries, keyOf) {
  const groups = new Map();
  for (const entry of entries) {
    const key = keyOf(entry);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(entry);
  }
  return [...groups.values()];
}

function renderPivot() {
  const card = $("card-pivot");
  card.hidden = !scanPerformed();
  if (card.hidden) return;

  const ports = scanPorts();
  const certGroups = groupBy(ports.filter((entry) => entry.tls && entry.tls.sha256), (entry) => entry.tls.sha256);
  const sshGroups = groupBy(
    ports.filter((entry) => entry.ssh && entry.ssh.fingerprint_md5),
    (entry) => entry.ssh.fingerprint_md5
  );
  const portList = (group) => `포트 ${group.map((entry) => entry.port).join(", ")}`;
  const nodes = [];

  for (const group of certGroups) {
    const tls = group[0].tls;
    const title = h("h3", null, `TLS 인증서 · ${portList(group)}`, h("span", { class: "badge badge-active" }, dot(true), "내 스캔"));
    if (tls.self_signed === true) title.append(h("span", { class: "badge badge-warn" }, "자체 서명"));
    if (tls.self_signed === false) title.append(h("span", { class: "badge" }, "자체 서명 아님"));
    if (tls.is_ca) title.append(h("span", { class: "badge" }, "CA 인증서"));
    if (tls.parse_error) title.append(h("span", { class: "badge badge-warn" }, "파싱 실패 — 해시만 표시"));
    const validity = tls.not_before && tls.not_after ? `${formatDate(tls.not_before)} ~ ${formatDate(tls.not_after)}` : null;
    nodes.push(
      h(
        "section",
        { class: "pivot-group" },
        title,
        pivotRow("SHA-256", tls.sha256, "cert_sha256"),
        pivotRow("SHA-1", tls.sha1, "cert_sha1"),
        pivotRow("시리얼", tls.serial, "cert_serial", { decimal: tls.serial ? serialDecimal(tls.serial) : null }),
        pivotRow("Subject CN", tls.subject_cn, "cert_subject_cn"),
        pivotRow("Issuer CN", tls.issuer_cn, "cert_issuer_cn"),
        pivotRow("Subject", tls.subject, null),
        pivotRow("Issuer", tls.issuer, null),
        pivotRow("유효기간", validity, null),
        tls.san && tls.san.length ? h("h3", null, "SAN") : null,
        tls.san && tls.san.length ? chips(tls.san, "mono") : null
      )
    );
  }
  for (const group of sshGroups) {
    const ssh = group[0].ssh;
    nodes.push(
      h(
        "section",
        { class: "pivot-group" },
        h("h3", null, `SSH 호스트 키 · ${portList(group)} · ${ssh.key_type}`, h("span", { class: "badge badge-active" }, dot(true), "내 스캔")),
        pivotRow("MD5", ssh.fingerprint_md5, "ssh_md5"),
        pivotRow("SHA-256", ssh.fingerprint_sha256, null)
      )
    );
  }

  if (!nodes.length) {
    nodes.push(
      source("portscan")
        ? h("p", { class: "muted" }, "수집된 TLS 인증서나 SSH 호스트 키가 없습니다.")
        : skeleton(3)
    );
  }
  fillCard("card-pivot", null, nodes);
}

function renderRdap() {
  const result = source("rdap");
  if (!result) {
    fillCard("card-rdap", null, isEnabled("rdap") ? loading("rdap", 4) : h("p", { class: "muted" }, "생략 — 설정에서 꺼져 있음"));
    return;
  }
  if (!result.ok) {
    fillCard("card-rdap", null, unavailable(result));
    return;
  }
  const data = result.data;
  if (!data.found) {
    fillCard("card-rdap", originBadge(result), h("p", { class: "muted" }, "이 IP의 RDAP 기록을 찾지 못했습니다."));
    return;
  }
  const range =
    data.start_address && data.end_address ? `${data.start_address} – ${data.end_address}` : null;
  fillCard(
    "card-rdap",
    originBadge(result),
    wideList([
      ["네트워크 범위", data.cidr ? h("span", { class: "mono" }, data.cidrs.join(", ")) : null],
      ["주소 구간", range ? h("span", { class: "mono" }, range) : null],
      ["등록기관", data.registry],
      ["할당 조직", data.org],
      ["네트워크 이름", data.name],
      ["핸들", data.handle ? h("span", { class: "mono" }, data.handle) : null],
      ["유형", data.type],
      ["국가", data.country],
      ["등록일", formatDate(data.registered)],
      ["변경일", formatDate(data.changed)],
    ])
  );
}

// 블랙리스트(DNSBL, 스펙 4.1.7): 목록마다 등재 / 등재 아님 / 조회 불가 3상태.
// 127.255.255.x 같은 에러 코드는 서버가 이미 "error"로 판정해서 준다. 여기서는 등재로 바꾸지 않는다.
function dnsblStatusText(entry) {
  if (entry.status === "listed") return "등재";
  if (entry.status === "clean") return "등재 아님";
  return "조회 불가"; // 사유는 칩의 title 에 넣는다
}

function renderDnsbl() {
  const result = source("dnsbl");
  if (!result) {
    fillCard("card-dnsbl", null, isEnabled("dnsbl") ? loading("dnsbl", 3) : h("p", { class: "muted" }, "생략 — 설정에서 꺼져 있음"));
    return;
  }
  if (!result.ok) {
    fillCard("card-dnsbl", null, unavailable(result));
    return;
  }
  const entries = Array.isArray(result.data) ? result.data : [];
  const listed = entries.filter((entry) => entry.status === "listed").length;
  const failed = entries.filter((entry) => entry.status !== "listed" && entry.status !== "clean").length;
  const parts = [`${entries.length}개 목록 중 등재 ${listed}곳`];
  if (failed) parts.push(`조회 불가 ${failed}곳`);

  const items = entries.map((entry) => {
    const known = entry.status === "listed" || entry.status === "clean";
    const className = entry.status === "listed" ? "badge badge-warn" : known ? "badge" : "chip chip-caution";
    const codes = Array.isArray(entry.codes) && entry.codes.length ? entry.codes.join(", ") : entry.code;
    return h(
      "li",
      { "data-status": entry.status },
      h("span", { class: "dnsbl-name mono" }, entry.list),
      h("span", { class: className, title: known ? null : `조회 불가 사유: ${entry.detail || "알 수 없음"}` }, dnsblStatusText(entry)),
      codes ? h("span", { class: "muted small mono" }, `응답 ${codes}`) : null
    );
  });
  const nodes = [h("p", { class: "muted" }, parts.join(" · ")), h("ul", { class: "dnsbl-list" }, items)];
  if (failed) {
    nodes.push(
      h("p", { class: "muted small" }, "조회 불가는 등재 여부를 알 수 없다는 뜻입니다. 등재도, 등재 아님도 아닙니다.")
    );
  }
  fillCard("card-dnsbl", originBadge(result), nodes);
}

// ── 평판 (스펙 3.3, 4.1.4~4.1.6) ──────────────────────────────────────
// 키가 있는 소스는 수치를 화면에 바로 보여 주고, 키가 없는 소스는 외부 링크 버튼으로 대체한다.
function reputationLink(name, ip) {
  const link = (state.config.deeplinks || []).find((entry) => entry.name === name);
  if (!link || typeof link.url !== "string" || !link.url.startsWith("https://")) return null;
  return externalLink(link.url.replace("{ip}", encodeURIComponent(ip)), `${link.label}에서 보기`, "button button-small button-link rep-link");
}

function countText(count, more) {
  return count === null || count === undefined ? null : `${Math.round(count).toLocaleString("ko-KR")}${more ? "+" : ""}`;
}

// 소스 하나의 요약: { text, warn, summary, facts[] }. 호스트 요약 뱃지와 평판 카드가 같이 쓴다.
// summary 는 뱃지 옆 한 줄, facts 는 그 아래 작은 글씨로 가는 세부 내용이다.
function reputationView(name, data) {
  if (name === "virustotal") {
    if (!data.found) return { text: "기록 없음", warn: false, summary: "VirusTotal에 이 IP의 기록이 없습니다.", facts: [] };
    if (!data.analyzed) return { text: "분석 결과 없음", warn: false, summary: "", facts: [] };
    const flagged = data.malicious + data.suspicious;
    const summary = `악성 ${data.malicious} · 의심 ${data.suspicious}`;
    const facts = [`정상 ${data.harmless} · 미탐지 ${data.undetected}`];
    if (data.reputation !== null) facts.push(`커뮤니티 점수 ${data.reputation}`);
    const domains = countText(data.related_domains, data.related_domains_more);
    const files = countText(data.related_files, data.related_files_more);
    if (domains !== null) facts.push(`연결 도메인 ${domains}건`);
    if (files !== null) facts.push(`통신 샘플 ${files}건`);
    if (data.last_analysis_at) facts.push(`마지막 분석 ${formatDate(data.last_analysis_at)}`);
    return { text: `탐지 ${flagged}/${data.engines}`, warn: flagged >= (thresholds().vt_flagged_warn || 1), summary, facts, tags: data.tags };
  }
  const summary = `최근 ${data.max_age_days}일 신고 ${Math.round(data.reports).toLocaleString("ko-KR")}건`;
  const facts = [];
  if (data.distinct_users !== null) facts.push(`신고자 ${data.distinct_users}명`);
  if (data.usage_type) facts.push(data.usage_type);
  if (data.country_code) facts.push(data.country_code);
  if (data.last_reported_at) facts.push(`마지막 신고 ${formatDate(data.last_reported_at)}`);
  if (data.is_whitelisted) facts.push("화이트리스트 등재");
  if (data.is_tor) facts.push("Tor 출구 노드");
  return { text: `악용 신뢰도 ${Math.round(data.score)}%`, warn: data.score >= (thresholds().abuse_warn || 25), summary, facts };
}

function reputationRow(name, ip, noLink) {
  const entry = (state.config.deeplinks || []).find((item) => item.name === name);
  const label = h("span", { class: "rep-name" }, SOURCE_LABELS[name] || (entry && entry.label) || name);
  const link = noLink ? null : reputationLink(name, ip);
  const item = source(name);
  if (!isEnabled(name) && !item) {
    return h("li", { "data-source": name, "data-state": "link" }, label, h("span", { class: "muted" }, "API 키 없음 — 외부 링크로 확인"), link);
  }
  if (!item) {
    const wait = waitNotice(name, false);
    return h("li", { "data-source": name, "data-state": wait ? "waiting" : "loading" }, label, wait || h("span", { class: "skeleton-line skeleton-inline" }));
  }
  if (!item.ok) {
    return h("li", { "data-source": name, "data-state": item.skipped ? "link" : "error" }, label, h("span", { class: item.skipped ? "muted" : "unavailable" }, failureText(item)), link);
  }
  const view = reputationView(name, item.data);
  return h(
    "li",
    { "data-source": name, "data-state": "ok" },
    label,
    h("span", { class: `badge rep-value ${view.warn ? "badge-warn" : ""}` }, view.text),
    h("span", { class: "rep-summary" }, view.summary),
    link,
    // 둘째 줄: 세부 내용과 출처를 작은 글씨로
    h(
      "div",
      { class: "rep-detail" },
      view.facts.length ? h("span", { class: "rep-facts" }, view.facts.join(" · ")) : null,
      view.tags && view.tags.length ? chips(view.tags) : null,
      originBadge(item)
    )
  );
}

// 켜져 있는 패시브 소스가 모두 (성공이든 실패든) 답했는가.
function passiveArrived() {
  return state.config.sources.every((name) => !PASSIVE_SOURCES.includes(name) || Boolean(source(name)));
}

function renderReputation() {
  const result = state.result;
  if (!result || (!result.ip_class && !passiveArrived())) {
    fillCard("card-reputation", null, skeleton(1));
    return;
  }
  if (!result.ip_class) {
    // 모든 소스가 끝났는데 IP 분류조차 받지 못했다 (서버 연결 끊김 등). 다른 카드처럼 "조회 불가"와 사유로 끝낸다.
    // 서버가 확인하지 못한 입력이므로 외부 링크는 만들지 않는다.
    const asked = REPUTATION_SOURCES.filter((name) => source(name));
    const failed = Object.values(result.sources).find((item) => item && !item.ok);
    fillCard(
      "card-reputation",
      null,
      asked.length
        ? h("ul", { class: "rep-list" }, asked.map((name) => reputationRow(name, result.ip, true)))
        : unavailable(failed || { error: "서버 응답 없음" })
    );
    return;
  }
  if (result.ip_class !== "public") {
    fillCard("card-reputation", null, h("p", { class: "muted" }, "생략 — 공인 IP가 아니라 외부 평판 조회 대상이 아닙니다."));
    return;
  }
  const names = (state.config.deeplinks || []).map((link) => link.name);
  for (const name of REPUTATION_SOURCES) if (!names.includes(name)) names.push(name);
  const linkOnly = names.some((name) => !isEnabled(name));
  fillCard(
    "card-reputation",
    null,
    h("ul", { class: "rep-list" }, names.map((name) => reputationRow(name, result.ip))),
    h(
      "p",
      { class: "muted small" },
      linkOnly
        ? "API 키가 없는 서비스는 외부 링크로 확인합니다. 링크를 열면 해당 서비스에 이 IP를 조회하게 됩니다."
        : "링크를 열면 해당 서비스에 이 IP를 조회하게 됩니다."
    ),
    quotaLine("p")
  );
}

// 호스트 요약의 평판 요약 뱃지. 키가 있는 소스마다 하나씩, 하나도 없으면 "외부 링크로 확인".
function reputationBadges() {
  const active = REPUTATION_SOURCES.filter((name) => isEnabled(name) || source(name));
  if (!active.length) return [h("span", { class: "badge", "data-rep": "links" }, "평판: 외부 링크로 확인")];
  return active.map((name) => {
    const item = source(name);
    let text = "조회 중…";
    let className = "badge";
    if (item && item.ok) {
      const view = reputationView(name, item.data);
      text = view.text;
      if (view.warn) className = "badge badge-warn";
    } else if (item) {
      text = item.skipped ? "외부 링크로 확인" : "조회 불가";
    } else if (state.waiting[name]) {
      return h("span", { class: className, "data-rep": name }, `${REPUTATION_SHORT[name]} `, waitNotice(name, true));
    }
    return h("span", { class: className, "data-rep": name }, `${REPUTATION_SHORT[name]} ${text}`);
  });
}

// 호스트 요약 안의 목차: 누르면 그 카드로 스크롤한다. 지금 화면에 나와 있는 카드만 넣는다.
// (주소의 #해시를 바꾸지 않는다 — 해시가 바뀌면 popstate 가 일어나 조회가 다시 시작된다.)
const TOC_CARDS = [
  ["changes", "달라진 점"], ["card-reputation", "평판"], ["card-dnsbl", "블랙리스트"], ["card-ports", "포트/서비스"],
  ["card-cve", "CVE"], ["card-pivot", "피벗"], ["card-rdap", "WHOIS"],
];
function summaryToc() {
  const shown = TOC_CARDS.filter(([id]) => (id === "card-pivot" ? scanPerformed() : !$(id).hidden));
  if (!shown.length) return null;
  return h("nav", { class: "summary-toc", "aria-label": "카드로 바로 가기" }, shown.map(([id, label]) => {
    const button = h("button", { type: "button", class: "toc-link", "data-target": id }, label);
    button.addEventListener("click", () => $(id).scrollIntoView({ behavior: "smooth", block: "start" }));
    return button;
  }));
}

// 요약 안의 "소스 상태" 목록은 접어 두고, 제목 줄에 몇 개가 끝났는지만 적는다. 펼친 상태는 다시 그려져도 남는다.
const summaryUi = { sourcesOpen: false };
function sourceStatusToggle(names) {
  const failed = names.filter((name) => source(name) && !source(name).ok && !source(name).skipped).length;
  const waiting = names.filter((name) => state.pending.has(name)).length;
  const parts = [];
  if (waiting) parts.push(`조회 중 ${waiting}`);
  if (failed) parts.push(`조회 불가 ${failed}`);
  if (!parts.length) parts.push("모두 끝남");
  const button = h(
    "button",
    { type: "button", class: "summary-toggle", "aria-expanded": summaryUi.sourcesOpen ? "true" : "false", "data-failed": failed ? "true" : null },
    "소스 상태",
    h("span", { class: "summary-toggle-note" }, parts.join(" · "))
  );
  button.addEventListener("click", () => {
    summaryUi.sourcesOpen = !summaryUi.sourcesOpen;
    renderSummary();
  });
  return button;
}

function renderSummary() {
  const result = state.result;
  const internetdb = source("internetdb");
  const rdap = source("rdap");
  const ipapi = source("ipapi");
  const idb = internetdb && internetdb.ok ? internetdb.data : null;
  const rd = rdap && rdap.ok && rdap.data.found ? rdap.data : null;
  const ia = ipapi && ipapi.ok ? ipapi.data : null;

  // 값이 아직 없고 그 값을 줄 소스가 아직 응답 전이면 스켈레톤을 보여 준다.
  const waiting = (...names) => names.some((name) => state.pending.has(name));
  // 사설·예약 대역은 이 항목들을 채울 소스를 아예 조회하지 않는다. "—"를 줄줄이 늘어놓지 않고 숨긴다.
  const collapsed = passiveSkipped();
  const row = (label, value, ...names) => {
    if (value !== null && value !== undefined && value !== "") return [label, value];
    if (collapsed) return [label, null]; // definitionList 가 값 없는 줄을 건너뛴다
    return [label, waiting(...names) ? h("span", { class: "skeleton-line skeleton-inline" }) : "—"];
  };
  const yesNo = (value) => (value === true ? "예" : value === false ? "아니오" : null);

  const badges = h("div", { class: "badge-row" });
  if (result.ip_class && result.ip_class !== "public") {
    badges.append(h("span", { class: "badge badge-warn" }, result.ip_class === "private" ? "사설 IP" : "루프백·예약 대역"));
  } else {
    badges.append(...reputationBadges());
  }
  // 특징 배지 (서버가 뽑은 것). 사설·예약은 바로 위에서, 국가는 아래 위치 줄에서 이미 보여 준다.
  badges.append(...traitBadges(result, ["private", "reserved", "country"]));
  if (scanPerformed()) badges.append(h("span", { class: "badge badge-active" }, dot(true), "능동 스캔 수행"));

  const location = ia ? [ia.country, ia.city].filter(Boolean).join(" · ") : null;
  const hostnames = idb && idb.hostnames.length ? chips(idb.hostnames, "mono") : null;
  const tags = idb && idb.tags.length ? chips(idb.tags) : null;

  const statusItem = (name) => {
    const item = source(name);
    let text = "조회 중…";
    let className = "muted";
    if (name !== "portscan" && !isEnabled(name) && !item) text = REPUTATION_SOURCES.includes(name) ? "키 없음 · 외부 링크" : "꺼져 있음";
    else if (item && item.ok) {
      text = item.status === "cancelled" ? "취소됨" : item.cached ? "완료 (캐시)" : item.partial ? "일부 조회 불가" : "완료";
      className = "ok";
    } else if (item) {
      // 사유 전체는 각 카드에 나오므로 여기서는 짧게 적는다.
      text = item.skipped ? "생략" : failureText(item);
      className = item.skipped ? "muted" : "unavailable";
    } else if (state.waiting[name]) {
      text = waitNotice(name, true);
    }
    return h("li", null, h("span", null, SOURCE_LABELS[name]), h("span", { class: className }, text));
  };
  let statusItems;
  if (collapsed) {
    // 생략된 소스는 한 줄로 요약한다. 혹시 생략이 아닌 답을 한 소스가 있으면 그것만 따로 적는다.
    const skipped = skippedPassiveNames();
    const answered = state.config.sources.filter((name) => PASSIVE_SOURCES.includes(name) && !skipped.includes(name));
    statusItems = [];
    if (skipped.length) {
      statusItems.push(
        h(
          "li",
          { "data-summary": "skipped", title: skipped.map((name) => SOURCE_LABELS[name]).join(", ") },
          h("span", null, `패시브 소스 ${skipped.length}개`),
          h("span", { class: "muted" }, `생략 — ${result.ip_class === "private" ? "사설 IP" : "예약 대역"}`)
        )
      );
    }
    statusItems.push(...answered.map(statusItem));
    if (scanPerformed()) statusItems.push(statusItem("portscan"));
  } else {
    statusItems = (scanPerformed() ? [...PASSIVE_SOURCES, "portscan"] : PASSIVE_SOURCES).map(statusItem);
  }

  const rows = [
    row("ASN", ia && (ia.as || ia.asn), "ipapi"),
    row("ISP", ia && ia.isp, "ipapi"),
    row("Org", (ia && ia.org) || (rd && rd.org), "ipapi", "rdap"),
    row("국가", location || (rd && rd.country), "ipapi", "rdap"),
    row("호스팅 여부", yesNo(ia && ia.hosting), "ipapi"),
    row("역DNS", ia && ia.reverse ? h("span", { class: "mono" }, ia.reverse) : null, "ipapi"),
    row("네트워크", rd && rd.cidr ? h("span", { class: "mono" }, rd.cidr) : null, "rdap"),
    row("호스트명", hostnames, "internetdb"),
    row("태그", tags, "internetdb"),
  ];
  const nodes = [
    h("p", { class: "summary-ip mono" }, result.ip),
    verdictLine(result),
    badges,
    rows.some(([, value]) => value !== null) ? definitionList(rows) : null,
    h("h3", { class: "summary-toggle-title" }, sourceStatusToggle(scanPerformed() ? [...PASSIVE_SOURCES, "portscan"] : PASSIVE_SOURCES)),
    h("ul", { class: "source-status", hidden: !summaryUi.sourcesOpen }, statusItems),
  ];
  if (ia && ia.plaintext) {
    nodes.push(h("p", { class: "muted small" }, "ip-api는 평문(HTTP)으로 조회되어 이 IP가 네트워크 경로에 노출됩니다."));
  }
  nodes.push(summaryToc());
  fillCard("card-summary", null, nodes);
}

// ── 판정 띠: 결과 맨 위의 가로 띠 (IP · 판정 · 핵심 수치 4칸 · 내보내기) ──
// 판정은 서버가 준 것을, 수치는 resultMetrics 가 읽은 것을 그대로 보여 준다. 칸의 색도 서버 판정의 signals 가 정한다.
function bandTile(key, label, name, text, metrics, title) {
  const item = source(name);
  let value = text;
  let level = null;
  if (value === null) {
    if (item && item.ok) value = "—";
    else if (item) value = item.skipped ? "생략" : "조회 불가";
    else if (state.pending.has(name)) value = "…";
    else if (passiveSkipped()) value = "—";
    else value = isEnabled(name) ? "—" : REPUTATION_SOURCES.includes(name) ? "키 없음" : "꺼짐";
  } else if (metrics) {
    level = computeVerdict(state.result).signals[key] || null;
  }
  return h(
    "div",
    { class: "band-tile", "data-tile": key, "data-level": level, "data-empty": text === null ? "true" : null, title: title || null },
    h("dt", null, label),
    h("dd", null, value)
  );
}

function renderBand() {
  const result = state.result;
  if (!result) return;
  const verdict = computeVerdict(result);
  $("verdict-band").dataset.level = verdict.level;
  setTextIfChanged($("band-ip"), result.ip);
  const detail = verdictDetailText(verdict);
  $("band-verdict").replaceChildren(h("span", { class: "sr-only" }, "종합 판정: "), verdictBadge(verdict));
  $("band-verdict").setAttribute("title", detail ? `${detail} — ${VERDICT_NOTE}` : VERDICT_NOTE);
  const traits = traitBadges(result);
  $("band-traits").replaceChildren(...(traits.length ? [h("span", { class: "sr-only" }, "IP 특징: "), ...traits] : []));
  $("band-traits").hidden = traits.length === 0;

  const metrics = resultMetrics(result);
  const vt = source("virustotal");
  const vtData = vt && vt.ok && vt.data ? vt.data : null;
  let vtText = null;
  if (metrics.virustotal !== null) vtText = vtData && vtData.engines > 0 ? `${metrics.virustotal}/${Math.round(vtData.engines)}` : `${metrics.virustotal}건`;
  else if (vtData && !passiveSkipped()) vtText = vtData.found ? "분석 없음" : "기록 없음";

  const dnsbl = source("dnsbl");
  const lists = dnsbl && dnsbl.ok && Array.isArray(dnsbl.data) ? dnsbl.data.length : 0;
  const dnsblText = metrics.dnsbl !== null ? `${metrics.dnsbl}/${lists}` : null;

  // 열린 포트: Shodan 캐시와 내 스캔에서 본 포트를 합친 수 (포트/서비스 카드와 같은 기준)
  const idb = source("internetdb");
  const idbPorts = idb && idb.ok && idb.data && idb.data.found && Array.isArray(idb.data.ports) ? idb.data.ports : null;
  const scanned = scanPerformed() ? scanPorts().map((entry) => entry.port) : null;
  const portText = idbPorts || (scanned && (scanned.length || source("portscan"))) ? String(new Set([...(idbPorts || []), ...(scanned || [])]).size) : null;

  $("band-metrics").replaceChildren(
    bandTile("virustotal", "VT 탐지", "virustotal", vtText, metrics.virustotal !== null ? { virustotal: metrics.virustotal, vtMalicious: metrics.vtMalicious } : null, "VirusTotal 악성+의심 탐지 엔진 수 / 전체 엔진 수"),
    bandTile("abuseipdb", "AbuseIPDB 점수", "abuseipdb", metrics.abuseipdb !== null ? `${Math.round(metrics.abuseipdb)}%` : null, { abuseipdb: metrics.abuseipdb }, "AbuseIPDB 악용 신뢰도"),
    bandTile("dnsbl", "블랙리스트 등재", "dnsbl", dnsblText, { dnsbl: metrics.dnsbl }, "등재된 목록 수 / 조회한 목록 수"),
    bandTile("ports", "열린 포트", scanPerformed() && !idbPorts ? "portscan" : "internetdb", portText, null, "Shodan 캐시와 내 스캔에서 확인된 열린 포트 수")
  );
}

// 사설·예약 대역: 생략된 카드들(CVE·평판·블랙리스트·WHOIS)을 대신하는 안내 한 줄.
function renderNotice() {
  const notice = $("notice");
  const ipClass = state.result && state.result.ip_class;
  const parts = [];
  if (passiveSkipped()) {
    const count = skippedPassiveNames().length;
    const why = ipClass === "private" ? "사설 IP라" : "루프백·링크로컬·멀티캐스트·예약 대역이라";
    parts.push(`외부 조회 생략 — ${why} 패시브 소스${count ? ` ${count}개` : ""}를 조회하지 않았습니다.`);
    if (ipClass === "private") {
      parts.push(scanPerformed() ? "내부 IP는 밖으로 나가지 않았고, 능동 스캔만 실행합니다(내부망 대상)." : "내부 IP는 밖으로 나가지 않았습니다.");
    }
    if (state.scanRefused) parts.push("능동 스캔도 루프백·예약 대역에는 실행할 수 없어 건너뛰었습니다.");
  }
  notice.textContent = parts.join(" ");
  notice.hidden = parts.length === 0;
}

// 안내 한 줄로 묶인 카드는 숨긴다. 포트 카드는 능동 스캔을 했을 때만 남는다(피벗 카드는 renderPivot 이 정한다).
const PASSIVE_ONLY_CARDS = ["card-cve", "card-reputation", "card-dnsbl", "card-rdap"];
function renderCardVisibility() {
  const collapsed = passiveSkipped();
  for (const id of PASSIVE_ONLY_CARDS) $(id).hidden = collapsed;
  $("card-ports").hidden = collapsed && !scanPerformed();
}

// 캐시에서 온 패시브 소스 이름들.
function cachedSources() {
  if (!state.result) return [];
  return PASSIVE_SOURCES.filter((name) => {
    const item = source(name);
    return item && item.ok && item.cached === true;
  });
}

// 캐시 표시 줄 (스펙 8장): 저장해 둔 결과를 보여 주는 중이면 조회 시각과 "새로 조회" 버튼을 낸다.
function renderCacheBar() {
  const names = cachedSources();
  $("cache-bar").hidden = names.length === 0;
  if (!names.length) return;
  const oldest = names.map((name) => source(name).fetched_at).sort()[0];
  const labels = names.map((name) => SOURCE_LABELS[name]).join(", ");
  $("cache-text").textContent =
    `저장해 둔 결과를 표시 중입니다 — ${labels} · ${formatShortTime(oldest)} 조회 (${formatAge(oldest)})`;
  $("cache-text").setAttribute("title", `가장 오래된 결과: ${formatExactTime(oldest)} 조회`);
  $("cache-refresh").disabled = state.pending.size > 0;
}

function renderAll() {
  renderNotice();
  renderCardVisibility();
  renderCacheBar();
  renderChanges();
  renderBand();
  renderSummary();
  renderScanStatus();
  renderPorts();
  renderPivot();
  renderCve();
  renderReputation();
  renderDnsbl();
  renderRdap();
  if (state.batch) renderBatch(); // 자세히 보기에서 "새로 조회"를 하면 표의 줄도 바뀐다
  const done = state.pending.size === 0;
  $("export-json").disabled = !done;
  $("export-csv").disabled = !done;
  const hint = done
    ? "브라우저에서 바로 파일을 만듭니다. 서버에는 저장되지 않습니다."
    : "모든 조회가 끝나면 내보낼 수 있습니다.";
  setTextIfChanged($("export-hint"), hint);
  $("export-json").setAttribute("title", `JSON 다운로드 — ${hint}`);
  $("export-csv").setAttribute("title", `CSV 다운로드 — ${hint}`);
}

// ── 조회 ─────────────────────────────────────────────────────────────
function showFormError(message) {
  $("entry-note").hidden = true; // 조회를 시작하거나 첫 화면으로 돌아가면 "외부 링크" 안내는 거둔다
  const box = $("form-error");
  box.textContent = message || "";
  box.hidden = !message;
}

function setBusy(busy) {
  $("lookup-button").disabled = busy;
  $("lookup-button").textContent = busy ? "조회 중…" : "조회";
}

// 남은 것이 한도 대기뿐이면 조회 버튼을 다시 쓸 수 있게 한다. 기다리는 동안 다른 IP를 조회할 수 있어야 한다.
function refreshBusy() {
  setBusy([...state.pending].some((name) => !state.waiting[name]));
}

function settle(name) {
  state.pending.delete(name);
  refreshBusy(); // 남은 것이 한도 대기뿐이어도 버튼이 풀린다
}

function onSourceResult(seq, name, status, body) {
  if (seq !== state.seq) return; // 이미 다른 조회가 시작됐다

  if (status === 400) {
    // 입력 검증 실패: 결과 화면 대신 입력창 아래에 에러를 보여 준다.
    state.seq += 1;
    cancelWaits();
    state.result = null;
    state.pending.clear();
    $("results").hidden = true;
    showFormError(body.error || "올바른 IP 주소가 아닙니다.");
    setBusy(false);
    syncHome();
    return;
  }

  const result = Object.assign({ source: name, origin: "passive", cached: false, indicators: [] }, keepPrevious(state.result, name, body));
  state.result.sources[name] = result;
  if (typeof body.ip === "string") state.result.ip = body.ip;
  if (typeof body.ip_class === "string") state.result.ip_class = body.ip_class;
  if (VERDICT_SOURCES[name]) state.result.verdict = null; // 근거가 바뀌었으니 판정을 다시 받는다
  settle(name);
  renderAll();
  // 특징 배지에 쓰는 소스가 판정 뒤에 도착해도 다시 받아 온다 (판정 표시는 그대로 둔 채로).
  if (!state.result.verdict || TRAIT_SOURCES.includes(name)) requestVerdict(seq);
  if (quotaTouched(name, status, body)) refreshQuota();
}

// 소스 하나를 조회한다. 요청 한도에 걸리면 그 소스만 기다렸다가 다시 시도하고, 그동안 다른 소스는
// 각자 도착하는 대로 카드를 채운다. 다른 조회가 시작되면(seq 가 바뀌면) 대기와 재요청을 그만둔다.
function fetchSource(seq, name, ip, refresh) {
  const body = refresh ? { ip, refresh: true } : { ip };
  const alive = () => seq === state.seq;
  return Retry.run({
    request: () => api(`/api/source/${encodeURIComponent(name)}`, { method: "POST", body }),
    alive,
    sleep: waitSleep,
    onWait: (info) => {
      state.waiting[name] = info;
      if (state.waitTicker === null) state.waitTicker = setInterval(tickWaits, 1000);
      refreshBusy();
      renderAll();
    },
    onResume: () => {
      delete state.waiting[name];
      refreshBusy();
      renderAll(); // 다시 요청하는 동안은 스켈레톤으로 돌아간다
    },
  }).then((outcome) => {
    if (!outcome || !alive()) return;
    delete state.waiting[name];
    // 한도 때문에 그만둔 경우, 화면이 사유를 보여 줄 수 있게 표시해 둔다.
    const result = outcome.stopped ? Object.assign({}, outcome.body, { retry_stopped: outcome.stopped }) : outcome.body;
    onSourceResult(seq, name, outcome.status, result);
  });
}

// scan: null 이면 패시브만, { scope, ports } 이면 (ports 는 포트를 직접 입력했을 때만) 확인 모달을 거친 능동 스캔을 함께 실행한다.
function startLookup(ip, scan, options) {
  const opts = options || {};
  if (!opts.fromAddress) writeAddress([ip]);
  state.batch = null;
  $("batch").hidden = true;
  state.seq += 1;
  cancelWaits(); // 이전 조회의 한도 대기는 여기서 끝난다
  const seq = state.seq;
  const names = state.config.sources.filter((name) => PASSIVE_SOURCES.includes(name));
  state.pending = new Set(names);
  state.scan = null;
  state.scanJobId = null;
  state.scanPortsKey = "";
  state.scanRefused = Boolean(opts.scanRefused);
  state.result = {
    ip,
    ip_class: opts.ipClass || null,
    looked_up_at: new Date().toISOString(),
    active_scan: scan
      ? { performed: true, scope: scan.scope, ...(scan.ports ? { ports: scan.ports } : {}), scanned_at: new Date().toISOString() }
      : { performed: false },
    sources: {},
  };
  if (scan) state.pending.add("portscan");

  setBusy(state.pending.size > 0);
  $("results").hidden = false;
  syncHome();
  renderAll();

  // 소스마다 따로 요청하고, 도착하는 대로 해당 카드를 채운다.
  for (const name of names) fetchSource(seq, name, ip, false);
  if (scan) startScan(seq, ip, scan);
}

// "새로 조회": 캐시에서 온 패시브 소스만 캐시를 건너뛰고 다시 받아 온다.
// 능동 스캔은 다시 실행하지 않는다 — 스캔은 체크박스와 확인 창을 거쳐야만 시작된다.
function refreshCached() {
  if (!state.result || state.pending.size > 0) return;
  const names = cachedSources();
  if (!names.length) return;
  const seq = state.seq;
  const ip = state.result.ip;
  for (const name of names) {
    delete state.result.sources[name];
    state.pending.add(name);
  }
  state.result.verdict = null; // 새로 받는 동안은 "조회 중"
  setBusy(true);
  renderAll();
  // 한도에 걸리면 단일 조회와 같이 그 소스만 기다렸다가 refresh: true 로 다시 시도한다.
  for (const name of names) fetchSource(seq, name, ip, true);
}

// ── 여러 IP 일괄 조회 (스펙 10장 4단계) ──────────────────────────────
// 패시브 소스만 쓴다. IP를 하나씩 차례로 조회하고, 서버가 "요청 한도 — N초 후 다시"라고 하면
// 그만큼 기다렸다가 그 소스만 다시 시도한다. 한도 자체는 서버가 센다.
function parseIpList(text) {
  const seen = new Set();
  return String(text || "")
    .split(/[\s,;]+/)
    .filter((token) => token && !seen.has(token) && seen.add(token));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function startBatch(inputs, options) {
  if (!(options && options.fromAddress)) writeAddress(inputs);
  state.seq += 1;
  cancelWaits();
  state.result = null;
  state.pending = new Set();
  state.scan = null;
  state.scanJobId = null;
  state.scanRefused = false;
  $("results").hidden = true;
  state.batch = {
    seq: state.seq,
    started_at: new Date().toISOString(),
    running: true,
    stopped: false,
    selected: null,
    items: inputs.map((input) => ({ input, status: "waiting", note: "", error: "", result: null })),
  };
  state.batchView = { sortKey: null, sortDir: null, attentionOnly: false, errorOnly: false }; // 새 조회는 입력 순서·전체 보기로 시작한다
  $("batch-attention").checked = false;
  $("batch").hidden = false;
  syncHome();
  setBusy(true);
  renderBatch();
  runBatch(state.batch);
}

async function runBatch(batch) {
  const alive = () => state.batch === batch && batch.seq === state.seq;
  const names = state.config.sources.filter((name) => PASSIVE_SOURCES.includes(name));
  const seenIps = new Set();
  for (const item of batch.items) {
    if (!alive()) return;
    if (batch.stopped) break;
    item.status = "running";
    renderBatch();

    // 먼저 입력을 검증·분류한다. 이 단계에서는 외부로 아무것도 나가지 않는다.
    const checked = await api("/api/classify", { method: "POST", body: { ip: item.input } });
    if (!alive()) return;
    if (checked.status !== 200) {
      item.status = "invalid";
      item.error = checked.body.error || "올바른 IP 주소가 아닙니다.";
      continue;
    }
    if (seenIps.has(checked.body.ip)) {
      item.status = "duplicate";
      continue;
    }
    seenIps.add(checked.body.ip);
    item.result = {
      ip: checked.body.ip,
      ip_class: checked.body.ip_class,
      looked_up_at: new Date().toISOString(),
      active_scan: { performed: false },
      sources: {},
    };
    await Promise.all(names.map((name) => batchFetch(batch, item, name, alive)));
    if (!alive()) return;
    // 판정은 서버가 방금 내놓은 소스 결과로 계산한다. 보내는 것은 IP뿐이다.
    const judged = await api("/api/verdict", { method: "POST", body: { ip: item.result.ip } });
    if (!alive()) return;
    item.result.verdict = receivedVerdict(judged.status, judged.body);
    item.result.traits = judged.status === 200 && Array.isArray(judged.body.traits) ? judged.body.traits : [];
    item.note = "";
    item.status = "done";
  }
  if (!alive()) return;
  for (const item of batch.items) {
    if (item.status === "waiting") item.status = "stopped";
  }
  batch.running = false;
  setBusy(false);
  renderBatch();
}

// 일괄 조회의 소스 하나. 재시도 규칙은 단일 조회와 같다(retry_after 만큼 기다렸다 그 소스만 다시).
// 하루 한도처럼 오래 기다려야 하거나 횟수를 다 쓰면 "조회 불가"로 남기고 다음으로 넘어간다.
async function batchFetch(batch, item, name, alive) {
  const outcome = await Retry.run({
    request: () => api(`/api/source/${encodeURIComponent(name)}`, { method: "POST", body: { ip: item.result.ip } }),
    alive,
    sleep,
    stopped: () => batch.stopped,
    onWait: ({ seconds }) => {
      item.note = `${SOURCE_LABELS[name]} 요청 한도 대기 ${seconds}초`;
      renderBatch();
    },
  });
  if (!outcome) return;
  const body = outcome.stopped ? Object.assign({}, outcome.body, { retry_stopped: outcome.stopped }) : outcome.body;
  item.result.sources[name] = Object.assign({ source: name, origin: "passive", cached: false, indicators: [] }, keepPrevious(item.result, name, body));
  renderBatch();
  if (quotaTouched(name, outcome.status, body)) refreshQuota();
}

// ── 일괄 조회 표: 열 · 정렬 · 필터 ────────────────────────────────────
// sort 가 있는 열은 머리글이 버튼이다. 값은 그 열을 처음 눌렀을 때의 방향.
const BATCH_COLUMNS = [
  { key: "ip", label: "IP", sort: "ascending", sortLabel: "IP" },
  { key: "verdict", label: "판정", sort: "descending", sortLabel: "판정" },
  { key: "status", label: "상태" },
  { key: "asn", label: "ASN · 조직" },
  { key: "country", label: "국가" },
  { key: "ports", label: "포트 (Shodan 캐시)", sort: "descending", sortLabel: "포트 수" },
  { key: "cves", label: "추정 CVE", sort: "descending", sortLabel: "추정 CVE 수" },
  { key: "dnsbl", label: "블랙리스트", sort: "descending", sortLabel: "블랙리스트 등재 수" },
  { key: "virustotal", label: "VT 탐지", sort: "descending", sortLabel: "VirusTotal 탐지 수" },
  { key: "abuseipdb", label: "AbuseIPDB 점수", sort: "descending", sortLabel: "AbuseIPDB 점수" },
  { key: "detail", label: "자세히", srOnly: true },
];
const SORT_DIR_TEXT = { ascending: "오름차순", descending: "내림차순" };

// IP를 숫자 순서로 견줄 수 있는 문자열로 바꾼다 (9.9.9.9 가 45.0.0.1 보다 앞). IP가 아니면 null.
function ipSortKey(text) {
  let value = String(text === null || text === undefined ? "" : text).trim().toLowerCase();
  const octets = (part) => {
    const pieces = part.split(".");
    const valid = pieces.length === 4 && pieces.every((piece) => /^\d{1,3}$/.test(piece) && Number(piece) <= 255);
    return valid ? pieces.map(Number) : null;
  };
  if (!value.includes(":")) {
    const v4 = octets(value);
    return v4 ? `4${v4.map((n) => String(n).padStart(3, "0")).join("")}` : null;
  }
  if (value.includes(".")) {
    // ::ffff:1.2.3.4 처럼 끝이 IPv4 표기인 경우
    const cut = value.lastIndexOf(":") + 1;
    const v4 = octets(value.slice(cut));
    if (!v4) return null;
    value = `${value.slice(0, cut)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = value.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (fill < 0) return null;
  const groups = [...left, ...new Array(fill).fill("0"), ...right];
  if (groups.length !== 8 || !groups.every((group) => /^[0-9a-f]{1,4}$/.test(group))) return null;
  return `6${groups.map((group) => group.padStart(4, "0")).join("")}`;
}

// 판정·정렬·필터에 쓰는 숫자들. 값을 모르면(조회 전·조회 불가·생략·기록 없음) null 이다 — 0 과 구분한다.
function resultMetrics(result) {
  const metrics = { ports: null, cves: null, dnsbl: null, dnsblFailed: null, virustotal: null, vtMalicious: null, abuseipdb: null };
  // 분류를 아직 모르는 결과(ip_class 없음)는 받은 값이 있으면 그대로 읽는다. 사설·예약 대역만 값이 없다.
  if (!result || (result.ip_class && result.ip_class !== "public")) return metrics;
  const dataOf = (name) => {
    const item = result.sources[name];
    return item && item.ok && item.data !== null && typeof item.data === "object" ? item.data : null;
  };
  const number = (value) => (typeof value === "number" && Number.isFinite(value) ? value : null);

  const idb = dataOf("internetdb");
  if (idb && idb.found) {
    metrics.ports = Array.isArray(idb.ports) ? idb.ports.length : null;
    metrics.cves = Array.isArray(idb.vulns) ? idb.vulns.length : null;
  }
  const dnsbl = dataOf("dnsbl");
  if (Array.isArray(dnsbl)) {
    const listed = dnsbl.filter((entry) => entry.status === "listed").length;
    const clean = dnsbl.filter((entry) => entry.status === "clean").length;
    metrics.dnsblFailed = dnsbl.length - listed - clean;
    if (listed + clean > 0) metrics.dnsbl = listed; // 전부 조회 불가면 등재 수를 모른다
  }
  const vt = dataOf("virustotal");
  if (vt && vt.found && vt.analyzed) {
    const malicious = number(vt.malicious);
    const suspicious = number(vt.suspicious);
    if (malicious !== null || suspicious !== null) {
      metrics.virustotal = (malicious || 0) + (suspicious || 0);
      metrics.vtMalicious = malicious || 0;
    }
  }
  const abuse = dataOf("abuseipdb");
  if (abuse) metrics.abuseipdb = number(abuse.score);
  return metrics;
}

function batchMetrics(item) {
  return resultMetrics(item.result);
}

// "주의 항목": 서버 판정이 위험 또는 주의인 IP.
function batchNeedsAttention(item) {
  const level = computeVerdict(item.result).level;
  return level === "danger" || level === "warn";
}

// "오류 항목": 입력이 잘못됐거나, 조회 불가로 끝난 소스가 하나라도 있는 IP (생략은 오류가 아니다).
function batchHasError(item) {
  if (item.status === "invalid") return true;
  return Boolean(item.result) && Object.values(item.result.sources).some((entry) => !entry.ok && !entry.skipped);
}

// 표 위의 요약 칩: 전체 N · 주의 N · 오류 N. 누르면 그 항목만 보인다. "주의"는 "주의 항목만 보기"와 같은 스위치다.
const BATCH_FILTERS = [
  { key: "all", label: "전체", title: "모든 IP를 봅니다" },
  { key: "attention", label: "주의", title: "주의 항목만 봅니다" },
  { key: "error", label: "오류", title: "입력이 잘못됐거나 조회 불가인 소스가 있는 IP만 봅니다" },
];

function setBatchFilter(key) {
  state.batchView.attentionOnly = key === "attention";
  state.batchView.errorOnly = key === "error";
  $("batch-attention").checked = state.batchView.attentionOnly;
  renderBatch();
}

// 칩은 한 번만 만든다 (다시 그려져도 키보드 포커스가 남게). 숫자와 눌림 상태만 renderBatchChips 가 바꾼다.
function buildBatchChips() {
  $("batch-chips").replaceChildren(...BATCH_FILTERS.map((filter) => {
    const button = h(
      "button",
      { type: "button", class: "filter-chip", "data-filter": filter.key, "aria-pressed": "false", title: filter.title },
      `${filter.label} `,
      h("span", { class: "filter-count" }, "0")
    );
    button.addEventListener("click", () => setBatchFilter(filter.key));
    return button;
  }));
}

function renderBatchChips(batch) {
  const view = state.batchView;
  const current = view.errorOnly ? "error" : view.attentionOnly ? "attention" : "all";
  const counts = {
    all: batch.items.length,
    attention: batch.items.filter(batchNeedsAttention).length,
    error: batch.items.filter(batchHasError).length,
  };
  for (const button of $("batch-chips").children) {
    const key = button.getAttribute("data-filter");
    button.setAttribute("aria-pressed", key === current ? "true" : "false");
    button.setAttribute("data-count", counts[key]);
    setTextIfChanged(button.children[0], String(counts[key]));
  }
}

// ── 종합 판정 ────────────────────────────────────────────────────────
// 판정은 서버가 계산해 result.verdict 에 실어 준다: { level, evidence[], missing[], reason, signals{} }.
// 아직 받지 못했으면 "조회 중"이다. 화면(단일·일괄·최근 조회)과 내보내기가 같은 값을 쓴다.
// 단계 이름은 이 파일의 VERDICT_LEVELS 것만 쓰고, 서버가 준 글자는 텍스트로만 화면에 들어간다.
function computeVerdict(result) {
  const make = (level, extra) =>
    Object.assign({ level, label: VERDICT_LEVELS[level].label, evidence: [], missing: [], reason: "", signals: {} }, extra);
  const given = result && result.verdict;
  if (!given || typeof given !== "object" || !VERDICT_LEVELS[given.level] || given.level === "pending") return make("pending");
  const strings = (value) => (Array.isArray(value) ? value.filter((entry) => typeof entry === "string") : []);
  return make(given.level, {
    evidence: strings(given.evidence),
    missing: strings(given.missing),
    reason: typeof given.reason === "string" ? given.reason : "",
    signals: given.signals !== null && typeof given.signals === "object" ? given.signals : {},
    thresholds: given.thresholds !== null && typeof given.thresholds === "object" ? given.thresholds : null,
  });
}

// 판정에 쓰는 소스가 모두 도착했는가 (꺼져 있거나 키가 없는 소스는 기다리지 않는다).
// ── IP 특징 배지 (Tor 출구, VPN/프록시, 호스팅, 모바일망, 스캐너, CDN…) ──
// 서버(traits.py)가 받아 온 소스 결과에서 뽑아 /api/verdict 답에 함께 준다. 화면은 보여 주기만 한다.
// 판정과는 따로다 — 특징은 설명일 뿐이다. 글자는 텍스트로만 들어간다.
const TRAIT_TONES = { caution: "badge badge-warn", care: "badge badge-care", neutral: "badge" };
const TRAIT_SOURCES = ["ipapi", "internetdb", "abuseipdb"];
function traitList(result) {
  const given = result && Array.isArray(result.traits) ? result.traits : [];
  return given
    .filter((trait) => trait && typeof trait === "object" && typeof trait.key === "string" && typeof trait.label === "string" && trait.label)
    .map((trait) => ({
      key: trait.key,
      label: trait.label,
      tone: Object.prototype.hasOwnProperty.call(TRAIT_TONES, trait.tone) ? trait.tone : "neutral",
      basis: Array.isArray(trait.basis) ? trait.basis.filter((name) => typeof name === "string") : [],
    }));
}
function traitNote() {
  return (state.config && state.config.traits && typeof state.config.traits.note === "string" && state.config.traits.note) || "";
}
// 배지들. skip 에 든 종류는 뺀다 (예: 국가 열이 따로 있는 표에서는 국가 배지를 뺀다).
function traitBadges(result, skip) {
  return traitList(result)
    .filter((trait) => !(skip || []).includes(trait.key))
    .map((trait) => {
      const basis = trait.basis.length ? `근거: ${trait.basis.join(", ")}. ` : "";
      return h("span", { class: `${TRAIT_TONES[trait.tone]} trait`, "data-trait": trait.key, title: `${basis}${traitNote()}`.trim() || null }, trait.label);
    });
}

// /api/verdict 의 답을 판정으로. 서버가 판정을 주지 못했으면(연결 끊김, 거부, 서버가 받지 못한 소스가 있음)
// "조회 중"에 머물지 않고 판단 불가로 적는다 — 화면이 대신 계산하지는 않는다.
function receivedVerdict(status, body) {
  if (status === 200 && body && body.ok && body.verdict) return body.verdict;
  const reason = status === 200 && body && body.ok ? "서버가 받지 못한 소스가 있어 판정하지 못함" : "서버에서 판정을 받지 못함";
  return { level: "unknown", reason, evidence: [], missing: [], signals: {} };
}
function verdictSourcesArrived(result) {
  return Object.keys(VERDICT_SOURCES).every((name) => !isEnabled(name) || Boolean(result.sources[name]));
}

// 단일 조회: 판정에 쓰는 소스가 모두 도착하면 서버에 판정을 묻는다. 보내는 것은 IP뿐이다 —
// 서버는 자기가 방금 내놓은 소스 결과로 계산한다. 늦게 온 답(다른 조회, 그 사이 다시 물은 것)은 버린다.
function requestVerdict(seq) {
  const result = state.result;
  if (!result || seq !== state.seq || !verdictSourcesArrived(result)) return;
  result.verdictTicket = (result.verdictTicket || 0) + 1;
  const ticket = result.verdictTicket;
  api("/api/verdict", { method: "POST", body: { ip: result.ip } }).then(({ status, body }) => {
    if (seq !== state.seq || state.result !== result || result.verdictTicket !== ticket) return;
    result.verdict = receivedVerdict(status, body);
    result.traits = status === 200 && body && Array.isArray(body.traits) ? body.traits : [];
    renderAll();
  });
}

// 판정을 한 줄 글로: "주의 — VT 3/92 · 블랙리스트 1곳 등재 · 판정에 빠진 소스: AbuseIPDB(키 없음)"
function verdictDetailText(verdict) {
  const parts = [];
  if (verdict.reason) parts.push(verdict.reason);
  if (verdict.evidence.length) parts.push(verdict.evidence.join(" · "));
  if (verdict.missing.length) parts.push(`판정에 빠진 소스: ${verdict.missing.join(", ")}`);
  return parts.join(" · ");
}

// 단계 표시. 색만이 아니라 글자로 단계를 적는다.
function verdictBadge(verdict) {
  return h("span", { class: "verdict-level", "data-level": verdict.level }, verdict.label);
}

// 호스트 요약의 판정 줄 (IP 바로 아래).
function verdictLine(result) {
  const verdict = computeVerdict(result);
  const line = h("p", { class: "verdict", "data-level": verdict.level, title: VERDICT_NOTE }, h("span", { class: "sr-only" }, "종합 판정: "), verdictBadge(verdict));
  if (verdict.level === "pending") {
    line.append(h("span", { class: "verdict-evidence muted" }, "소스가 모두 도착하면 판정합니다."));
    return line;
  }
  const basis = [verdict.reason, verdict.evidence.join(" · ")].filter(Boolean).join(" · ");
  if (basis) line.append(h("span", { class: "verdict-evidence" }, basis));
  if (verdict.missing.length) {
    line.append(h("span", { class: "verdict-missing muted small" }, `판정에 빠진 소스: ${verdict.missing.join(", ")}`));
  }
  if (verdict.level === "none") {
    line.append(h("span", { class: "verdict-note muted small" }, "참고용 — 신호가 없다는 뜻이며 안전을 보증하지 않습니다."));
  }
  return line;
}

// 내보내기에 넣는 판정. 화면에 보이는 것과 같은 서버 판정이고, 기준값도 함께 적어 나중에 어떤 기준이었는지 알 수 있게 한다.
function exportVerdict(result) {
  const verdict = computeVerdict(result);
  return {
    level: verdict.level,
    label: verdict.label,
    reason: verdict.reason,
    evidence: verdict.evidence,
    missing: verdict.missing,
    thresholds: Object.assign({}, verdict.thresholds || thresholds()), // 서버가 이 판정에 실제로 쓴 기준
    note: VERDICT_NOTE,
  };
}

function batchSortValue(item, key) {
  if (key === "ip") return ipSortKey(item.result ? item.result.ip : item.input);
  if (key === "verdict") return item.result ? VERDICT_LEVELS[computeVerdict(item.result).level].rank : null;
  const value = batchMetrics(item)[key];
  return value === undefined ? null : value;
}

// 화면에 보일 줄: [{ item, index }]. index 는 batch.items 안의 원래 자리("자세히"·선택 표시가 쓴다).
// 값이 없는 줄은 방향과 상관없이 맨 아래로 가고, 값이 같으면 입력 순서를 지킨다.
function batchVisibleRows(batch, view) {
  let rows = batch.items.map((item, index) => ({ item, index }));
  if (view.errorOnly) rows = rows.filter((row) => batchHasError(row.item));
  else if (view.attentionOnly) rows = rows.filter((row) => batchNeedsAttention(row.item));
  if (!view.sortKey) return rows;
  const sign = view.sortDir === "descending" ? -1 : 1;
  const keyed = rows.map((row) => ({ row, value: batchSortValue(row.item, view.sortKey) }));
  keyed.sort((a, b) => {
    const aMissing = a.value === null;
    const bMissing = b.value === null;
    if (aMissing || bMissing) return aMissing && bMissing ? a.row.index - b.row.index : aMissing ? 1 : -1;
    if (a.value < b.value) return -sign;
    if (a.value > b.value) return sign;
    return a.row.index - b.row.index;
  });
  return keyed.map((entry) => entry.row);
}

// 머리글은 한 번만 만든다. 줄이 다시 그려져도 정렬 버튼의 키보드 포커스가 남아 있게.
function buildBatchHead() {
  $("batch-head").replaceChildren(...BATCH_COLUMNS.map((column) => {
    const th = h("th", { scope: "col", class: `col-${column.key}`, "data-column": column.key });
    if (column.sort) {
      const button = h(
        "button",
        { type: "button", class: "sort-button", "data-sort": column.key, title: `${column.sortLabel} 기준으로 정렬` },
        column.label,
        h("span", { class: "sort-indicator", "aria-hidden": "true" })
      );
      button.addEventListener("click", () => toggleBatchSort(column.key));
      th.append(button);
    } else {
      th.append(column.srOnly ? h("span", { class: "sr-only" }, column.label) : column.label);
    }
    return th;
  }));
  $("batch-attention-hint").textContent =
    `VirusTotal 탐지 1건 이상 · AbuseIPDB ${thresholds().abuse_warn || 25}% 이상 · 블랙리스트 등재 · 추정 CVE 있음`;
}

// 같은 열을 거듭 누르면: 첫 방향 → 반대 방향 → 입력 순서.
function toggleBatchSort(key) {
  const column = BATCH_COLUMNS.find((entry) => entry.key === key && entry.sort);
  if (!column) return;
  const view = state.batchView;
  const other = column.sort === "ascending" ? "descending" : "ascending";
  if (view.sortKey !== key) {
    view.sortKey = key;
    view.sortDir = column.sort;
  } else if (view.sortDir === column.sort) {
    view.sortDir = other;
  } else {
    view.sortKey = null;
    view.sortDir = null;
  }
  renderBatch();
}

function setTextIfChanged(node, text) {
  if (node.textContent !== text) node.textContent = text; // role="status" 가 같은 말을 되풀이해 읽지 않게
}

function renderBatchHead(shown, total) {
  const view = state.batchView;
  for (const th of $("batch-head").children) {
    if (view.sortKey && th.getAttribute("data-column") === view.sortKey) th.setAttribute("aria-sort", view.sortDir);
    else th.removeAttribute("aria-sort"); // aria-sort 는 지금 정렬된 열 하나에만 둔다
  }
  const column = BATCH_COLUMNS.find((entry) => entry.key === view.sortKey);
  const parts = [column ? `정렬: ${column.sortLabel} ${SORT_DIR_TEXT[view.sortDir]}` : "정렬: 입력 순서"];
  if (view.errorOnly) parts.push(`오류 항목 ${shown}개만 표시 (전체 ${total}개)`);
  else if (view.attentionOnly) parts.push(`주의 항목 ${shown}개만 표시 (전체 ${total}개)`);
  setTextIfChanged($("batch-view-status"), parts.join(" · "));
}

function batchStatusCell(item) {
  const sources = item.result ? Object.values(item.result.sources) : [];
  if (item.status === "waiting") return h("span", { class: "muted nowrap" }, "대기");
  if (item.status === "stopped") return h("span", { class: "muted nowrap" }, "중단됨");
  if (item.status === "duplicate") return h("span", { class: "muted nowrap" }, "중복 — 생략");
  if (item.status === "invalid") return h("span", { class: "unavailable" }, item.error);
  if (item.status === "running") return h("span", { class: "muted" }, item.note || "조회 중…");
  if (item.result.ip_class === "private") return h("span", { class: "muted" }, "사설 IP — 외부 조회 생략");
  if (item.result.ip_class === "reserved") return h("span", { class: "muted" }, "예약 대역 — 생략");
  const failed = sources.filter((entry) => !entry.ok && !entry.skipped).length;
  if (failed) {
    // 두 줄로 나뉘더라도 뜻 단위로 나뉘게 한다 ("완료" / "N개 소스 조회 불가").
    return h(
      "span",
      { class: "cell-lines" },
      h("span", { class: "ok nowrap" }, "완료"),
      h("span", { class: "unavailable nowrap" }, `${failed}개 소스 조회 불가`)
    );
  }
  const cached = sources.length > 0 && sources.every((entry) => !entry.ok || entry.cached);
  return h("span", { class: "ok nowrap" }, cached ? "완료 (캐시)" : "완료");
}

// 표의 한 칸: 그 값을 주는 소스가 아직 안 왔으면 "…", 실패했으면 "조회 불가".
function batchCell(item, name, render) {
  if (!item.result || item.result.ip_class !== "public") return "";
  const result = item.result.sources[name];
  if (!result) return item.status === "running" ? "…" : "";
  if (result.skipped) return h("span", { class: "muted nowrap" }, "생략");
  if (!result.ok) return h("span", { class: "unavailable nowrap" }, "조회 불가");
  return render(result.data);
}

// 블랙리스트 칸: "등재 N곳 / 등재 아님" 과 "조회 불가 N곳" 을 각각 한 줄로 쓴다.
function batchDnsblCell(item) {
  return batchCell(item, "dnsbl", (data) => {
    const entries = Array.isArray(data) ? data : [];
    const listed = entries.filter((entry) => entry.status === "listed").length;
    const failed = entries.filter((entry) => entry.status !== "listed" && entry.status !== "clean").length;
    const note = h("span", { class: "muted small nowrap" }, `조회 불가 ${failed}곳`);
    // 답한 목록이 하나도 없으면 "등재 아님"이라고 말할 수 없다.
    if (failed && failed === entries.length) return note;
    const main = listed
      ? h("span", { class: "badge badge-warn" }, `등재 ${listed}곳`)
      : h("span", { class: failed ? "muted nowrap" : "nowrap" }, "등재 아님");
    if (!failed) return main;
    return h("span", { class: "cell-lines" }, main, note);
  });
}

// 평판 칸(소스마다 한 열): 키가 있는 소스는 수치 뱃지, 없으면 "키 없음"(자세히 보기에 외부 링크가 있다).
function batchReputationCell(item, name) {
  if (!item.result || item.result.ip_class !== "public") return "";
  if (!isEnabled(name) && !item.result.sources[name]) {
    return h("span", { class: "muted nowrap", title: "API 키 없음 — 자세히 보기의 외부 링크로 확인" }, "키 없음");
  }
  return batchCell(item, name, (data) => {
    const view = reputationView(name, data);
    let text = view.text;
    // 열 머리글이 무엇의 수치인지 말해 주므로 칸에는 숫자만 쓴다.
    if (name === "abuseipdb") text = `${Math.round(data.score)}%`;
    else if (data.found && data.analyzed) text = `${data.malicious + data.suspicious}/${data.engines}`;
    return h("span", { class: view.warn ? "badge badge-warn" : "badge", title: view.text }, text);
  });
}

// 판정 칸: 단계는 글자로, 근거와 빠진 소스는 title 로 (자세히 보기의 호스트 요약에 같은 내용이 글로 나온다).
function batchVerdictCell(item) {
  const verdict = computeVerdict(item.result);
  if (verdict.level === "pending") {
    // 조회 중인 줄만 "조회 중"이라고 쓴다. 대기·중단·잘못된 입력은 판정할 것이 없어 비워 둔다.
    return item.status === "running" ? h("span", { class: "muted nowrap" }, verdict.label) : "";
  }
  const badge = verdictBadge(verdict);
  const detail = verdictDetailText(verdict);
  if (detail) badge.setAttribute("title", detail);
  return badge;
}

// 일괄 표: ASN 칸 아래에 특징 배지를 작게 단다. 국가는 열이 따로 있어 뺀다. 없으면 아무것도 넣지 않는다.
function batchTraits(result) {
  const badges = traitBadges(result, ["country"]);
  return badges.length ? h("div", { class: "trait-row trait-row-small" }, badges) : null;
}

function batchRow(batch, item, index) {
  const ready = !batch.running && item.status === "done";
  const detail = h("button", { type: "button", class: "button button-small", disabled: !ready }, "자세히");
  detail.addEventListener("click", () => showBatchDetail(index));
  const ipapiOrRdap = (pick) => {
    const fromIpapi = batchCell(item, "ipapi", (data) => pick(data) || "");
    return fromIpapi && typeof fromIpapi === "string" ? fromIpapi : batchCell(item, "rdap", (data) => (data.found && pick(data)) || "—");
  };
  const level = item.result ? computeVerdict(item.result).level : null;
  const attributes = {
    "aria-selected": batch.selected === index ? "true" : null,
    "data-status": item.status,
    "data-attention": batchNeedsAttention(item) ? "true" : null,
    "data-level": level === "danger" || level === "warn" ? level : null, // 왼쪽 색 띠
    "data-ready": ready ? "true" : null, // 줄 전체를 눌러 상세 화면을 열 수 있다
  };
  // 줄 어디를 눌러도 상세 화면이 열린다. "자세히" 버튼은 키보드용으로 남아 있고, 버튼·링크를 누른 것은 여기서 다시 처리하지 않는다.
  const openRow = (event) => {
    const target = event && event.target;
    if (target && typeof target.closest === "function" && target.closest("button, a")) return;
    if (ready) showBatchDetail(index);
  };
  const ipCell = h("td", { class: "col-ip mono" }, item.result ? item.result.ip : item.input);
  const verdictCell = h("td", { class: "col-verdict" }, batchVerdictCell(item));
  // 잘못된 입력·사설·예약 대역은 채울 값이 없다. 사유가 좁은 상태 칸에서 여러 줄로 꺾이지 않게 값 칸들까지 넓혀 쓴다.
  const noValues = item.status === "invalid" || (item.status === "done" && item.result.ip_class !== "public");
  if (noValues) {
    const wide = h(
      "tr",
      attributes,
      ipCell,
      verdictCell,
      h("td", { class: "col-status", colspan: BATCH_COLUMNS.length - 3 }, batchStatusCell(item)),
      h("td", { class: "col-detail" }, detail)
    );
    wide.addEventListener("click", openRow);
    return wide;
  }
  const row = h(
    "tr",
    attributes,
    ipCell,
    verdictCell,
    h("td", { class: "col-status" }, batchStatusCell(item)),
    h("td", { class: "col-asn" }, ipapiOrRdap((data) => data.as || data.org), batchTraits(item.result)),
    h("td", { class: "col-country" }, ipapiOrRdap((data) => data.country)),
    h("td", { class: "col-ports mono" }, batchCell(item, "internetdb", (data) => {
      if (!data.found) return h("span", { class: "muted nowrap" }, "기록 없음");
      if (!data.ports.length) return "—";
      const shown = data.ports.slice(0, 12).join(", ");
      return data.ports.length > 12 ? `${shown} 외 ${data.ports.length - 12}개` : shown;
    })),
    h("td", { class: "col-cves" }, batchCell(item, "internetdb", (data) => (data.found && data.vulns.length ? `${data.vulns.length}건` : "—"))),
    h("td", { class: "col-dnsbl" }, batchDnsblCell(item)),
    h("td", { class: "col-virustotal" }, batchReputationCell(item, "virustotal")),
    h("td", { class: "col-abuseipdb" }, batchReputationCell(item, "abuseipdb")),
    h("td", { class: "col-detail" }, detail)
  );
  row.addEventListener("click", openRow);
  return row;
}

// 줄은 매번 batch.items 에서 다시 뽑아 정렬·필터를 적용한다. 조회 중에 값이 도착해도 같은 규칙으로 자리가 정해진다.
function renderBatch() {
  const batch = state.batch;
  if (!batch) return;
  const finished = batch.items.filter((item) => !["waiting", "running"].includes(item.status)).length;
  const withResult = batch.items.filter((item) => item.status === "done").length;
  $("batch-status").textContent = batch.running
    ? `${batch.items.length}개 중 ${finished}개 완료${batch.stopped ? " · 중단하는 중…" : ""}`
    : `${batch.items.length}개 중 ${withResult}개 조회 완료${batch.stopped ? " · 중단됨" : ""} — "자세히"로 IP별 결과를 봅니다.`;
  $("batch-stop").hidden = !batch.running;
  $("batch-stop").disabled = batch.stopped;
  $("batch-json").disabled = batch.running || withResult === 0;
  $("batch-csv").disabled = batch.running || withResult === 0;

  const rows = batchVisibleRows(batch, state.batchView);
  renderBatchHead(rows.length, batch.items.length);
  renderBatchChips(batch);
  if (rows.length) {
    $("batch-rows").replaceChildren(...rows.map((row) => batchRow(batch, row.item, row.index)));
  } else {
    const kind = state.batchView.errorOnly ? "오류 항목" : "주의 항목";
    const text = batch.running
      ? `아직 ${kind}에 해당하는 IP가 없습니다. 조회가 진행 중입니다.`
      : `${kind}에 해당하는 IP가 없습니다.`;
    $("batch-rows").replaceChildren(
      h("tr", { class: "batch-empty" }, h("td", { colspan: BATCH_COLUMNS.length, class: "muted" }, text))
    );
  }
}

// 표에서 고른 IP의 결과를 아래 상세 화면에 그린다. 이미 받아 둔 결과를 쓰므로 다시 조회하지 않는다.
function showBatchDetail(index) {
  const batch = state.batch;
  if (!batch || batch.running || !batch.items[index] || !batch.items[index].result) return;
  batch.selected = index;
  state.result = batch.items[index].result;
  state.pending = new Set();
  state.scan = null;
  state.scanJobId = null;
  state.scanRefused = false;
  $("results").hidden = false;
  renderAll();
  $("results").scrollIntoView({ behavior: "smooth", block: "start" });
}

// 내보내기 대상: 정렬·필터와 무관하게 조회가 끝난 모든 IP, 입력 순서대로.
function batchResults() {
  return state.batch ? state.batch.items.filter((item) => item.status === "done").map((item) => item.result) : [];
}

// ── 능동 스캔: 작업 생성 → 폴링 → 완료 ───────────────────────────────
async function startScan(seq, ip, scan) {
  const { status, body } = await api("/api/scan", { method: "POST", body: { ip, scope: scan.scope, ...(scan.ports ? { ports: scan.ports } : {}), confirm: true } });
  if (seq !== state.seq) return;
  if (status !== 202) {
    finishScan(seq, { error: body.error || `HTTP ${status}` });
    return;
  }
  state.scanJobId = body.job_id;
  state.scan = { status: "running", progress: { done: 0, total: body.total }, ports: [], indicators: [] };
  renderScanStatus();
  pollScan(seq, 0);
}

async function pollScan(seq, failures) {
  if (seq !== state.seq) return;
  const { status, body } = await api(`/api/scan/${encodeURIComponent(state.scanJobId)}`);
  if (seq !== state.seq) return;
  if (status !== 200) {
    // 잠깐의 연결 문제는 몇 번 더 시도한다.
    if (status === 0 && failures < 5) setTimeout(() => pollScan(seq, failures + 1), SCAN_POLL_MS * 2);
    else finishScan(seq, { error: body.error || `HTTP ${status}` });
    return;
  }
  state.scan = body;
  if (body.status !== "running") {
    finishScan(seq, body);
    return;
  }
  // 진행률은 매번 제자리에서 갱신하고, 카드는 포트 내용이 바뀌었을 때만 다시 그린다.
  renderScanStatus();
  const key = JSON.stringify(body.ports);
  if (key !== state.scanPortsKey) {
    state.scanPortsKey = key;
    renderPorts();
    renderPivot();
  }
  setTimeout(() => pollScan(seq, 0), SCAN_POLL_MS);
}

function finishScan(seq, snapshot) {
  if (seq !== state.seq) return;
  const base = { source: "portscan", origin: "active", cached: false };
  if (Array.isArray(snapshot.ports)) {
    state.result.sources.portscan = Object.assign(base, {
      ok: snapshot.status !== "error",
      status: snapshot.status,
      scope: snapshot.scope,
      ...(snapshot.port_spec ? { port_spec: snapshot.port_spec } : {}),
      progress: snapshot.progress,
      started_at: snapshot.started_at,
      fetched_at: snapshot.finished_at,
      data: snapshot.ports,
      indicators: snapshot.indicators || [],
    });
    if (snapshot.error) state.result.sources.portscan.error = snapshot.error;
    state.result.active_scan.status = snapshot.status;
  } else {
    state.result.sources.portscan = Object.assign(base, { ok: false, error: snapshot.error, indicators: [] });
    state.result.active_scan.status = "error";
  }
  settle("portscan");
  renderAll();
}

async function cancelScan() {
  if (!state.scanJobId || !state.scan || state.scan.status !== "running") return;
  state.scan.cancel_requested = true;
  renderScanStatus();
  await api(`/api/scan/${encodeURIComponent(state.scanJobId)}`, { method: "DELETE" });
  // 결과는 진행 중인 폴링이 받아 온다.
}

// ── 능동 스캔 opt-in: 체크박스 → 확인 모달 ───────────────────────────
function syncMode() {
  const active = $("active-toggle").checked;
  $("scan-scope").hidden = !active;
  $("scan-ports").hidden = !active || !isCustomScope($("scan-scope").value);
  const badge = $("mode-badge");
  badge.textContent = active ? "능동 스캔 포함" : "패시브 전용";
  badge.className = active ? "badge badge-mode badge-mode-active" : "badge badge-mode";
  badge.title = active
    ? "대상 IP에 직접 접속합니다. 이 PC의 IP가 대상 서버 로그에 남습니다."
    : "대상 IP에는 패킷을 보내지 않고 제3자 API만 조회합니다.";
}

function resetMode() {
  // 페이지를 새로 열면 능동 스캔은 항상 꺼진 상태로 돌아간다.
  $("active-toggle").checked = false;
  syncMode();
}

// ports: 포트를 직접 입력했을 때 서버가 정리해 준 { spec, count, max_seconds }. 아니면 생략.
function openModal(ip, ipClass, scopeName, ports) {
  const scope = scopeInfo(scopeName);
  state.modalRequest = { ip, ipClass, scope: scopeName, ports: ports ? ports.spec : null };
  $("modal-target").textContent = ip;
  $("modal-scope").textContent = ports ? `${ports.spec.replace(/,/g, ", ")} (${ports.count}개 포트)` : `${scope.label} (${scope.ports}개 포트)`;
  const slow = Boolean(ports && ports.max_seconds >= 60);
  $("modal-slow").hidden = !slow;
  $("modal-slow").textContent = slow
    ? `포트가 많아 오래 걸릴 수 있습니다. 대상이 응답하지 않으면 약 ${Math.ceil(ports.max_seconds / 60)}분 걸리고, 대상 서버에 접속 기록이 많이 남습니다.`
    : "";
  $("modal-internal").hidden = ipClass !== "private";
  $("modal-nmap").hidden = scopeName !== "nmap_all";
  $("scan-modal").hidden = false;
  $("modal-cancel").focus();
}

function closeModal() {
  $("scan-modal").hidden = true;
  state.modalRequest = null;
  $("ip-input").focus();
}

function onSubmit() {
  return submitTokens(parseIpList($("ip-input").value), {});
}

// fromAddress: 주소(?ip=)에서 온 조회. 체크박스가 어떻든 패시브로만 조회하고, 주소를 다시 쓰지 않는다.
async function submitTokens(tokens, opts) {
  const wantsScan = !opts.fromAddress && $("active-toggle").checked;
  showFormError("");
  if (!tokens.length) {
    showFormError("IP 주소를 입력하세요.");
    return;
  }
  if (!state.config) {
    showFormError("서버 설정을 아직 불러오지 못했습니다. 페이지를 새로고침하세요.");
    return;
  }
  if (tokens.length > 1) {
    // 여러 IP: 일괄 조회는 패시브 전용이다. 능동 스캔은 IP 하나씩, 확인 창을 거쳐서만 한다.
    const max = (state.config.batch && state.config.batch.max_ips) || 50;
    if (wantsScan) {
      showFormError("여러 IP 일괄 조회는 패시브 전용입니다. \"패시브\"로 바꾸거나, IP를 하나만 입력해 스캔하세요.");
    } else if (tokens.length > max) {
      showFormError(`한 번에 ${max}개까지 조회할 수 있습니다 (입력 ${tokens.length}개).`);
    } else {
      startBatch(tokens, opts);
    }
    return;
  }
  const ip = tokens[0];
  if (!wantsScan) {
    startLookup(ip, null, { fromAddress: opts.fromAddress });
    return;
  }

  // 능동 스캔: 먼저 입력을 검증·분류한 뒤 확인 모달을 띄운다. 이 단계에서는 외부로 아무것도 나가지 않는다.
  const scopeName = $("scan-scope").value;
  const custom = isCustomScope(scopeName);
  setBusy(true);
  const { status, body } = await api("/api/classify", { method: "POST", body: custom ? { ip, ports: $("scan-ports").value } : { ip } });
  setBusy(false);
  if (status !== 200) {
    $("results").hidden = true;
    showFormError(body.error || "올바른 IP 주소가 아닙니다.");
    syncHome();
    return;
  }
  if (body.ip_class === "reserved") {
    startLookup(body.ip, null, { scanRefused: true, ipClass: body.ip_class });
    return;
  }
  openModal(body.ip, body.ip_class, scopeName, body.ports);
}

// ── 내보내기 (브라우저에서 생성, 서버 왕복 없음) ─────────────────────
function buildExportObject(target) {
  const result = target || state.result;
  return {
    ip: result.ip,
    ip_class: result.ip_class,
    looked_up_at: result.looked_up_at,
    verdict: exportVerdict(result), // 화면의 종합 판정과 같은 값 (참고용)
    traits: traitList(result).map((trait) => ({ key: trait.key, label: trait.label, basis: trait.basis })), // IP 특징 배지
    active_scan: result.active_scan,
    sources: result.sources,
  };
}

function csvCell(value) {
  let text = value === null || value === undefined ? "" : String(value);
  // 스프레드시트가 수식으로 해석하지 않도록 막는다 (외부에서 온 문자열이 들어간다).
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function flattenData(value, prefix, rows) {
  if (value === null || value === undefined) return;
  if (Array.isArray(value)) {
    value.forEach((item) => flattenData(item, prefix, rows));
  } else if (typeof value === "object") {
    for (const [key, inner] of Object.entries(value)) {
      flattenData(inner, prefix ? `${prefix}.${key}` : key, rows);
    }
  } else {
    rows.push([prefix, value]);
  }
}

// results: 결과 객체 목록. 생략하면 지금 화면의 결과 하나.
function buildCsv(results) {
  const lines = [["ip", "source", "origin", "cached", "fetched_at", "status", "field", "value"]];
  for (const result of results || [state.result]) csvLines(result, lines);
  return lines.map((line) => line.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

function csvLines(result, lines) {
  // 맨 앞에 종합 판정: source 는 "verdict", origin 은 "derived"(받아 온 값이 아니라 이 앱이 계산한 값).
  const verdict = computeVerdict(result);
  const addVerdict = (field, value) => lines.push([result.ip, "verdict", "derived", "", result.looked_up_at, verdict.level, field, value]);
  addVerdict("label", verdict.label);
  if (verdict.reason) addVerdict("reason", verdict.reason);
  for (const text of verdict.evidence) addVerdict("evidence", text);
  for (const text of verdict.missing) addVerdict("missing", text);
  // IP 특징 배지: source 는 "traits". field 가 종류(tor, vpn…), value 가 화면에 보이는 글자다.
  for (const trait of traitList(result)) lines.push([result.ip, "traits", "derived", "", result.looked_up_at, "", trait.key, trait.label]);
  for (const [name, item] of Object.entries(result.sources)) {
    const base = [result.ip, name, item.origin, item.cached, item.fetched_at];
    const rows = [];
    if (name === "portscan" && Array.isArray(item.data)) {
      // 포트별로 묶어서 적는다: port:443.tls.sha256 처럼.
      const status = item.status || (item.ok ? "ok" : "error");
      rows.push(["scope", item.scope]);
      if (item.port_spec) rows.push(["port_spec", item.port_spec]);
      rows.push(["probed", item.progress ? `${item.progress.done}/${item.progress.total}` : ""]);
      for (const entry of item.data) {
        const { port, ...rest } = entry;
        rows.push([`port:${port}`, "open"]);
        flattenData(rest, `port:${port}`, rows);
      }
      for (const [field, value] of rows) lines.push([...base, status, field, value]);
      for (const indicator of item.indicators || []) {
        lines.push([...base, status, `indicator:${indicator.type}`, indicator.value]);
      }
    } else if (item.ok && name === "dnsbl" && Array.isArray(item.data)) {
      // 목록별로 한 줄: dnsbl:zen.spamhaus.org → listed / clean / error
      for (const entry of item.data) {
        const note = [entry.status, (entry.codes || []).join(" "), entry.detail].filter(Boolean).join(" | ");
        lines.push([...base, entry.status === "error" ? "error" : "ok", `dnsbl:${entry.list}`, note]);
      }
    } else if (item.ok) {
      flattenData(item.data, "", rows);
      for (const [field, value] of rows) lines.push([...base, "ok", field, value]);
      for (const indicator of item.indicators || []) {
        lines.push([...base, "ok", `indicator:${indicator.type}`, indicator.value]);
      }
      if (rows.length === 0) lines.push([...base, "ok", "", ""]);
    } else if (item.skipped) {
      lines.push([...base, "skipped", "skipped", item.skipped]);
    } else {
      lines.push([...base, "error", "error", item.error]);
    }
  }
}

function exportFileName(extension, label, time) {
  const ip = (label || state.result.ip).replace(/[^0-9a-zA-Z.]/g, "-");
  const stamp = (time || state.result.looked_up_at).replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return `ipscope-${ip}-${stamp}.${extension}`;
}

function download(fileName, mimeType, content) {
  const url = URL.createObjectURL(new Blob([content], { type: mimeType }));
  const link = h("a", { href: url, download: fileName, hidden: true });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ── 시작 ─────────────────────────────────────────────────────────────
$("lookup-form").addEventListener("submit", (event) => {
  event.preventDefault();
  onSubmit();
});

$("active-toggle").addEventListener("change", syncMode);
$("scan-scope").addEventListener("change", () => {
  syncMode();
  if (!$("scan-ports").hidden) $("scan-ports").focus();
});
window.addEventListener("pageshow", resetMode); // 뒤로 가기로 복원된 페이지에서도 꺼 둔다
resetMode();

$("scan-cancel").addEventListener("click", cancelScan);
$("cache-refresh").addEventListener("click", refreshCached);

$("batch-stop").addEventListener("click", () => {
  if (state.batch && state.batch.running) {
    state.batch.stopped = true; // 지금 조회 중인 IP까지만 마치고 멈춘다
    renderBatch();
  }
});
$("batch-attention").addEventListener("change", (event) => {
  state.batchView.attentionOnly = event.target.checked;
  state.batchView.errorOnly = false;
  renderBatch();
});
buildBatchHead();
buildBatchChips();
$("batch-attention").checked = false; // 브라우저가 복원한 체크 상태와 어긋나지 않게
$("batch-json").addEventListener("click", () => {
  const results = batchResults();
  if (!results.length) return;
  const payload = { batch: true, looked_up_at: state.batch.started_at, count: results.length, results: results.map(buildExportObject) };
  download(exportFileName("json", `batch-${results.length}`, state.batch.started_at), "application/json", JSON.stringify(payload, null, 2) + "\n");
});
$("batch-csv").addEventListener("click", () => {
  const results = batchResults();
  if (!results.length) return;
  download(exportFileName("csv", `batch-${results.length}`, state.batch.started_at), "text/csv;charset=utf-8", "\ufeff" + buildCsv(results));
});

// 여러 줄을 붙여 넣으면 한 줄 입력창에서 줄바꿈이 사라져 IP가 붙어 버린다. 쉼표로 바꿔 넣는다.
$("ip-input").addEventListener("paste", (event) => {
  const text = event.clipboardData ? event.clipboardData.getData("text") : "";
  if (!/[\r\n]/.test(text)) return;
  event.preventDefault();
  const input = event.target;
  const joined = parseIpList(text).join(", ").slice(0, input.maxLength > 0 ? input.maxLength : 4000);
  input.setRangeText(joined, input.selectionStart, input.selectionEnd, "end");
});
$("modal-cancel").addEventListener("click", closeModal);
$("modal-confirm").addEventListener("click", () => {
  const request = state.modalRequest;
  closeModal();
  if (request) startLookup(request.ip, { scope: request.scope, ports: request.ports }, { ipClass: request.ipClass });
});
$("scan-modal").addEventListener("click", (event) => {
  if (event.target === $("scan-modal")) closeModal(); // 바깥을 누르면 취소
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("scan-modal").hidden) closeModal();
});

$("export-json").addEventListener("click", () => {
  if (!state.result) return;
  download(exportFileName("json"), "application/json", JSON.stringify(buildExportObject(), null, 2) + "\n");
});

$("export-csv").addEventListener("click", () => {
  if (!state.result) return;
  // 엑셀이 한글을 깨뜨리지 않도록 UTF-8 BOM을 붙인다.
  download(exportFileName("csv"), "text/csv;charset=utf-8", "﻿" + buildCsv());
});

$("server-recheck").addEventListener("click", recheckServer);
$("home-button").addEventListener("click", () => goHome());
window.addEventListener("popstate", applyAddress); // 뒤로·앞으로 가기
loadConfig().then(() => applyAddress({ initial: true })); // 주소에 ?ip= 가 있으면 그 IP를 패시브로 조회한다 (외부 링크로 왔으면 채우기만)
