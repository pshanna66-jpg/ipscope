"use strict";
// 대량 포트 스캔 (첫 화면의 "대량 포트 스캔" 칸). app.js 다음에 불러오며 그 파일의 h, $, api, download 등을 쓴다.
//
// 능동 스캔이다 — 서버의 Go 엔진이 대상에 직접 접속한다. 그래서 단일 스캔과 같이
// 확인 창을 거쳐야만 시작하고(confirm: true), 확인 창에서 권한이 있다고 체크해야 실행 버튼이 켜진다.
// 대상 검증·분류·스캔은 모두 서버가 한다. 화면은 목록을 보내고 결과를 보여 줄 뿐이다.
// 서버에서 온 값은 텍스트로만 화면에 들어간다.
const BULK_POLL_MS = 1000;
const BULK_ROWS_SHOWN = 500; // 표에 그리는 행 수의 상한. 나머지는 내보내기로 본다.
const BULK_CLASS_TEXT = { public: "공인", private: "내부망", reserved: "예약" };

const bulk = {
  jobId: null,
  seq: 0, // 새 작업을 시작하거나 화면을 지우면 올린다 — 예전 작업의 늦은 답을 버린다
  request: null, // 확인 창에 떠 있는 요청 { ips, scope, summary }
  snapshot: null, // 마지막으로 받은 진행 상태 (hosts 제외)
  hosts: [], // 지금까지 받은, 열린 포트가 있는 호스트
  starting: false,
};

function bulkConfig() {
  return (state.config && state.config.bulk_scan) || { available: false, max_ips: 0, scopes: [] };
}

function bulkScope(name) {
  return bulkConfig().scopes.find((scope) => scope.name === name) || { name, label: name, ports: 0 };
}

function bulkRunning() {
  return bulk.starting || Boolean(bulk.snapshot && bulk.snapshot.status === "running");
}

function bulkShowError(message, items) {
  const box = $("bulk-error");
  box.textContent = message || "";
  box.hidden = !message;
  const list = $("bulk-error-items");
  const shown = Array.isArray(items) ? items.filter((item) => typeof item === "string") : [];
  list.replaceChildren(...shown.map((item) => h("li", null, item)));
  list.hidden = shown.length === 0;
}

// 첫 화면을 그릴 때 app.js 의 renderWelcome 이 부른다.
function renderBulk() {
  const config = bulkConfig();
  const select = $("bulk-scope");
  const wanted = config.scopes.map((scope) => scope.name).join(",");
  if (select.getAttribute("data-scopes") !== wanted) {
    select.replaceChildren(...config.scopes.map((scope) => h("option", { value: scope.name }, `${scope.label} (${scope.ports}개 포트)`)));
    select.setAttribute("data-scopes", wanted);
  }
  $("bulk-unavailable").hidden = config.available;
  const summary = !config.available ? "사용 불가 — 스캔 엔진 없음" : bulkRunning() ? "스캔 중…" : `한 번에 최대 ${config.max_ips.toLocaleString("ko-KR")}개`;
  if ($("bulk-summary").textContent !== summary) $("bulk-summary").textContent = summary;
  const locked = !config.available || bulkRunning();
  $("bulk-input").disabled = locked;
  select.disabled = locked;
  $("bulk-start").disabled = locked;
  bulkCount();
}

function bulkCount() {
  const count = parseIpList($("bulk-input").value).length;
  const max = bulkConfig().max_ips;
  const text = count === 0 ? "" : count > max && max > 0 ? `${count.toLocaleString("ko-KR")}개 — 최대 ${max.toLocaleString("ko-KR")}개를 넘습니다` : `${count.toLocaleString("ko-KR")}개`;
  if ($("bulk-count").textContent !== text) $("bulk-count").textContent = text;
}

// "스캔 준비": 서버에 목록을 검증만 시키고(아무 데도 접속하지 않는다) 확인 창을 띄운다.
async function bulkPrepare() {
  if (bulkRunning() || !bulkConfig().available) return;
  const ips = parseIpList($("bulk-input").value);
  bulkShowError("");
  if (ips.length === 0) {
    bulkShowError("스캔할 IP를 넣으세요.");
    return;
  }
  const scope = $("bulk-scope").value;
  $("bulk-start").disabled = true;
  const { status, body } = await api("/api/bulk-scan/check", { method: "POST", body: { ips, scope } });
  $("bulk-start").disabled = bulkRunning() || !bulkConfig().available;
  if (status !== 200 || !body.ok) {
    bulkShowError(body.error || "목록을 확인하지 못했습니다.", body.items);
    return;
  }
  bulk.request = { ips, scope };
  const info = bulkScope(scope);
  $("bulk-modal-hosts").textContent = `IP ${Number(body.hosts_total).toLocaleString("ko-KR")}개`;
  $("bulk-modal-scope").textContent = `${info.label} (${Number(body.ports)}개 포트)`;
  $("bulk-modal-total").textContent = `최대 ${Number(body.total).toLocaleString("ko-KR")}번`;
  const internal = Number(body.private) || 0;
  $("bulk-modal-internal").textContent = internal ? `내부망 대상이 ${internal.toLocaleString("ko-KR")}개 들어 있습니다. 조직 내부 장비를 스캔하게 되니 권한을 다시 확인하세요.` : "";
  $("bulk-modal-internal").hidden = internal === 0;
  $("bulk-modal-agree").checked = false;
  $("bulk-modal-confirm").disabled = true;
  $("bulk-modal").hidden = false;
  $("bulk-modal-cancel").focus();
}

function bulkCloseModal() {
  $("bulk-modal").hidden = true;
  bulk.request = null;
}

// 확인 창에서 "스캔 실행"을 눌렀을 때만 온다.
async function bulkStart() {
  const request = bulk.request;
  if (!request || !$("bulk-modal-agree").checked || bulkRunning()) return;
  bulkCloseModal();
  bulk.seq += 1;
  const seq = bulk.seq;
  bulk.starting = true;
  bulk.jobId = null;
  bulk.snapshot = null;
  bulk.hosts = [];
  $("bulk-rows").replaceChildren(); // 지난 스캔의 표를 지운다
  renderBulk();
  renderBulkProgress();
  const { status, body } = await api("/api/bulk-scan", { method: "POST", body: { ips: request.ips, scope: request.scope, confirm: true } });
  if (seq !== bulk.seq) return;
  bulk.starting = false;
  if (status === 409 && typeof body.job_id === "string") {
    // 이미 돌고 있는 작업이 있다 (예: 스캔 중에 화면을 새로 고침). 새로 시작하지 않고 그 작업의 진행을 보여 준다.
    bulkShowError("이미 진행 중인 대량 스캔이 있어 그 작업을 이어서 보여 줍니다. 새 스캔은 시작하지 않았습니다.");
    bulk.jobId = body.job_id;
  } else if (status !== 202 || !body.ok || typeof body.job_id !== "string") {
    bulkShowError(body.error || "스캔을 시작하지 못했습니다.", body.items);
    renderBulk();
    renderBulkProgress();
    return;
  } else {
    bulk.jobId = body.job_id;
  }
  bulk.snapshot = { status: "running", progress: { done: 0, total: Number(body.total) || 0 }, hosts_done: 0, hosts_total: Number(body.hosts_total) || 0, open_hosts: 0 };
  renderBulk();
  renderBulkProgress();
  bulkPoll(seq);
}

async function bulkPoll(seq) {
  while (seq === bulk.seq && bulk.jobId) {
    const { status, body } = await api(`/api/bulk-scan/${encodeURIComponent(bulk.jobId)}?after=${bulk.hosts.length}`);
    if (seq !== bulk.seq) return;
    if (status === 200 && typeof body.status === "string") {
      bulkTake(body);
      if (body.status !== "running") return;
    } else if (status === 404) {
      bulk.snapshot = Object.assign({}, bulk.snapshot, { status: "error", error: body.error || "스캔 작업을 찾을 수 없음" });
      renderBulk();
      renderBulkProgress();
      return;
    }
    await sleep(BULK_POLL_MS); // 연결이 잠깐 끊겨도 다음 번에 이어 받는다
  }
}

// 서버가 준 진행 상태 하나. hosts 는 지난번에 받은 다음 것부터 온다.
function bulkTake(body) {
  const fresh = Array.isArray(body.hosts) ? body.hosts.map(bulkHost).filter(Boolean) : [];
  const before = bulk.hosts.length;
  for (const host of fresh) bulk.hosts.push(host);
  bulk.snapshot = body;
  renderBulk();
  renderBulkProgress();
  renderBulkRows(before);
}

// 서버가 준 호스트 한 줄을 화면에서 쓰는 모양으로. 모양이 이상하면 버린다.
function bulkHost(raw) {
  if (!raw || typeof raw !== "object" || typeof raw.ip !== "string" || !Array.isArray(raw.open)) return null;
  const ports = raw.open.map((entry) => (entry && Number.isInteger(entry.port) ? entry.port : null)).filter((port) => port !== null && port >= 1 && port <= 65535);
  if (ports.length === 0) return null;
  return { ip: raw.ip, ip_class: typeof raw.ip_class === "string" ? raw.ip_class : "", ports };
}

function renderBulkProgress() {
  const box = $("bulk-status");
  const snap = bulk.snapshot;
  if (!snap && !bulk.starting) {
    box.hidden = true;
    $("bulk-result").hidden = true;
    return;
  }
  box.hidden = false;
  const progress = (snap && snap.progress) || { done: 0, total: 0 };
  const total = Number(progress.total) || 0;
  const done = Math.min(Number(progress.done) || 0, total);
  $("bulk-progress").max = Math.max(total, 1);
  $("bulk-progress").value = done;
  const status = bulk.starting ? "starting" : snap.status;
  box.setAttribute("data-state", status);
  const hosts = snap ? `IP ${(Number(snap.hosts_done) || 0).toLocaleString("ko-KR")}/${(Number(snap.hosts_total) || 0).toLocaleString("ko-KR")}개` : "";
  const percent = total ? Math.floor((done / total) * 100) : 0;
  const text = {
    starting: "시작하는 중…",
    running: snap && snap.cancel_requested ? "취소하는 중…" : `스캔 중 — ${percent}% (${hosts} 완료)`,
    done: `스캔 완료 — ${hosts}`,
    cancelled: `취소됨 — ${hosts}까지 확인`,
    error: `스캔 실패 — ${(snap && snap.error) || "알 수 없는 오류"}`,
  }[status] || "";
  if ($("bulk-text").textContent !== text) $("bulk-text").textContent = text;
  $("bulk-cancel").hidden = status !== "running";
  $("bulk-cancel").disabled = Boolean(snap && snap.cancel_requested);
  const finished = status === "done" || status === "cancelled" || status === "error";
  $("bulk-result").hidden = bulk.hosts.length === 0 && !finished;
  const found = bulk.hosts.length;
  const resultText = found ? `열린 포트가 있는 IP ${found.toLocaleString("ko-KR")}개` : finished ? "열린 포트가 있는 IP가 없습니다." : "";
  if ($("bulk-result-text").textContent !== resultText) $("bulk-result-text").textContent = resultText;
  $("bulk-json").disabled = !finished;
  $("bulk-csv").disabled = !finished;
}

function renderBulkRows(from) {
  const body = $("bulk-rows");
  if (from === 0) body.replaceChildren();
  for (let index = from; index < Math.min(bulk.hosts.length, BULK_ROWS_SHOWN); index += 1) {
    const host = bulk.hosts[index];
    const button = h("button", { type: "button", class: "link-button mono", "data-ip": host.ip, title: "이 IP를 패시브로 조회" }, host.ip);
    body.append(
      h("tr", null, h("td", { class: "col-ip" }, button), h("td", { class: "nowrap" }, BULK_CLASS_TEXT[host.ip_class] || ""), h("td", { class: "mono" }, host.ports.join(", ")))
    );
  }
  const hidden = bulk.hosts.length - BULK_ROWS_SHOWN;
  $("bulk-more").hidden = hidden <= 0;
  if (hidden > 0) $("bulk-more").textContent = `표에는 처음 ${BULK_ROWS_SHOWN}개만 보입니다. 나머지 ${hidden.toLocaleString("ko-KR")}개는 JSON·CSV 내보내기에 들어 있습니다.`;
}

// 취소는 요청만 보낸다. 그 사이에 찾은 호스트와 마지막 상태는 진행 확인(bulkPoll)이 이어서 받아 온다.
async function bulkCancel() {
  if (!bulk.jobId || !bulk.snapshot || bulk.snapshot.status !== "running") return;
  $("bulk-cancel").disabled = true;
  bulk.snapshot = Object.assign({}, bulk.snapshot, { cancel_requested: true });
  renderBulkProgress();
  await api(`/api/bulk-scan/${encodeURIComponent(bulk.jobId)}`, { method: "DELETE" });
}

function bulkExport() {
  const snap = bulk.snapshot || {};
  return {
    tool: "IPScope",
    kind: "bulk_port_scan",
    origin: "active",
    scope: snap.scope || null,
    ports_per_host: Number(snap.ports) || 0,
    status: snap.status || null,
    started_at: snap.started_at || null,
    finished_at: snap.finished_at || null,
    hosts_total: Number(snap.hosts_total) || 0,
    hosts_done: Number(snap.hosts_done) || 0,
    open_hosts: bulk.hosts.length,
    note: "열린 포트가 있는 IP만 들어 있습니다. TCP 접속 성공 여부만 확인한 결과입니다.",
    hosts: bulk.hosts.map((host) => ({ ip: host.ip, ip_class: host.ip_class, open_ports: host.ports })),
  };
}

function bulkCsv() {
  const lines = [["ip", "ip_class", "open_port_count", "open_ports"].join(",")];
  for (const host of bulk.hosts) lines.push([host.ip, host.ip_class, host.ports.length, host.ports.join(" ")].map(csvCell).join(","));
  return `﻿${lines.join("\r\n")}\r\n`;
}

function bulkFileName(extension) {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
  return `ipscope-bulk-scan-${stamp}.${extension}`;
}

$("bulk-input").addEventListener("input", bulkCount);
$("bulk-start").addEventListener("click", bulkPrepare);
$("bulk-cancel").addEventListener("click", bulkCancel);
$("bulk-modal-cancel").addEventListener("click", bulkCloseModal);
$("bulk-modal-agree").addEventListener("change", () => {
  $("bulk-modal-confirm").disabled = !$("bulk-modal-agree").checked;
});
$("bulk-modal-confirm").addEventListener("click", bulkStart);
$("bulk-json").addEventListener("click", () => download(bulkFileName("json"), "application/json", JSON.stringify(bulkExport(), null, 2)));
$("bulk-csv").addEventListener("click", () => download(bulkFileName("csv"), "text/csv", bulkCsv()));
$("bulk-rows").addEventListener("click", (event) => {
  const button = event.target && event.target.closest ? event.target.closest("button[data-ip]") : null;
  if (!button) return;
  $("ip-input").value = button.getAttribute("data-ip");
  startLookup(button.getAttribute("data-ip"), null); // 패시브 조회만 한다
});
renderBulk();
