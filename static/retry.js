"use strict";

// 요청 한도 재시도 규칙. 단일 IP 조회·"새로 조회"·일괄 조회가 함께 쓴다.
// 서버가 "요청 한도 — N초 후 다시"(retry_after)라고 답하면 그만큼 기다렸다가 그 소스만 다시 요청한다.
// 한도 자체는 서버가 센다. 여기서는 언제 다시 물어볼지만 정한다. 화면(DOM)은 건드리지 않는다.
(function (root) {
  const MAX_RETRIES = 6; // 소스 하나에 보내는 요청 횟수의 상한 (첫 요청 포함)
  const MAX_WAIT_S = 90; // 한 번에 기다리는 시간의 상한(초). 이보다 길면(하루 한도 소진 등) 재시도하지 않는다
  const PAD_MS = 300; // 서버 시계와의 오차를 감안한 여유

  function retryAfter(body) {
    const seconds = body && body.ok === false ? Number(body.retry_after) : 0;
    return Number.isFinite(seconds) && seconds > 0 ? Math.ceil(seconds) : 0;
  }

  // 이 응답을 받고 기다릴 초. 다시 시도하지 않을 거면 0.
  function waitSeconds(body, attempt) {
    const seconds = retryAfter(body);
    return seconds > 0 && seconds <= MAX_WAIT_S && attempt < MAX_RETRIES ? seconds : 0;
  }

  // 한도에 걸렸는데도 다시 시도하지 않는 이유: "too_long"(대기가 너무 김) | "exhausted"(횟수 소진) | "".
  function stopReason(body, attempt) {
    const seconds = retryAfter(body);
    if (!seconds) return "";
    if (seconds > MAX_WAIT_S) return "too_long";
    return attempt >= MAX_RETRIES ? "exhausted" : "";
  }

  function formatWait(seconds) {
    const value = Math.max(0, Math.ceil(Number(seconds) || 0));
    if (value < 90) return `${value}초`;
    if (value < 90 * 60) return `${Math.round(value / 60)}분`;
    return `${Math.round(value / 3600)}시간`;
  }

  // options:
  //   request(attempt) → Promise<{ status, body }>
  //   sleep(ms)        → Promise. 취소되면 끝나지 않아도 된다
  //   alive()          → false 면(다른 조회가 시작됨) 조용히 그만둔다. 그 뒤로는 요청을 보내지 않는다
  //   stopped()        → true 면 더 기다리지 않고 지금 응답으로 끝낸다 (일괄 조회의 "중단")
  //   onWait({ attempt, seconds, until }) / onResume() → 대기 시작·끝 알림
  // 결과: { status, body, attempts, stopped: "" | "too_long" | "exhausted" }. 취소되면 null.
  async function run(options) {
    const alive = options.alive || (() => true);
    const stopped = options.stopped || (() => false);
    for (let attempt = 1; ; attempt += 1) {
      const response = await options.request(attempt);
      if (!alive()) return null;
      const seconds = stopped() ? 0 : waitSeconds(response.body, attempt);
      if (!seconds) {
        return { status: response.status, body: response.body, attempts: attempt, stopped: stopReason(response.body, attempt) };
      }
      const wait = seconds * 1000 + PAD_MS;
      if (options.onWait) options.onWait({ attempt, seconds, until: Date.now() + wait });
      await options.sleep(wait);
      if (!alive()) return null;
      if (options.onResume) options.onResume();
    }
  }

  root.IPScopeRetry = { MAX_RETRIES, MAX_WAIT_S, PAD_MS, waitSeconds, stopReason, formatWait, run };
})(typeof globalThis !== "undefined" ? globalThis : this);
