"use strict";
// tests/test_retry.py 가 node 로 실행한다. static/retry.js 를 가짜 요청·가짜 대기로 돌려 보고
// 결과를 JSON 한 줄로 내놓는다. 실제 네트워크나 타이머는 쓰지 않는다.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const context = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "static", "retry.js"), "utf-8"), context);
const Retry = context.IPScopeRetry;

const limited = (seconds) => ({ status: 200, body: { ok: false, error: "요청 한도 보호", retry_after: seconds } });
const success = { status: 200, body: { ok: true, data: { n: 1 } } };
const failure = { status: 200, body: { ok: false, error: "HTTP 503" } };

// responses: 차례로 돌려줄 응답. 마지막 것은 계속 되풀이한다.
async function play(responses, extra) {
  const log = { requests: 0, sleeps: [], waits: [], resumes: 0 };
  const options = Object.assign(
    {
      request: async (attempt) => {
        log.requests += 1;
        return responses[Math.min(attempt, responses.length) - 1];
      },
      sleep: async (ms) => {
        log.sleeps.push(ms);
        if (extra && extra.duringSleep) extra.duringSleep(log);
      },
      onWait: (info) => log.waits.push({ attempt: info.attempt, seconds: info.seconds, future: info.until > Date.now() }),
      onResume: () => {
        log.resumes += 1;
      },
    },
    (extra && extra.options) || {}
  );
  const outcome = await Retry.run(options);
  return { outcome, log };
}

(async () => {
  const out = { constants: { retries: Retry.MAX_RETRIES, wait: Retry.MAX_WAIT_S, pad: Retry.PAD_MS } };

  out.immediate = await play([success]);
  out.plainError = await play([failure]);
  out.waitThenOk = await play([limited(12), limited(3.2), success]);
  out.tooLong = await play([limited(86400)]);
  out.justOverCap = await play([limited(Retry.MAX_WAIT_S + 1)]);
  out.atCap = await play([limited(Retry.MAX_WAIT_S), success]);
  out.exhausted = await play([limited(5)]);
  out.longAfterShort = await play([limited(5), limited(4000)]);

  // 다른 조회가 시작됨: 기다리는 도중 alive 가 false 가 된다 → 재요청이 나가지 않는다.
  let alive = true;
  out.cancelledWhileWaiting = await play([limited(30), success], {
    options: { alive: () => alive },
    duringSleep: () => {
      alive = false;
    },
  });
  // 응답이 오기 전에 이미 취소된 경우.
  out.cancelledBeforeResponse = await play([success], { options: { alive: () => false } });
  // 일괄 조회의 "중단": 더 기다리지 않고 지금 응답으로 끝낸다.
  out.stopped = await play([limited(10), success], { options: { stopped: () => true } });
  // onWait/onResume 없이도 돈다.
  out.noCallbacks = await play([limited(1), success], { options: { onWait: undefined, onResume: undefined } });

  out.bodies = {
    okWithRetryAfter: Retry.waitSeconds({ ok: true, retry_after: 10 }, 1),
    negative: Retry.waitSeconds({ ok: false, retry_after: -5 }, 1),
    text: Retry.waitSeconds({ ok: false, retry_after: "soon" }, 1),
    numericText: Retry.waitSeconds({ ok: false, retry_after: "7" }, 1),
    missing: Retry.waitSeconds(null, 1),
    lastAttempt: Retry.waitSeconds({ ok: false, retry_after: 5 }, Retry.MAX_RETRIES),
  };
  out.format = [5, 89, 90, 600, 5399, 5400, 86400].map((seconds) => Retry.formatWait(seconds));
  process.stdout.write(JSON.stringify(out));
})();
