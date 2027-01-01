"""IPScope Flask 앱: 보안 미들웨어와 API 엔드포인트.

실행: python app.py
"""
from __future__ import annotations

import os
import ssl
import threading
import webbrowser
from datetime import datetime, timezone
from typing import Optional

from flask import Flask, jsonify, redirect, render_template, request

import audit
import cache as cache_module
import config
import keystore
import security
import sources
import traits as traits_module
import verdict as verdict_module
from scanner import bulkscan, nmapscan, portscan


def create_app(
    port: Optional[int] = None,
    token: Optional[str] = None,
    log_file: Optional[str] = None,
    scan_manager: Optional[portscan.ScanManager] = None,
    cache: Optional[cache_module.Cache] = None,
    use_cache: Optional[bool] = None,
    access_gate: Optional[bool] = None,
    keys_file: Optional[str] = None,
    bulk_manager: Optional[bulkscan.BulkManager] = None,
) -> Flask:
    app = Flask(__name__)
    app.debug = False
    audit.configure(log_file or config.LOG_FILE)
    # nmap 은 기동할 때 한 번 찾는다. 없으면 nmap 스캔 범위는 목록에 나오지 않고 요청해도 거부된다.
    scans = scan_manager or portscan.ScanManager(on_finish=audit.scan_end, nmap_path=nmapscan.find())
    app.extensions["ipscope_scans"] = scans
    # 대량 포트 스캔 (Go 엔진). 엔진은 기동할 때 한 번 찾는다. 없으면 화면에 "사용할 수 없음"으로 나오고 요청도 거부된다.
    bulk = bulk_manager or bulkscan.BulkManager(on_finish=audit.bulk_scan_end)
    app.extensions["ipscope_bulk"] = bulk
    # 요청 본문 상한. 가장 큰 것이 대량 스캔의 IP 목록이다.
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
    # 패시브 소스 결과 캐시 (스펙 8장). 능동 스캔은 이 캐시를 거치지 않는다.
    if cache is None and (config.CACHE_ENABLED if use_cache is None else use_cache):
        cache = cache_module.Cache(
            config.CACHE_FILE,
            config.CACHE_TTL,
            config.CACHE_TTL_BY_SOURCE,
            max_age_days=config.CACHE_MAX_AGE_DAYS,
            prune_interval=config.CACHE_PRUNE_INTERVAL,
        )
    if cache is not None:
        cache.prune_if_due()  # 보관 기간이 켜져 있을 때만 지운다 (기본은 꺼짐)
    app.extensions["ipscope_cache"] = cache
    # 판정은 이 서버가 직접 내놓은 소스 결과로만 계산한다 (verdict.py).
    ledger = verdict_module.Ledger()
    app.extensions["ipscope_ledger"] = ledger
    # 첫 화면에서 넣은 API 키 (keys.json). 테스트는 keys_file 로 임시 파일을 준다.
    keys_path = keys_file or config.KEYS_FILE
    keystore.load(keys_path)
    app.config["IPSCOPE_PORT"] = config.PORT if port is None else port
    app.config["IPSCOPE_TOKEN"] = token or security.new_token()
    # 접속 확인 (기본 꺼짐, 스펙 6장 보완): 켜면 일회용 접속 주소로 쿠키를 받은 브라우저만 쓸 수 있다.
    gate = None
    if config.ACCESS_GATE if access_gate is None else access_gate:
        gate = security.AccessGate(app.config["IPSCOPE_PORT"])
    app.extensions["ipscope_gate"] = gate

    def gate_page(message: str):
        # 토큰이 들어 있지 않은 안내 페이지. 인라인 스크립트·스타일 없이 글자만 있다.
        body = (
            '<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>IPScope</title></head>'
            f"<body><h1>IPScope</h1><p>{message}</p>"
            "<p>IPScope를 실행한 터미널에 찍힌 접속 주소(http://127.0.0.1:…/enter?code=…)로 들어오세요. "
            "주소는 한 번만 쓸 수 있고, 이 화면을 열 때마다 새 주소가 터미널에 찍힙니다.</p></body></html>"
        )
        response = app.make_response((body, 403))
        response.headers["Cache-Control"] = "no-store"
        return response

    def reject(status: int, message: str):
        return jsonify({"ok": False, "error": message}), status

    @app.before_request
    def enforce_local_security():
        port_ = app.config["IPSCOPE_PORT"]
        rejection = security.check_host(request.headers.get("Host"), port_)
        if rejection is None:
            rejection = security.check_origin(request.headers.get("Origin"), port_)
        if rejection is None and request.path.startswith("/api/"):
            rejection = security.check_token(
                request.headers.get(config.TOKEN_HEADER), app.config["IPSCOPE_TOKEN"]
            )
            if rejection is None:
                rejection = security.check_json_content_type(request.method, request.mimetype)
        if rejection is not None:
            return reject(*rejection)
        if gate is not None and request.path != "/enter" and not gate.valid(request.cookies.get(gate.cookie_name)):
            if request.path == "/":
                gate.announce()  # 새 접속 주소를 콘솔에 찍는다 (같은 코드는 한 번만)
                return gate_page("이 브라우저는 아직 접속 확인을 거치지 않았습니다.")
            return reject(403, "접속 확인이 필요함 — 터미널에 찍힌 접속 주소로 먼저 들어오세요")
        return None

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = config.CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/enter")
    def enter():
        """접속 확인을 켰을 때만 있는 경로: 일회용 코드를 HttpOnly·SameSite=Strict 쿠키로 바꿔 준다."""
        if gate is None:
            return reject(404, "찾을 수 없음")
        session = gate.redeem(request.args.get("code"))
        if session is None:
            gate.announce()
            return gate_page("접속 주소가 맞지 않거나 이미 쓴 주소입니다.")
        response = redirect("/", 303)
        response.set_cookie(gate.cookie_name, session, httponly=True, samesite="Strict", path="/")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        # 주소의 ?ip= 를 자동으로 조회해도 되는가 (스펙 6장: 임의 웹페이지가 조회를 유발하지 못하게).
        # 주소창 입력·북마크(none)와 이 앱 안에서의 이동(same-origin)만 자동 조회한다. 다른 사이트의
        # 링크·리다이렉트(cross-site, same-site)와 헤더가 없는 요청은 입력창에 채우기만 한다.
        site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        entry = "direct" if site in ("none", "same-origin") else "external"
        response = app.make_response(
            render_template("index.html", token=app.config["IPSCOPE_TOKEN"], entry=entry)
        )
        # 페이지에 세션 토큰이 들어 있으므로 캐시에 남기지 않는다.
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/config")
    def api_config():
        # 키 값은 절대 내보내지 않는다. 보유 여부(bool)만 알려 준다.
        saved_keys = keystore.stored(keys_path)
        return jsonify(
            {
                "ok": True,
                "sources": sources.enabled(),
                "keys": {name: bool(value) for name, value in config.API_KEYS.items()},
                # 첫 화면에서 키를 넣을 수 있는 서비스. stored 는 화면에서 넣어 keys.json 에 저장된 키인가(.env 의 키는 false).
                "key_slots": [
                    {"name": name, "label": slot["label"], "signup": slot["signup"], "stored": name in saved_keys}
                    for name, slot in config.EDITABLE_KEYS.items()
                ],
                "deeplinks": [dict(link) for link in config.REPUTATION_DEEPLINKS],
                "pivot_links": {
                    kind: [dict(link) for link in links] for kind, links in config.PIVOT_DEEPLINKS.items()
                },
                "scan_scopes": [
                    {"name": name, "label": config.SCAN_SCOPE_LABELS.get(name, name), "ports": len(ports)}
                    for name, ports in scans.scopes.items()
                ],
                # 포트 직접 입력 (단일 능동 스캔 전용). 전체 포트는 1-65535 로 적는다.
                "custom_scan": {
                    "name": config.CUSTOM_SCOPE,
                    "label": config.SCAN_SCOPE_LABELS[config.CUSTOM_SCOPE],
                },
                "batch": {"max_ips": config.BATCH_MAX_IPS, "passive_only": True},
                # 대량 포트 스캔 (Go 엔진). 엔진 경로는 내보내지 않는다.
                "bulk_scan": {
                    "available": bulk.available,
                    "max_ips": bulk.max_ips,
                    "scopes": [
                        {"name": name, "label": config.SCAN_SCOPE_LABELS.get(name, name), "ports": len(ports)}
                        for name, ports in bulk.scopes.items()
                    ],
                    # 진행 중이거나 방금 끝난 작업. 화면을 새로 열어도 이어서 보여 줄 수 있게 한다.
                    "job_id": getattr(bulk.latest(), "id", None),
                },
                # 판정 기준과 단계 이름. 판정 자체는 /api/verdict 가 계산한다 — 화면은 계산하지 않는다.
                "verdict": {
                    "thresholds": dict(config.VERDICT_THRESHOLDS),
                    "levels": verdict_module.LEVELS,
                    "sources": list(verdict_module.SOURCES),
                    "note": verdict_module.NOTE,
                },
                "traits": {"note": traits_module.NOTE},
                # 하루 단위 한도가 있는 소스의 남은 호출 횟수(이 앱이 센 값).
                "quota": {
                    name: left
                    for name in sources.enabled()
                    if (left := sources.limiter.remaining(name)) is not None
                },
                # 그 한도의 전체 횟수 (화면에서 "남은 횟수 / 전체"로 보여 준다).
                "quota_limits": {
                    name: total
                    for name in sources.enabled()
                    if (total := sources.limiter.capacity(name)) is not None
                },
                "cache": {"enabled": cache is not None, "ttl_seconds": cache.ttl if cache else 0},
                # nmap 실행 파일을 찾았는지 (첫 화면의 소스 상태판용). 경로는 내보내지 않는다.
                "nmap": {"available": config.NMAP_SCOPE in scans.scopes},
                # 이 Python 이 TLS 1.3 을 쓸 수 있는가. 못 쓰면 능동 스캔이 TLS 1.3 전용 서버의 인증서를 읽지 못한다.
                "tls13": bool(ssl.HAS_TLSv1_3),
            }
        )

    # ── API 키 넣기·지우기 (첫 화면) ──────────────────────────────────
    # 다른 /api/* 와 똑같이 Host·Origin·세션 토큰·JSON 검사를 거친다. 응답에는 키 값을 넣지 않는다.
    @app.put("/api/keys/<name>")
    def api_key_save(name):
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not isinstance(body.get("key"), str):
            return reject(400, '요청 본문은 {"key": "..."} 형식이어야 함')
        try:
            keystore.save(keys_path, name, body["key"])
        except keystore.KeyError_ as error:
            return reject(404 if name not in config.EDITABLE_KEYS else 400, str(error))
        audit.key_change(name, "saved")
        return jsonify({"ok": True, "name": name, "registered": True})

    @app.delete("/api/keys/<name>")
    def api_key_remove(name):
        try:
            removed = keystore.remove(keys_path, name)
        except keystore.KeyError_ as error:
            return reject(404 if name not in config.EDITABLE_KEYS else 400, str(error))
        if not removed:
            return reject(409, "화면에서 넣은 키가 없음 — .env 파일에 적은 키는 그 파일에서 지우세요")
        audit.key_change(name, "removed")
        return jsonify({"ok": True, "name": name, "registered": bool(config.API_KEYS.get(name))})

    @app.get("/api/recent")
    def api_recent():
        """최근에 조회한 IP 목록 (읽기 전용). 캐시 스냅샷에서 꺼내며 외부로는 아무것도 보내지 않는다.

        다른 /api/* 와 똑같이 Host·Origin·세션 토큰 검사를 거친다(enforce_local_security).
        판정은 화면이 계산하므로, IP 마다 소스별 최신 스냅샷의 data 를 함께 준다.
        """
        if cache is None:
            return jsonify({"ok": True, "enabled": False, "limit": config.RECENT_MAX_IPS, "items": []})
        rows = cache.recent(config.RECENT_MAX_IPS)
        if rows is None:
            return reject(500, "캐시를 읽을 수 없음")
        items = []
        for row in rows:
            try:
                # 캐시 파일에서 온 값도 입력과 같은 검증을 거친다. 공인 IP 가 아니면 내보내지 않는다.
                ip = security.parse_ip(row["ip"])
                last = datetime.fromtimestamp(row["ts"], timezone.utc).isoformat(timespec="seconds")
            except (ValueError, TypeError, OverflowError, OSError):
                continue
            if security.classify_ip(ip) != "public":
                continue
            items.append(
                {
                    "ip": ip,
                    "last_fetched_at": last.replace("+00:00", "Z"),
                    # 그때 저장된 결과로 계산한 판정 (더 올 답이 없으므로 "조회 중"이 없다).
                    "verdict": verdict_module.compute(
                        "public",
                        {
                            name: {"ok": True, "data": snapshot.get("data")}
                            for name, snapshot in row["sources"].items()
                            if name in sources.REGISTRY
                        },
                        sources.enabled(),
                        stored=True,
                    ),
                    "traits": traits_module.compute(
                        "public", {name: {"ok": True, "data": snapshot.get("data")} for name, snapshot in row["sources"].items()}
                    ),
                    "sources": {
                        name: {"ok": True, "data": snapshot.get("data"), "fetched_at": snapshot.get("fetched_at")}
                        for name, snapshot in row["sources"].items()
                        if name in sources.REGISTRY
                    },
                }
            )
        return jsonify({"ok": True, "enabled": True, "limit": config.RECENT_MAX_IPS, "items": items})

    @app.post("/api/classify")
    def api_classify():
        """IP를 검증·분류만 한다. 외부로는 아무것도 보내지 않는다.

        능동 스캔 확인 모달을 띄우기 전에 입력 오류와 내부망·예약 대역 여부를 알려 주는 용도.
        ports 를 함께 보내면 직접 입력한 포트도 검사해 개수와 최대 소요 시간을 알려 준다.
        """
        body = request.get_json(silent=True)
        raw = body.get("ip") if isinstance(body, dict) else None
        try:
            ip = security.parse_ip(raw.strip() if isinstance(raw, str) else raw)
        except ValueError:
            return reject(400, "올바른 IP 주소가 아님 (호스트명·URL·포트·대역은 입력할 수 없음)")
        response = {"ok": True, "ip": ip, "ip_class": security.classify_ip(ip)}
        if "ports" in body:
            try:
                ports = portscan.parse_ports(body["ports"])
            except portscan.BadPorts as error:
                return reject(400, str(error))
            response["ports"] = {
                "spec": portscan.format_ports(ports),
                "count": len(ports),
                "max_seconds": scans.max_seconds(len(ports)),
            }
        return jsonify(response)

    @app.post("/api/source/<name>")
    def api_source(name):
        if name not in sources.REGISTRY:
            return reject(404, "알 수 없는 소스")
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or "ip" not in body:
            return reject(400, '요청 본문은 {"ip": "..."} 형식이어야 함')
        raw = body["ip"]
        try:
            ip = security.parse_ip(raw.strip() if isinstance(raw, str) else raw)
        except ValueError:
            return reject(400, "올바른 IP 주소가 아님 (호스트명·URL·포트·대역은 입력할 수 없음)")
        # refresh: true 면 캐시를 건너뛰고 새로 받아 온다 ("새로 조회" 버튼).
        result = sources.run(name, ip, cache=cache, refresh=body.get("refresh") is True)
        audit.lookup(result)
        ledger.put(result["ip"], name, result)
        return jsonify(result)

    @app.post("/api/verdict")
    def api_verdict():
        """종합 판정. 화면이 보낸 수치는 받지 않는다 — 이 서버가 그 IP에 대해 마지막으로 내놓은 소스 결과로만 계산한다.

        판정에 쓰는 소스 가운데 켜져 있는데 아직 조회하지 않은 것이 있으면 verdict 는 null 이다.
        """
        body = request.get_json(silent=True)
        raw = body.get("ip") if isinstance(body, dict) else None
        try:
            ip = security.parse_ip(raw.strip() if isinstance(raw, str) else raw)
        except ValueError:
            return reject(400, "올바른 IP 주소가 아님 (호스트명·URL·포트·대역은 입력할 수 없음)")
        ip_class = security.classify_ip(ip)
        fetched = ledger.get(ip)
        result = verdict_module.compute(ip_class, fetched, sources.enabled())
        # 특징 배지(Tor, VPN, 호스팅…)도 같은 결과에서 뽑는다. 판정과는 따로이고, 지금까지 받은 것만으로 낸다.
        return jsonify(
            {"ok": True, "ip": ip, "ip_class": ip_class, "verdict": result, "traits": traits_module.compute(ip_class, fetched)}
        )

    # ── 능동 스캔 (스펙 4.2, 5장) ─────────────────────────────────────
    # 대상에 직접 접속한다. confirm: true 가 없으면 절대 시작하지 않는다.
    @app.post("/api/scan")
    def api_scan_start():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return reject(400, '요청 본문은 {"ip": "...", "scope": "...", "confirm": true} 형식이어야 함')
        if body.get("confirm") is not True:
            return reject(400, "능동 스캔은 확인(confirm: true)이 있어야 실행됨")
        raw = body.get("ip")
        try:
            # 시작 기록과 응답의 status 는 스캔 스레드가 돌기 전 상태로 만든다. 스레드가 돈 뒤에 읽으면
            # 금방 끝난 스캔에서 응답이 "done" 이 되거나 로그의 scan_end 가 scan_start 보다 먼저 찍힌다.
            started = []

            def on_start(snapshot):
                started.append(snapshot)
                audit.scan_start(snapshot)

            job = scans.start(raw.strip() if isinstance(raw, str) else raw, body.get("scope"), on_start=on_start, ports=body.get("ports"))
        except portscan.UnknownScope:
            return reject(400, "알 수 없는 스캔 범위 (" + ", ".join([*scans.scopes, config.CUSTOM_SCOPE]) + " 중 하나)")
        except portscan.BadPorts as error:
            return reject(400, str(error))
        except portscan.ScanRefused:
            return reject(400, "루프백·링크로컬·멀티캐스트·예약 대역은 스캔할 수 없음")
        except portscan.ScanBusy as busy:
            return jsonify({"ok": False, "error": "이미 진행 중인 스캔이 있음", "job_id": busy.job_id}), 409
        except (ValueError, TypeError):
            return reject(400, "올바른 IP 주소가 아님 (호스트명·URL·포트·대역은 입력할 수 없음)")

        snapshot = started[0]
        response = {
            "ok": True,
            "job_id": job.id,
            "status": snapshot["status"],
            "ip": job.ip,
            "ip_class": job.ip_class,
            "scope": job.scope,
            "total": len(job.ports),
        }
        if job.ip_class == "private":
            response["warning"] = "internal_target"  # 내부망 대상
        return jsonify(response), 202

    @app.get("/api/scan/<job_id>")
    def api_scan_status(job_id):
        job = scans.get(job_id)
        if job is None:
            return reject(404, "스캔 작업을 찾을 수 없음 (끝난 지 오래됐거나 없는 작업)")
        return jsonify(job.snapshot())

    @app.delete("/api/scan/<job_id>")
    def api_scan_cancel(job_id):
        job = scans.cancel(job_id)
        if job is None:
            return reject(404, "스캔 작업을 찾을 수 없음 (끝난 지 오래됐거나 없는 작업)")
        return jsonify(job.snapshot())

    # ── 대량 포트 스캔 (Go 엔진) ──────────────────────────────────────
    # 여러 IP에 직접 접속한다. 단일 스캔과 같이 confirm: true 가 없으면 절대 시작하지 않는다.
    def bulk_refusal(refused):
        message = {
            "empty": "스캔할 IP 가 없음",
            "too_many": f"IP 가 너무 많음 (한 번에 최대 {bulk.max_ips}개)",
            "invalid": f"올바른 IP 주소가 아닌 항목이 {refused.count}개 있음 (호스트명·URL·포트·대역은 넣을 수 없음)",
            "reserved": f"루프백·링크로컬·멀티캐스트·예약 대역은 스캔할 수 없음 ({refused.count}개)",
        }[refused.reason]
        return jsonify({"ok": False, "error": message, "reason": refused.reason, "items": refused.items}), 400

    @app.post("/api/bulk-scan")
    def api_bulk_start():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return reject(400, '요청 본문은 {"ips": ["..."], "scope": "...", "confirm": true} 형식이어야 함')
        if body.get("confirm") is not True:
            return reject(400, "능동 스캔은 확인(confirm: true)이 있어야 실행됨")
        try:
            job = bulk.start(body.get("ips"), body.get("scope"), on_start=audit.bulk_scan_start)
        except bulkscan.BulkUnavailable:
            return reject(503, "대량 스캔 엔진이 없음 (Go 로 빌드해야 함 — README 참고)")
        except bulkscan.UnknownScope:
            return reject(400, "알 수 없는 스캔 범위 (" + ", ".join(bulk.scopes) + " 중 하나)")
        except bulkscan.BulkBusy as busy:
            return jsonify({"ok": False, "error": "이미 진행 중인 대량 스캔이 있음", "job_id": busy.job_id}), 409
        except bulkscan.BulkRejected as refused:
            return bulk_refusal(refused)
        snapshot = job.snapshot(after=0)
        response = {
            "ok": True,
            "job_id": job.id,
            "status": bulkscan.RUNNING,  # 시작 기록과 같은 시점의 상태
            "scope": job.scope,
            "ports": snapshot["ports"],
            "hosts_total": snapshot["hosts_total"],
            "total": snapshot["progress"]["total"],
            "private": snapshot["private"],
        }
        if snapshot["private"]:
            response["warning"] = "internal_target"  # 내부망 대상이 섞여 있다
        return jsonify(response), 202

    @app.post("/api/bulk-scan/check")
    def api_bulk_check():
        """대상 목록을 검증만 한다 (확인 창에 보여 줄 숫자). 아무 데도 접속하지 않고 작업도 만들지 않는다."""
        body = request.get_json(silent=True)
        scope = body.get("scope") if isinstance(body, dict) else None
        if not isinstance(scope, str) or scope not in bulk.scopes:
            return reject(400, "알 수 없는 스캔 범위 (" + ", ".join(bulk.scopes) + " 중 하나)")
        try:
            targets = bulkscan.check_targets(body.get("ips"), bulk.max_ips)
        except bulkscan.BulkRejected as refused:
            return bulk_refusal(refused)
        ports = len(bulk.scopes[scope])
        return jsonify(
            {
                "ok": True,
                "available": bulk.available,
                "scope": scope,
                "ports": ports,
                "hosts_total": len(targets),
                "total": len(targets) * ports,
                "private": sum(1 for _, ip_class in targets if ip_class == "private"),
            }
        )

    @app.get("/api/bulk-scan/<job_id>")
    def api_bulk_status(job_id):
        job = bulk.get(job_id)
        if job is None:
            return reject(404, "스캔 작업을 찾을 수 없음 (끝난 지 오래됐거나 없는 작업)")
        after = request.args.get("after", "0")
        if not (after.isascii() and after.isdigit() and len(after) <= 9):
            return reject(400, "after 는 0 이상의 숫자여야 함")
        return jsonify(job.snapshot(after=int(after)))

    @app.delete("/api/bulk-scan/<job_id>")
    def api_bulk_cancel(job_id):
        job = bulk.cancel(job_id)
        if job is None:
            return reject(404, "스캔 작업을 찾을 수 없음 (끝난 지 오래됐거나 없는 작업)")
        return jsonify(job.snapshot(after=0))

    @app.errorhandler(413)
    def too_large(_error):
        return reject(413, "요청 본문이 너무 큼")

    @app.errorhandler(404)
    def not_found(_error):
        return reject(404, "찾을 수 없음")

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return reject(405, "허용되지 않은 메서드")

    return app


if __name__ == "__main__":
    application = create_app()
    print(f"IPScope: http://{config.HOST}:{config.PORT} 에서 실행 중 (종료: Ctrl+C)")
    if not ssl.HAS_TLSv1_3:
        print(
            f"경고: 이 Python 의 TLS 라이브러리({ssl.OPENSSL_VERSION})는 TLS 1.3 을 지원하지 않습니다. "
            "능동 스캔이 TLS 1.3 전용 서버의 인증서를 읽지 못합니다. Python 3.12 이상(OpenSSL 3)으로 실행하세요."
        )
    if application.extensions["ipscope_gate"] is not None:
        application.extensions["ipscope_gate"].announce()
    # 시작 파일(start.sh / start.bat)로 켰을 때만 브라우저를 연다. 접속 확인을 켰으면 터미널의 접속 주소로 들어와야 하므로 열지 않는다.
    if os.environ.get("IPSCOPE_OPEN") == "1" and application.extensions["ipscope_gate"] is None:
        threading.Timer(1.0, webbrowser.open, [f"http://{config.HOST}:{config.PORT}/"]).start()
    application.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
