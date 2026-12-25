"""DNSBL 테스트 (스펙 4.1.7).

응답 판정 규칙: NXDOMAIN → clean, 127.0.0.x → listed, 127.255.255.0/24 → error("조회 불가"),
타임아웃·SERVFAIL → error. 실제 DNS 질의는 하지 않는다(가짜 응답 또는 로컬 UDP 서버).
"""
import socket
import struct
import threading

import pytest

import cache as cache_module
import config
import sources
from conftest import BASE_URL, ROOT, TEST_PORT, TEST_TOKEN, WAIT
from sources import dnsbl
from test_sources import assert_common_fields

ZEN, SPAMCOP, BARRACUDA = "zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org"


class FakeDns:
    """dnsbl._query 를 대신한다. zone 별로 응답을 정해 두고, 질의 이름을 기록한다."""

    def __init__(self):
        self.answers = {}
        self.calls = []

    def set(self, zone, answer):
        """answer: ("nxdomain", []) / ("noerror", [주소…]) / 예외 인스턴스."""
        self.answers[zone] = answer

    def __call__(self, name, resolver, timeout, port=53):
        self.calls.append((name, resolver))
        for zone, answer in self.answers.items():
            if name.endswith("." + zone):
                if isinstance(answer, BaseException):
                    raise answer
                return answer
        return "nxdomain", []


@pytest.fixture()
def dns(monkeypatch):
    fake = FakeDns()
    monkeypatch.setattr(dnsbl, "_query", fake)
    return fake


def by_list(result):
    return {entry["list"]: entry for entry in result["data"]}


# ── 판정 규칙 ────────────────────────────────────────────────────────
class TestJudge:
    def test_nxdomain_is_clean(self):
        entry = dnsbl.judge(ZEN, "nxdomain", [])
        assert (entry["status"], entry["code"], entry["codes"]) == ("clean", None, [])

    def test_empty_answer_is_clean(self):
        assert dnsbl.judge(ZEN, "noerror", [])["status"] == "clean"

    @pytest.mark.parametrize("code", ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.10", "127.0.0.11", "127.0.0.255"])
    def test_127_0_0_x_is_listed_with_code(self, code):
        entry = dnsbl.judge(ZEN, "noerror", [code])
        assert (entry["status"], entry["code"]) == ("listed", code)

    def test_multiple_listing_codes_are_all_kept(self):
        entry = dnsbl.judge(ZEN, "noerror", ["127.0.0.4", "127.0.0.2"])
        assert entry["status"] == "listed"
        assert entry["codes"] == ["127.0.0.2", "127.0.0.4"]
        assert entry["code"] == "127.0.0.2"

    def test_127_255_255_254_is_error_not_listed(self):
        """수용 기준: 공용 리졸버 경유 질의의 에러 코드는 "등재"가 아니라 "조회 불가"."""
        entry = dnsbl.judge(ZEN, "noerror", ["127.255.255.254"])
        assert entry["status"] == "error"
        assert entry["status"] != "listed"
        assert entry["code"] == "127.255.255.254"
        assert "공용" in entry["detail"]

    @pytest.mark.parametrize(
        "code, hint",
        [("127.255.255.252", "오타"), ("127.255.255.254", "리졸버"), ("127.255.255.255", "과다"), ("127.255.255.1", "에러 코드")],
    )
    def test_whole_127_255_255_range_is_error(self, code, hint):
        entry = dnsbl.judge(ZEN, "noerror", [code])
        assert (entry["status"], entry["code"]) == ("error", code)
        assert hint in entry["detail"]

    def test_error_code_wins_over_listing_code(self):
        entry = dnsbl.judge(ZEN, "noerror", ["127.0.0.2", "127.255.255.254"])
        assert entry["status"] == "error"
        assert entry["codes"] == ["127.255.255.254"]

    @pytest.mark.parametrize("address", ["93.184.216.34", "127.0.1.2", "127.1.0.2", "10.0.0.1", "0.0.0.0"])
    def test_unexpected_address_is_error_not_listed(self, address):
        """NXDOMAIN 을 가로채 다른 주소를 돌려주는 리졸버를 등재로 오인하지 않는다."""
        entry = dnsbl.judge(ZEN, "noerror", [address])
        assert entry["status"] == "error"
        assert entry["detail"] == "예상하지 못한 응답"

    def test_entry_shape(self):
        entry = dnsbl.judge(ZEN, "noerror", ["127.0.0.2"])
        assert set(entry) == {"list", "status", "code", "codes", "detail"}
        assert entry["list"] == ZEN


# ── lookup ───────────────────────────────────────────────────────────
class TestLookup:
    def test_queries_reversed_octets_on_every_list(self, dns):
        result = sources.run("dnsbl", "1.2.3.4")
        assert sorted(name for name, _ in dns.calls) == sorted(
            f"4.3.2.1.{zone}" for zone in (ZEN, SPAMCOP, BARRACUDA)
        )
        assert {resolver for _, resolver in dns.calls} == {"192.0.2.53"}
        assert_common_fields(result, ok=True)
        assert [entry["list"] for entry in result["data"]] == [ZEN, SPAMCOP, BARRACUDA]  # 설정 순서 유지
        assert result["source"] == "dnsbl" and result["ip"] == "1.2.3.4"

    def test_three_states_side_by_side(self, dns):
        dns.set(ZEN, ("noerror", ["127.255.255.254"]))
        dns.set(SPAMCOP, ("noerror", ["127.0.0.2"]))
        result = sources.run("dnsbl", "8.8.8.8")
        entries = by_list(result)
        assert entries[ZEN]["status"] == "error" and entries[ZEN]["code"] == "127.255.255.254"
        assert entries[SPAMCOP]["status"] == "listed" and entries[SPAMCOP]["code"] == "127.0.0.2"
        assert entries[BARRACUDA]["status"] == "clean" and entries[BARRACUDA]["code"] is None
        assert result["ok"] is True and result["partial"] is True
        assert {entry["status"] for entry in result["data"]} <= {"listed", "clean", "error"}

    def test_all_clean_is_not_partial(self, dns):
        result = sources.run("dnsbl", "8.8.8.8")
        assert [entry["status"] for entry in result["data"]] == ["clean"] * 3
        assert result["partial"] is False

    @pytest.mark.parametrize("message", ["시간 초과", "SERVFAIL", "REFUSED", "응답 형식 오류"])
    def test_timeout_and_servfail_are_error(self, dns, message):
        dns.set(ZEN, dnsbl.DnsError(message))
        entry = by_list(sources.run("dnsbl", "8.8.8.8"))[ZEN]
        assert (entry["status"], entry["code"], entry["detail"]) == ("error", None, message)

    def test_one_list_failing_does_not_affect_others(self, dns):
        dns.set(SPAMCOP, RuntimeError("boom with secret detail"))
        entries = by_list(sources.run("dnsbl", "8.8.8.8"))
        assert entries[SPAMCOP]["status"] == "error" and entries[SPAMCOP]["detail"] == "내부 오류"
        assert entries[ZEN]["status"] == entries[BARRACUDA]["status"] == "clean"

    def test_second_resolver_is_tried_after_failure(self, monkeypatch):
        calls = []

        def query(name, resolver, timeout, port=53):
            calls.append(resolver)
            if resolver == "192.0.2.1":
                raise dnsbl.DnsError("시간 초과")
            return "noerror", ["127.0.0.2"]

        monkeypatch.setattr(dnsbl, "_query", query)
        monkeypatch.setattr(dnsbl, "_resolvers", lambda: ["192.0.2.1", "192.0.2.2"])
        monkeypatch.setattr(config, "DNSBL_LISTS", (ZEN,))
        assert sources.run("dnsbl", "8.8.8.8")["data"][0]["status"] == "listed"
        assert calls == ["192.0.2.1", "192.0.2.2"]

    def test_no_resolver_is_error_for_every_list(self, dns, monkeypatch):
        monkeypatch.setattr(dnsbl, "_resolvers", lambda: [])
        result = sources.run("dnsbl", "8.8.8.8")
        assert [entry["status"] for entry in result["data"]] == ["error"] * 3
        assert dns.calls == []

    def test_uses_configured_timeout(self, monkeypatch):
        seen = []
        monkeypatch.setattr(dnsbl, "_query", lambda name, resolver, timeout, port=53: seen.append(timeout) or ("nxdomain", []))
        monkeypatch.setattr(config, "DNSBL_TIMEOUT", 1.25)
        sources.run("dnsbl", "8.8.8.8")
        assert seen == [1.25] * 3

    @pytest.mark.parametrize("ip", ["192.168.0.10", "10.1.2.3", "127.0.0.1", "169.254.1.1", "224.0.0.1"])
    def test_private_and_reserved_send_no_dns_query(self, dns, ip):
        result = sources.run("dnsbl", ip)
        assert result["skipped"] in ("private_ip", "reserved_ip")
        assert dns.calls == []

    def test_ipv6_is_skipped_without_query(self, dns):
        result = sources.run("dnsbl", "2001:4860:4860::8888")
        assert result["skipped"] == "ipv6_unsupported"
        assert dns.calls == []

    def test_disabled_by_config(self, dns, monkeypatch):
        monkeypatch.setattr(config, "ENABLE_DNSBL", False)
        assert sources.run("dnsbl", "8.8.8.8")["skipped"] == "disabled"
        assert "dnsbl" not in sources.enabled()
        assert dns.calls == []

    def test_no_http_request_is_made(self, dns, http):
        sources.run("dnsbl", "8.8.8.8")
        assert http.calls == []

    def test_default_lists_and_no_api_key(self):
        assert config.DNSBL_LISTS == (ZEN, SPAMCOP, BARRACUDA)
        assert "dnsbl" not in config.API_KEYS


# ── 리졸버 선택 ──────────────────────────────────────────────────────
class TestResolvers:
    @pytest.fixture(autouse=True)
    def real_resolvers(self, monkeypatch):
        monkeypatch.undo()  # conftest 가 바꿔 둔 _resolvers 를 원래대로

    def test_reads_resolv_conf(self, tmp_path, monkeypatch):
        conf = tmp_path / "resolv.conf"
        conf.write_text(
            "# comment\nsearch example.net\nnameserver 192.0.2.10\nnameserver not-an-ip\n"
            "nameserver fe80::1%en0\nnameserver 192.0.2.11\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(config, "DNSBL_RESOLVERS", ())
        monkeypatch.setattr(config, "DNSBL_RESOLV_CONF", str(conf))
        assert dnsbl._resolvers() == ["192.0.2.10", "fe80::1"]  # 앞의 두 개까지만

    def test_config_overrides_system(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "DNSBL_RESOLVERS", ("192.0.2.99", "bogus", "192.0.2.99"))
        monkeypatch.setattr(config, "DNSBL_RESOLV_CONF", str(tmp_path / "missing"))
        assert dnsbl._resolvers() == ["192.0.2.99"]

    def test_missing_file_gives_empty_list(self, tmp_path, monkeypatch):
        monkeypatch.setattr(config, "DNSBL_RESOLVERS", ())
        monkeypatch.setattr(config, "DNSBL_RESOLV_CONF", str(tmp_path / "missing"))
        assert dnsbl._resolvers() == []


# ── DNS 클라이언트: 127.0.0.1 의 가짜 DNS 서버로 실제 패킷을 주고받는다 ──
class LocalDns:
    def __init__(self, responder):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(WAIT)
        self.port = self.sock.getsockname()[1]
        self.responder = responder
        self.question = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            packet, peer = self.sock.recvfrom(4096)
        except OSError:
            return
        if not packet:  # close() 가 깨우려고 보낸 빈 패킷
            return
        self.question = packet
        reply = self.responder(packet)
        if reply is not None:
            self.sock.sendto(reply, peer)

    def close(self):
        # 질의가 끝내 오지 않은 경우에도 서버 스레드가 recvfrom 에서 바로 깨어나게 빈 패킷을 보낸다.
        if self.thread.is_alive() and self.question is None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wake:
                wake.sendto(b"", ("127.0.0.1", self.port))
        self.thread.join(timeout=WAIT)
        self.sock.close()
        assert not self.thread.is_alive()


def reply_packet(query, rcode=0, addresses=(), extra=b""):
    header = struct.pack("!HHHHHH", struct.unpack("!H", query[:2])[0], 0x8180 | rcode, 1, len(addresses), 0, 0)
    body = query[12:]
    for address in addresses:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    return header + body + extra


@pytest.fixture()
def real_query(monkeypatch):
    monkeypatch.undo()  # conftest 의 차단을 풀고 진짜 _query 를 쓴다 (127.0.0.1 로만 나간다)
    servers = []

    def run(responder, timeout=WAIT):
        server = LocalDns(responder)
        servers.append(server)
        return server, dnsbl._query(f"4.3.2.1.{ZEN}", "127.0.0.1", timeout, port=server.port)

    yield run
    for server in servers:
        server.close()


class TestWireClient:
    def test_query_packet_is_a_plain_a_question(self, real_query):
        server, _ = real_query(lambda q: reply_packet(q, rcode=3))
        ident, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", server.question[:12])
        assert (flags, qdcount, ancount, nscount, arcount) == (0x0100, 1, 0, 0, 0)
        expected = b"".join(bytes([len(p)]) + p.encode() for p in f"4.3.2.1.{ZEN}".split(".")) + b"\x00"
        assert server.question[12:] == expected + struct.pack("!HH", 1, 1)

    def test_nxdomain(self, real_query):
        assert real_query(lambda q: reply_packet(q, rcode=3))[1] == ("nxdomain", [])

    def test_a_records_are_returned(self, real_query):
        _, answer = real_query(lambda q: reply_packet(q, addresses=["127.0.0.2", "127.0.0.4"]))
        assert answer == ("noerror", ["127.0.0.2", "127.0.0.4"])

    def test_error_code_answer_end_to_end(self, real_query):
        _, (rcode, addresses) = real_query(lambda q: reply_packet(q, addresses=["127.255.255.254"]))
        assert dnsbl.judge(ZEN, rcode, addresses)["status"] == "error"

    @pytest.mark.parametrize("rcode, text", [(2, "SERVFAIL"), (5, "REFUSED"), (9, "DNS 오류 코드 9")])
    def test_failure_rcodes_raise(self, real_query, rcode, text):
        with pytest.raises(dnsbl.DnsError, match=text):
            real_query(lambda q: reply_packet(q, rcode=rcode))

    def test_timeout_raises(self, real_query):
        with pytest.raises(dnsbl.DnsError, match="시간 초과"):
            real_query(lambda q: None, timeout=0.2)

    @pytest.mark.parametrize(
        "responder",
        [
            lambda q: b"\x00",  # 너무 짧음
            lambda q: b"\xff\xff" + reply_packet(q, addresses=["127.0.0.2"])[2:],  # 다른 질의의 응답(ID 불일치)
            lambda q: q,  # 응답 비트가 없는 패킷
            lambda q: reply_packet(q, addresses=["127.0.0.2"])[:-3],  # 잘린 레코드
            lambda q: struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180, 1, 1, 0, 0) + b"\x3f" * 20,
            lambda q: struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180, 0, 5, 0, 0),  # 레코드 수만 큼
        ],
    )
    def test_malformed_responses_raise_cleanly(self, real_query, responder):
        with pytest.raises(dnsbl.DnsError, match="응답 형식 오류"):
            real_query(responder)

    def test_non_a_records_are_ignored(self, real_query):
        def responder(q):
            header = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180, 1, 2, 0, 0)
            txt = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 3) + b"\x02hi"
            a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.2")
            return header + q[12:] + txt + a

        assert real_query(responder)[1] == ("noerror", ["127.0.0.2"])

    def test_bad_query_name_is_rejected_before_sending(self):
        with pytest.raises(dnsbl.DnsError):
            dnsbl._encode_name("a..b")
        with pytest.raises(dnsbl.DnsError):
            dnsbl._encode_name("x" * 64 + ".example")


# ── API·캐시·UI 연동 ─────────────────────────────────────────────────
class TestApi:
    def test_endpoint_returns_three_state_list(self, call, dns):
        dns.set(ZEN, ("noerror", ["127.255.255.254"]))
        response = call("POST", "/api/source/dnsbl", json={"ip": "8.8.8.8"})
        assert response.status_code == 200
        body = response.get_json()
        assert body["ok"] is True and body["origin"] == "passive" and body["source"] == "dnsbl"
        zen = by_list(body)[ZEN]
        assert zen == {
            "list": ZEN,
            "status": "error",
            "code": "127.255.255.254",
            "codes": ["127.255.255.254"],
            "detail": "공용·오픈 리졸버 경유 질의는 거부됨",
        }

    def test_security_checks_apply(self, call, dns):
        assert call("POST", "/api/source/dnsbl", json={"ip": "8.8.8.8"}, token=None).status_code == 403
        assert call("POST", "/api/source/dnsbl", json={"ip": "8.8.8.8"}, origin="https://evil.example").status_code == 403
        assert call("POST", "/api/source/dnsbl", json={"ip": "8.8.8.8"}, host="http://evil.example").status_code == 403
        assert call("POST", "/api/source/dnsbl", data="ip=8.8.8.8", content_type="text/plain").status_code == 415
        assert call("POST", "/api/source/dnsbl", json={"ip": "example.com"}).status_code == 400
        assert call("POST", "/api/source/dnsbl", json={"ip": "8.8.8.8.zen.spamhaus.org"}).status_code == 400
        assert dns.calls == []

    def test_config_lists_dnsbl_and_hides_it_when_disabled(self, call, monkeypatch):
        assert "dnsbl" in call("GET", "/api/config").get_json()["sources"]
        monkeypatch.setattr(config, "ENABLE_DNSBL", False)
        assert "dnsbl" not in call("GET", "/api/config").get_json()["sources"]

    def test_lookup_is_logged_without_codes(self, call, dns, log_file):
        dns.set(ZEN, ("noerror", ["127.0.0.2"]))
        call("POST", "/api/source/dnsbl", json={"ip": "8.8.8.8"})
        (line,) = log_file.read_text(encoding="utf-8").splitlines()
        assert "lookup ip=8.8.8.8 class=public source=dnsbl origin=passive result=ok" in line


class TestCacheRules:
    @pytest.fixture()
    def store(self, tmp_path):
        return cache_module.Cache(str(tmp_path / "cache.sqlite"), ttl=6 * 3600)

    def test_complete_result_is_cached_and_refresh_adds_snapshot(self, dns, store):
        dns.set(SPAMCOP, ("noerror", ["127.0.0.2"]))
        first = sources.run("dnsbl", "8.8.8.8", cache=store)
        second = sources.run("dnsbl", "8.8.8.8", cache=store)
        assert (first["cached"], second["cached"]) == (False, True)
        assert len(dns.calls) == 3
        assert second["data"] == first["data"]
        sources.run("dnsbl", "8.8.8.8", cache=store, refresh=True)
        assert len(dns.calls) == 6
        assert len(store.history("8.8.8.8", "dnsbl")) == 1  # 같은 내용이면 확인 시각만 갱신
        dns.set(SPAMCOP, ("nxdomain", []))
        sources.run("dnsbl", "8.8.8.8", cache=store, refresh=True)
        assert len(store.history("8.8.8.8", "dnsbl")) == 2  # 달라지면 덮어쓰지 않고 쌓는다

    # 조회 불가가 섞인 결과(partial)의 캐시 규칙은 tests/test_hardening.py 의 TestDnsblPartialCache 에 있다.

    def test_other_sources_still_cache_as_before(self, http, store):
        from conftest import FakeResponse
        from test_sources import INTERNETDB

        http.add(INTERNETDB, FakeResponse(200, {"ports": [53]}))
        sources.run("internetdb", "8.8.8.8", cache=store)
        assert sources.run("internetdb", "8.8.8.8", cache=store)["cached"] is True


class TestUi:
    def test_page_has_blacklist_section(self, call):
        page = call("GET", "/").get_data(as_text=True)
        assert 'id="card-dnsbl"' in page and "블랙리스트" in page
        assert "<script>" not in page

    def test_frontend_renders_three_states_as_text(self):
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        assert 'PASSIVE_SOURCES = ["internetdb", "rdap", "ipapi", "dnsbl", ...REPUTATION_SOURCES]' in script
        start = script.index("function dnsblStatusText")
        body = script[start:script.index("// ── 평판", start)]
        for text in ("등재", "등재 아님", "조회 불가"):
            assert f'"{text}"' in body or f"`{text}" in body
        assert "127.255.255" not in body.split("function dnsblStatusText")[1]  # 판정은 서버가 한다
        assert "innerHTML" not in script

    def test_readme_mentions_public_resolver_limit(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "DNSBL" in readme and "공용 DNS" in readme and "조회 불가" in readme
