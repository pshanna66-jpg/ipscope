"""첫 화면에서 API 키를 넣고 지우는 기능 (keystore.py, /api/keys/<name>)."""
import json
import os
import stat

import pytest

import config
import keystore
import sources
from conftest import BASE_URL

GOOD = "a1B2c3D4e5F6a7B8c9D0e1F2a3B4c5D6"
OTHER = "0123456789abcdef0123456789abcdef"


@pytest.fixture()
def keys_path(tmp_path):
    return tmp_path / "keys.json"


def put(call, name, key):
    return call("PUT", f"/api/keys/{name}", json={"key": key})


class TestSave:
    def test_saved_key_turns_the_source_on(self, call, keys_path):
        assert "virustotal" not in sources.enabled()
        response = put(call, "virustotal", GOOD)
        assert response.status_code == 200
        assert response.get_json() == {"ok": True, "name": "virustotal", "registered": True}
        assert config.API_KEYS["virustotal"] == GOOD
        assert "virustotal" in sources.enabled()
        assert json.loads(keys_path.read_text()) == {"virustotal": GOOD}

    def test_key_file_is_private(self, call, keys_path):
        put(call, "abuseipdb", GOOD)
        if os.name == "posix":
            assert stat.S_IMODE(keys_path.stat().st_mode) == 0o600

    def test_value_is_never_sent_back(self, call):
        assert GOOD not in put(call, "virustotal", GOOD).get_data(as_text=True)
        config_text = call("GET", "/api/config").get_data(as_text=True)
        assert GOOD not in config_text
        slots = {slot["name"]: slot for slot in call("GET", "/api/config").get_json()["key_slots"]}
        assert slots["virustotal"]["stored"] is True and slots["abuseipdb"]["stored"] is False

    def test_value_is_not_logged(self, call, log_file):
        put(call, "virustotal", GOOD)
        text = log_file.read_text()
        assert "key_change service=virustotal action=saved" in text and GOOD not in text

    def test_surrounding_spaces_are_dropped(self, call):
        assert put(call, "virustotal", f"  {GOOD}\n").status_code == 200
        assert config.API_KEYS["virustotal"] == GOOD

    @pytest.mark.parametrize("bad", ["", "short", "has space inside 0123456789", "x" * 201, "<script>alert(1)</script>ab", "키" * 20])
    def test_malformed_keys_are_refused(self, call, keys_path, bad):
        response = put(call, "virustotal", bad)
        assert response.status_code == 400
        assert bad == "" or bad not in response.get_data(as_text=True)
        assert config.API_KEYS["virustotal"] == "" and not keys_path.exists()

    @pytest.mark.parametrize("body", ["text", [], {"key": 5}, {"other": GOOD}])
    def test_body_must_carry_a_string_key(self, call, body):
        assert call("PUT", "/api/keys/virustotal", json=body).status_code == 400

    @pytest.mark.parametrize("name", ["greynoise", "dnsbl", "nope", "..%2f.env"])
    def test_only_listed_services_take_a_key(self, call, keys_path, name):
        assert put(call, name, GOOD).status_code == 404
        assert not keys_path.exists()


class TestRemove:
    def test_removed_key_turns_the_source_off(self, call, keys_path):
        put(call, "virustotal", GOOD)
        response = call("DELETE", "/api/keys/virustotal")
        assert response.status_code == 200 and response.get_json()["registered"] is False
        assert config.API_KEYS["virustotal"] == "" and not keys_path.exists()

    def test_removing_goes_back_to_the_env_key(self, call, monkeypatch):
        monkeypatch.setitem(config.API_KEYS, "virustotal", OTHER)
        put(call, "virustotal", GOOD)
        assert config.API_KEYS["virustotal"] == GOOD
        assert call("DELETE", "/api/keys/virustotal").get_json()["registered"] is True
        assert config.API_KEYS["virustotal"] == OTHER

    def test_env_key_cannot_be_removed_from_the_screen(self, call, monkeypatch):
        monkeypatch.setitem(config.API_KEYS, "virustotal", OTHER)
        assert call("DELETE", "/api/keys/virustotal").status_code == 409
        assert config.API_KEYS["virustotal"] == OTHER

    def test_other_keys_stay(self, call, keys_path):
        put(call, "virustotal", GOOD)
        put(call, "abuseipdb", OTHER)
        call("DELETE", "/api/keys/virustotal")
        assert json.loads(keys_path.read_text()) == {"abuseipdb": OTHER}


class TestGuards:
    def test_needs_the_session_token(self, call, keys_path):
        assert call("PUT", "/api/keys/virustotal", json={"key": GOOD}, token="wrong").status_code == 403
        assert call("DELETE", "/api/keys/virustotal", token=None).status_code == 403
        assert not keys_path.exists()

    def test_refuses_other_origins_and_hosts(self, call, keys_path):
        assert call("PUT", "/api/keys/virustotal", json={"key": GOOD}, origin="https://evil.example").status_code == 403
        assert call("PUT", "/api/keys/virustotal", json={"key": GOOD}, host="http://evil.example:18765").status_code == 403
        assert not keys_path.exists()

    def test_refuses_form_posts(self, call, keys_path):
        response = call("PUT", "/api/keys/virustotal", data=f"key={GOOD}", content_type="application/x-www-form-urlencoded")
        assert response.status_code == 415 and not keys_path.exists()


class TestLoad:
    def test_stored_keys_are_loaded_at_start(self, keys_path):
        keys_path.write_text(json.dumps({"virustotal": GOOD, "greynoise": GOOD, "abuseipdb": "bad key"}))
        keystore.load(str(keys_path))
        assert config.API_KEYS == {"virustotal": GOOD, "abuseipdb": "", "greynoise": ""}

    @pytest.mark.parametrize("content", ["", "not json", "[]", '{"virustotal": 5}'])
    def test_broken_file_is_ignored(self, keys_path, content):
        keys_path.write_text(content)
        keystore.load(str(keys_path))
        assert config.API_KEYS["virustotal"] == ""

    def test_stored_key_wins_over_env(self, keys_path, monkeypatch):
        monkeypatch.setitem(config.API_KEYS, "virustotal", OTHER)
        keys_path.write_text(json.dumps({"virustotal": GOOD}))
        keystore.load(str(keys_path))
        assert config.API_KEYS["virustotal"] == GOOD


class TestPage:
    def test_page_has_the_key_panel(self, call):
        html = call("GET", "/").get_data(as_text=True)
        assert 'id="keys-panel"' in html and 'id="key-list"' in html

    def test_key_file_is_ignored_by_git(self):
        from conftest import ROOT

        assert "keys.json" in (ROOT / ".gitignore").read_text().split()
