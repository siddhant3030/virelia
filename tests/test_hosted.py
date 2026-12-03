"""Hosted proxy: env config, the fail-closed domain gate, and an end-to-end
run over streamable HTTP against the demo upstream."""

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from virelia.adapters import hosted

ROOT = Path(__file__).resolve().parent.parent


class TestLoadUpstreams:
    def test_inline_env(self):
        env = {"VIRELIA_UPSTREAMS": '{"mcpServers": {"a": {"url": "https://x/mcp"}}}'}
        assert hosted.load_upstreams(None, env) == {"mcpServers": {"a": {"url": "https://x/mcp"}}}

    def test_config_file_wins(self, tmp_path):
        path = tmp_path / "up.yaml"
        path.write_text("mcpServers:\n  b:\n    url: https://y/mcp\n")
        env = {"VIRELIA_UPSTREAMS": '{"mcpServers": {}}'}
        assert hosted.load_upstreams(str(path), env) == {"mcpServers": {"b": {"url": "https://y/mcp"}}}

    @pytest.mark.parametrize("value", ["", "not json", "[1, 2]"])
    def test_missing_or_bad(self, value):
        with pytest.raises(hosted.HostedConfigError):
            hosted.load_upstreams(None, {"VIRELIA_UPSTREAMS": value})


class TestAllowedHosts:
    def test_from_base_url(self):
        env = {"VIRELIA_BASE_URL": "https://virelia.onrender.com"}
        assert hosted.allowed_hosts(env) == ["virelia.onrender.com"]

    def test_render_fallback(self):
        env = {"RENDER_EXTERNAL_URL": "https://virelia-proxy.onrender.com"}
        assert hosted.allowed_hosts(env) == ["virelia-proxy.onrender.com"]

    def test_unset(self):
        assert hosted.allowed_hosts({}) == []


class TestEmailAllowed:
    DOMAINS = ["projecttech4dev.org"]

    def claims(self, email, verified=True):
        return {"email": email, "email_verified": verified}

    def test_exact_domain(self):
        assert hosted.email_allowed(self.claims("a@projecttech4dev.org"), self.DOMAINS)

    def test_case_insensitive(self):
        assert hosted.email_allowed(self.claims("A@ProjectTech4Dev.ORG"), self.DOMAINS)

    def test_string_verified_from_tokeninfo(self):
        assert hosted.email_allowed(self.claims("a@projecttech4dev.org", "true"), self.DOMAINS)

    @pytest.mark.parametrize(
        "email",
        [
            "a@evil-projecttech4dev.org",  # look-alike suffix
            "a@projecttech4dev.org.evil.com",
            "a@sub.projecttech4dev.org",  # subdomains are not the domain
            "a@gmail.com",
            "a@b@projecttech4dev.org",
            "",
            None,
        ],
    )
    def test_rejects(self, email):
        assert not hosted.email_allowed(self.claims(email), self.DOMAINS)

    @pytest.mark.parametrize("verified", [False, "false", None])
    def test_unverified(self, verified):
        assert not hosted.email_allowed(
            self.claims("a@projecttech4dev.org", verified), self.DOMAINS
        )

    def test_no_claims_or_domains(self):
        assert not hosted.email_allowed(None, self.DOMAINS)
        assert not hosted.email_allowed(self.claims("a@projecttech4dev.org"), [])


class TestBuildAuth:
    def test_loopback_may_run_open(self):
        assert hosted.build_auth("127.0.0.1", {}) is None

    def test_public_bind_refuses_without_auth(self):
        with pytest.raises(hosted.HostedConfigError, match="without auth"):
            hosted.build_auth("0.0.0.0", {})

    def test_explicit_none(self):
        assert hosted.build_auth("0.0.0.0", {"VIRELIA_AUTH": "none"}) is None

    def test_unknown_mode(self):
        with pytest.raises(hosted.HostedConfigError, match="unknown"):
            hosted.build_auth("0.0.0.0", {"VIRELIA_AUTH": "github"})

    def test_google_lists_missing(self):
        with pytest.raises(hosted.HostedConfigError, match="VIRELIA_ALLOWED_DOMAINS"):
            hosted.build_auth(
                "0.0.0.0",
                {
                    "VIRELIA_AUTH": "google",
                    "VIRELIA_GOOGLE_CLIENT_ID": "id",
                    "VIRELIA_GOOGLE_CLIENT_SECRET": "secret",
                    "VIRELIA_BASE_URL": "https://v.example",
                },
            )


fastmcp = pytest.importorskip("fastmcp")

GOOGLE_ENV = {
    "VIRELIA_AUTH": "google",
    "VIRELIA_GOOGLE_CLIENT_ID": "id.apps.googleusercontent.com",
    "VIRELIA_GOOGLE_CLIENT_SECRET": "secret",
    "VIRELIA_BASE_URL": "https://v.example",
    "VIRELIA_ALLOWED_DOMAINS": "projecttech4dev.org",
    "VIRELIA_JWT_SIGNING_KEY": "a-long-enough-test-signing-key",
}


class TestDomainGate:
    """The gate sits on load_access_token, which guards every request."""

    def gate(self, monkeypatch, claims):
        from fastmcp.server.auth import AccessToken
        from fastmcp.server.auth.providers.google import GoogleProvider

        async def fake_load(self, token):
            return AccessToken(token=token, client_id="c", scopes=[], claims=claims)

        monkeypatch.setattr(GoogleProvider, "load_access_token", fake_load)
        provider = hosted.build_auth("0.0.0.0", GOOGLE_ENV)
        return asyncio.run(provider.load_access_token("t"))

    def test_allows_org_member(self, monkeypatch):
        claims = {"email": "sid@projecttech4dev.org", "email_verified": "true"}
        assert self.gate(monkeypatch, claims) is not None

    def test_denies_outsider(self, monkeypatch):
        claims = {"email": "sid@gmail.com", "email_verified": "true"}
        assert self.gate(monkeypatch, claims) is None

    def test_denies_missing_email(self, monkeypatch):
        assert self.gate(monkeypatch, {}) is None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def http_proxy(tmp_path):
    port = _free_port()
    upstreams = {
        "mcpServers": {
            "demo": {"command": sys.executable, "args": [str(ROOT / "examples/demo_upstream.py")]}
        }
    }
    env = {k: v for k, v in os.environ.items() if not k.startswith("VIRELIA_")}
    env |= {
        "VIRELIA_UPSTREAMS": json.dumps(upstreams),
        "VIRELIA_HMAC_SALT": "test-salt",
        "VIRELIA_DATA_DIR": str(tmp_path),
        "HOME": str(tmp_path),
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "virelia.cli.main", "proxy", "--transport", "http",
         "--port", str(port), "--policy", "ngo-default"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        import httpx

        for _ in range(100):
            try:
                if httpx.get(f"{url}/healthz", timeout=0.5).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            proc.kill()
            pytest.fail(proc.stdout.read().decode())
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


class TestHttpEndToEnd:
    def run(self, url, tool, args=None):
        async def go():
            async with fastmcp.Client(f"{url}/mcp") as client:
                tools = {t.name for t in await client.list_tools()}
                result = await client.call_tool(tool, args or {}, raise_on_error=False)
                return tools, result

        return asyncio.run(go())

    def test_mirrors_tools_and_masks(self, http_proxy):
        tools, result = self.run(http_proxy, "get_beneficiary", {"beneficiary_id": "B-101"})
        assert {"list_beneficiaries", "get_beneficiary", "get_kyc_record"} <= tools
        dump = json.dumps(result.structured_content) + "".join(
            getattr(c, "text", "") for c in result.content
        )
        assert "lakshmi.devi@example.org" not in dump
        assert "98765 43210" not in dump
        assert "Kothapalli" in dump  # non-PII passes through

    def test_blocks_aadhaar(self, http_proxy):
        _, result = self.run(http_proxy, "get_kyc_record", {"beneficiary_id": "B-101"})
        dump = json.dumps(result.structured_content or {})
        assert "2345 6789 0124" not in dump
        assert "[BLOCKED:ngo-default/govt-financial-block]" in dump

    def test_sessionless_request_is_served(self, http_proxy):
        """claude.ai may send a request with no Mcp-Session-Id; it must not 400."""
        import httpx

        response = httpx.post(
            f"{http_proxy}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Accept": "application/json, text/event-stream"},
            timeout=10,
        )
        assert response.status_code == 200
        assert "get_beneficiary" in response.text
