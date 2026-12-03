"""Hosted-mode plumbing for ``virelia proxy --transport http``: env-driven
config, the /healthz route, and Google OAuth gated to an email domain.

A hosted proxy is a public URL that hands out masked upstream data, so it
must never run open by accident: binding off-loopback without
``VIRELIA_AUTH`` set is refused unless ``VIRELIA_AUTH=none`` says so
explicitly.

Environment (all optional unless noted):

- ``VIRELIA_UPSTREAMS``       inline JSON ``{"mcpServers": {...}}`` (instead of --config)
- ``VIRELIA_POLICY``          preset name or YAML path (instead of --policy)
- ``VIRELIA_BASE_URL``        public URL, e.g. https://virelia.onrender.com
                              (falls back to Render's ``RENDER_EXTERNAL_URL``)
- ``VIRELIA_AUTH``            ``google`` | ``none``
- ``VIRELIA_GOOGLE_CLIENT_ID`` / ``VIRELIA_GOOGLE_CLIENT_SECRET``   (google)
- ``VIRELIA_ALLOWED_DOMAINS`` comma-separated email domains          (google, required)
- ``VIRELIA_JWT_SIGNING_KEY`` stable secret so issued tokens survive restarts
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
GOOGLE_SCOPES = ["openid", "https://www.googleapis.com/auth/userinfo.email"]


class HostedConfigError(ValueError):
    """Hosted-mode settings are missing or unsafe."""


def load_upstreams(config_path: str | None, env: Mapping[str, str] = os.environ) -> dict:
    """--config wins; otherwise VIRELIA_UPSTREAMS (inline JSON)."""
    if config_path:
        path = Path(config_path)
        text = path.read_text()
        return yaml.safe_load(text) if path.suffix in (".yaml", ".yml") else json.loads(text)
    inline = env.get("VIRELIA_UPSTREAMS", "").strip()
    if not inline:
        raise HostedConfigError("no upstreams: pass --config or set VIRELIA_UPSTREAMS")
    try:
        config = json.loads(inline)
    except json.JSONDecodeError as err:
        raise HostedConfigError(f"VIRELIA_UPSTREAMS is not valid JSON: {err}") from err
    if not isinstance(config, dict):
        raise HostedConfigError("VIRELIA_UPSTREAMS must be a JSON object")
    return config


def base_url(env: Mapping[str, str] = os.environ) -> str:
    return (env.get("VIRELIA_BASE_URL") or env.get("RENDER_EXTERNAL_URL") or "").strip()


def allowed_hosts(env: Mapping[str, str] = os.environ) -> list[str]:
    """The public hostname from the base URL, so fastmcp's Host-header
    guard accepts requests arriving through a tunnel or platform router."""
    base = base_url(env)
    host = urlparse(base).hostname if base else None
    return [host] if host else []


def email_allowed(claims: Mapping[str, Any] | None, domains: list[str]) -> bool:
    """Fail closed: a verified email whose domain matches exactly."""
    if not claims or not domains:
        return False
    email = claims.get("email")
    if not isinstance(email, str) or email.count("@") != 1:
        return False
    verified = claims.get("email_verified")
    if verified is not True and str(verified).lower() != "true":
        return False
    domain = email.rsplit("@", 1)[1].lower()
    return domain in {d.strip().lower() for d in domains if d.strip()}


def build_auth(host: str, env: Mapping[str, str] = os.environ):
    """Return a fastmcp auth provider, or None for an explicitly open server."""
    mode = env.get("VIRELIA_AUTH", "").strip().lower()
    if mode == "none":
        return None
    if not mode:
        if host in _LOOPBACK:
            return None
        raise HostedConfigError(
            f"refusing to serve on {host} without auth: set VIRELIA_AUTH=google "
            "(or VIRELIA_AUTH=none to run open on purpose)"
        )
    if mode != "google":
        raise HostedConfigError(f"unknown VIRELIA_AUTH={mode!r} (expected google or none)")

    missing = [
        key
        for key in (
            "VIRELIA_GOOGLE_CLIENT_ID",
            "VIRELIA_GOOGLE_CLIENT_SECRET",
            "VIRELIA_ALLOWED_DOMAINS",
        )
        if not env.get(key, "").strip()
    ]
    if not base_url(env):
        missing.append("VIRELIA_BASE_URL")
    if missing:
        raise HostedConfigError("VIRELIA_AUTH=google needs " + ", ".join(missing))
    domains = [d for d in env["VIRELIA_ALLOWED_DOMAINS"].split(",") if d.strip()]
    return _domain_gated_google(
        domains,
        client_id=env["VIRELIA_GOOGLE_CLIENT_ID"],
        client_secret=env["VIRELIA_GOOGLE_CLIENT_SECRET"],
        base_url=base_url(env),
        required_scopes=GOOGLE_SCOPES,
        jwt_signing_key=env.get("VIRELIA_JWT_SIGNING_KEY") or None,
        # hd= only pre-selects the account in Google's picker; the gate enforces.
        extra_authorize_params={"hd": domains[0].strip()} if len(domains) == 1 else None,
    )


def _domain_gated_google(domains: list[str], **kwargs):
    from fastmcp.server.auth.providers.google import GoogleProvider

    class DomainGatedGoogleProvider(GoogleProvider):
        """Every request re-validates the token; reject other domains there so
        initialize and list_tools are denied too, not just tool calls."""

        async def load_access_token(self, token: str):
            access = await super().load_access_token(token)
            if access is None or not email_allowed(access.claims, domains):
                return None
            return access

    return DomainGatedGoogleProvider(**kwargs)


def add_health_route(server) -> None:
    from starlette.responses import JSONResponse

    @server.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(_request):
        return JSONResponse({"status": "ok"})
