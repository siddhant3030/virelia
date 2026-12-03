# Hosted proxy: virelia for claude.ai web

claude.ai (web, desktop chat, mobile) runs no plugin hooks, so the prompt
guard can't exist there. What *can* be guarded is everything that arrives
through connectors: host `virelia proxy` as a remote MCP server, add it as a
custom connector, and Claude only ever sees masked tool results.

```
claude.ai ──HTTPS──▶ virelia proxy (hosted) ──▶ upstream MCP server(s)
                     masks results (and, with --scan-arguments, inputs)
```

| Guard | Claude Code | claude.ai web |
|---|---|---|
| Prompt guard | hook | ❌ no hook surface |
| Tool-input guard | hook | ✅ proxy `--scan-arguments` |
| Tool-output masking | proxy | ✅ proxy |

## Run it locally

```bash
uv tool install 'virelia[proxy]'

VIRELIA_UPSTREAMS='{"mcpServers": {"demo": {"command": "python",
  "args": ["examples/demo_upstream.py"]}}}' \
virelia proxy --transport http --policy ngo-default
# → http://127.0.0.1:8000/mcp   (health: /healthz)
```

`examples/demo_upstream.py` serves invented beneficiary records, so you can
see masking without touching real data.

## Configuration

Everything comes from flags or environment variables. Free hosts have no
persistent disk, so nothing depends on local files.

| Setting | Meaning |
|---|---|
| `--transport http` | serve streamable HTTP instead of stdio |
| `--host` / `--port` / `--path` | bind address (default `127.0.0.1`), port (`$PORT` or 8000), endpoint (`/mcp`) |
| `VIRELIA_UPSTREAMS` | inline `{"mcpServers": {...}}` JSON, instead of `--config` |
| `VIRELIA_POLICY` | preset or YAML path, instead of `--policy` |
| `VIRELIA_BASE_URL` | public URL; falls back to Render's `RENDER_EXTERNAL_URL` |
| `VIRELIA_AUTH` | `google` or `none` (see below) |
| `VIRELIA_GOOGLE_CLIENT_ID` / `_SECRET` | Google OAuth client |
| `VIRELIA_ALLOWED_DOMAINS` | comma-separated email domains allowed in, e.g. `projecttech4dev.org` |
| `VIRELIA_JWT_SIGNING_KEY` | stable secret so issued tokens survive restarts |
| `VIRELIA_HMAC_SALT` | pins the audit salt (otherwise regenerated per container) |

`--audit /dev/stdout` sends hash-only audit events to the platform log.

HTTP mode is **stateless**: claude.ai spreads its requests across many
hosts and doesn't always send the MCP session header, and a stateful server
rejects those, so tool calls hang. Stateless also means a restart drops no
MCP sessions.

### Auth is not optional off-loopback

A hosted proxy hands out upstream data to whoever can reach it. Binding to
anything other than loopback without `VIRELIA_AUTH` set is **refused**.
`VIRELIA_AUTH=none` runs open on purpose, for a throwaway tunnel against the
demo upstream only.

With `VIRELIA_AUTH=google`, claude.ai signs users in with Google, using
OAuth with dynamic client registration, which claude.ai supports by default.
Every request then re-checks the token. Anything other than a **verified**
email whose domain exactly matches `VIRELIA_ALLOWED_DOMAINS` is rejected,
including `initialize` and `list_tools`. Subdomains and look-alike domains
are rejected too.

## Deploy on Render (free)

1. **Google OAuth client.** In Google Cloud Console → *APIs & Services*:
   - *OAuth consent screen*: user type **Internal**. This lets only your
     Workspace accounts in, a second layer on top of the domain gate.
   - *Credentials → Create OAuth client ID → Web application*.
   - Authorized redirect URI: `https://<service>.onrender.com/auth/callback`.
2. **Render.** *New → Blueprint* → pick this repo. `render.yaml` creates a
   free Docker web service and generates the JWT key and salt. Paste the
   Google client ID and secret when prompted.
3. **Check it's up.** `curl https://<service>.onrender.com/healthz`
4. **Add the connector.** In claude.ai, go to *Settings → Connectors → Add
   custom connector* (on Enterprise, an Owner adds it org-wide). The URL is
   `https://<service>.onrender.com/mcp`, then sign in with Google.
5. **Swap in real upstreams.** Set `VIRELIA_UPSTREAMS` to your remote
   servers (`{"url": "https://…/mcp", "headers": {...}}`). Then remove the
   direct connectors to those same servers, or users can bypass the proxy.

**Free-tier caveats.**
- Render's free service sleeps after 15 idle minutes and takes about a
  minute to wake. claude.ai's OAuth steps time out after 10 s, so the first
  connect after a sleep can fail; retry it.
- A free uptime pinger hitting `/healthz` every 10 minutes keeps the service
  awake, and 750 free hours covers one service for a whole month.
- OAuth client registrations live on the container's disk. A redeploy or
  restart makes users reconnect. Pointing fastmcp's `client_storage` at
  Redis (Upstash has a free tier) fixes this and is the next step.

Other hosts: **Google Cloud Run** has a generous free tier and cold starts
of a few seconds, but needs a billing account. Use the same image and env,
with `--host 0.0.0.0`. An **Oracle Always Free** VM gives you an always-on
server that you manage yourself.

## Limits to know

- **Shared upstream identity.** The proxy talks to every upstream with one
  credential, so all users act as that account. That suits org service
  accounts. Per-user upstream auth is future work.
- **No vault in hosted mode.** One vault shared across users would let one
  user rehydrate another's tokens. Use mask and redact policies, not
  `tokenize`.
- **Regex and structural detection only on free tiers.** The `[ner]` and
  `[gliner]` extras don't fit in 512 MB. Names are still caught by key-name
  heuristics in structured results (`"name": …`), but not in free text.
- **Stdio upstreams must exist in the image.** `npx`- or `uvx`-launched
  servers need their runtime installed. Prefer remote (`url`) upstreams.
