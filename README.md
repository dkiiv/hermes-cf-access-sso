# hermes-cf-access-sso

A Hermes Agent plugin that lets Cloudflare Access log you in to the Hermes web
dashboard. If Access already let you in, you don't get a second password
prompt. The signed Access token (the `Cf-Access-Jwt-Assertion` header) is
checked on every request and stands in for a login.

Plugin name: `cf-access-sso`. Provider name: `cfaccess`.

> **This branch (`request-auth-seam`, version 1.1.0) needs the dashboard's
> request-auth seam from [hermes-agent PR #93180](https://github.com/NousResearch/hermes-agent/pull/93180),
> which is not in a release yet.** It was tested against that PR's tip,
> `ec50e769a7`. On a Hermes without the seam, the plugin loads, logs a warning
> and does nothing, and the password login keeps working. For released Hermes
> versions, use `main` (1.0.x), which bridges the assertion with its own
> middleware.

## Why it exists

The Hermes dashboard always asks for a login when it listens on anything but
loopback, and `--insecure` no longer turns that off. Binding to loopback and
publishing through a Cloudflare Tunnel doesn't work either: Hermes rejects the
public `Host` header unless you declare it in `dashboard.public_url`, and
declaring it turns the login back on.

So the dashboard needs a credential, and Cloudflare Access has already checked
one. This plugin is an auth provider that trusts Access, after verifying the
token Access sends.

## How it works

One piece: `CfAccessProvider` in `core.py`, a `DashboardAuthProvider` with
`supports_request_auth = True`.

The dashboard's auth gate calls the provider's `verify_request_auth(request)`
for a protected request that has no valid session cookie. The provider reads
`Cf-Access-Jwt-Assertion` and verifies it (see the threat model). If the token
passes, the provider returns a session for that one request. If anything else
arrives, it returns nothing, and the gate carries on to its normal login.

There is no middleware, no cookie rewriting, and no import of Hermes internals.
The gate runs `verify_request_auth` in a worker thread, so the RSA check and
the occasional key fetch never block the event loop.

## Session lifetime

The decision: **verify the assertion on every request, and keep no session of
our own.**

- The gate calls `verify_request_auth` on every request that has no session
  cookie. The returned session lives on `request.state` for that request only.
- No cookie is set. The gate sets none for request-auth sessions. Checked live:
  no `Set-Cookie` on any request-auth response.
- `expires_at` is the assertion's `exp`. `access_token` and `refresh_token` are
  empty, because nothing downstream needs them and there is nothing to refresh.
- The only cache is Cloudflare's public keys, for 5 minutes.
- So an Access logout, an expired Access session, or a change to the Access
  policy takes effect on the next request. (`allowed_emails` is read when the
  dashboard starts, so changing it needs a restart.)

Caching the verified assertion was the alternative. It would save about 0.4 ms
per request (measured, see below), and it would let a revoked Access session
live on in Hermes until the cache expired. Not worth it.

## Threat model

### What a token has to pass

- **Signature.** RS256 only, checked against the team's public keys at
  `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`. The key is chosen
  by `kid`. Keys are cached for 5 minutes, so a key rotation is picked up
  without a restart. `alg=none` and tokens signed by any other key fail.
- **Issuer.** `iss` must equal `https://<team>.cloudflareaccess.com`.
- **Audience.** `aud` must match the AUD tag of your Access application. This
  stops a token issued for another app on the same team from working here.
- **Time.** `exp` and `iat` are required, with 60 seconds of leeway. `sub` and
  `iss` are required too.
- **Type.** `type` must be `app`. Org-level tokens are rejected.
- **Email.** The token must carry an email, and it must be on
  `allowed_emails`. Service tokens have no email, so they never get a session.
  `allow_any_email: true` turns the list off, for setups where the Access
  policy is the only boundary you want.

Trust comes from the signature, not from where the request came from.
cloudflared usually runs on the same host as the dashboard, so the socket peer
is loopback for every request, and an allowlist of proxy addresses would add
nothing.

### A request that didn't come through Access

If a request reaches the dashboard some other way (the LAN, a port forward, a
misrouted tunnel), it has no `Cf-Access-Jwt-Assertion` header. The provider
returns nothing and the normal gate runs: browsers go to `/login`, API calls
get 401.

If someone adds the header themselves, the token fails the signature check.
The provider logs a `reject` line and returns nothing, and the gate runs as
usual. A token also fails if it was signed for a different Access application,
has expired, or names an email that isn't allowed.

### The password fallback

The plugin adds a provider. It doesn't remove one. The bundled password
provider stays registered, so:

- From the wired LAN, where requests reach the dashboard port directly with no
  Access in the path, you log in with the dashboard password as before.
- If Access, the tunnel or this plugin breaks, the password still works.

A browser that holds a valid password session is served by that session; the
gate doesn't ask the plugin. If the browser's session cookies are dead (expired,
or signed with an old secret) and the request comes through Access, the gate
asks the plugin, lets the request in, and clears the dead cookies.

### What it doesn't protect against

- **A stolen assertion.** Anyone holding a valid assertion can use it until it
  expires, but only for this application's `aud`. That is the same exposure as
  a stolen Access cookie. Keep Access session lengths short.
- **An exposed origin.** Access should be the only way in from the internet.
  If the dashboard port is reachable from the internet directly, the password
  form is exposed to the internet too, as it would be without this plugin.
- **Sign out.** The dashboard's Sign out button doesn't end the Access session,
  so the next page load is let straight back in. To really sign out, use your
  Access logout URL, `https://<team>.cloudflareaccess.com/cdn-cgi/access/logout`.
- **Debug capture.** `capture_raw_header: true` writes full assertions to the
  plugin log. Those are live credentials until they expire. Leave it off unless
  you are debugging, and turn it off afterwards.

### Fail-closed defaults

- `mode` defaults to `observe`: verify and log, never log anyone in.
- `enforce` refuses to run without `team_domain`, `audience` and
  `allowed_emails` (or an explicit `allow_any_email: true`). It drops back to
  `observe` and logs why.
- An empty `allowed_emails` admits nobody, even in `observe` mode.
- If Cloudflare's key endpoint can't be reached, the provider raises a provider
  error and the gate answers 503 instead of a misleading "not logged in". A
  token that isn't a JWT, or whose `kid` the team never issued, just counts as
  "not mine" (401).

## What it touches

- **Network:** fetches `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`
  (Cloudflare's public keys for your team) at most once per key every 5
  minutes.
- **Files:** appends JSON lines to `<HERMES_HOME>/logs/cf-access-sso.log`:
  `accept` once per assertion (not once per request), `reject` with a reason,
  `outage`, and `observe`. Tokens are not written unless `capture_raw_header`
  is on. Hermes itself writes a `request_auth_success` line per request to
  `logs/dashboard-auth.log`.
- **Config:** reads its own `plugins.entries.cf-access-sso.settings` from
  `config.yaml`.
- **Hermes surfaces:** `ctx.register_dashboard_auth_provider` and the
  request-auth seam. `dashboard/api.py` only serves a status route.
- No shell commands, no background processes, no stored credentials.

## Install

Requirements: Hermes Agent with the request-auth seam (see the note at the top)
and the web dashboard, and a Cloudflare Access self-hosted application in front
of the dashboard's hostname (usually through a Cloudflare Tunnel). PyJWT and
cryptography are already Hermes dependencies.

Copy the repo into `~/.hermes/plugins/cf-access-sso/`, configure it (next
section), enable it, and restart the dashboard:

```bash
hermes plugins enable cf-access-sso
systemctl --user restart hermes-dashboard   # or however you run `hermes dashboard`
```

## Configure

In `~/.hermes/config.yaml`:

```yaml
plugins:
  entries:
    cf-access-sso:
      settings:
        mode: observe                  # start here; switch to enforce once it verifies
        team_domain: myteam.cloudflareaccess.com
        audience: [<your Access app's AUD tag>]
        allowed_emails: [you@example.com]
        capture_raw_header: false      # debug only, see the threat model
```

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `observe` | `off`: not registered. `observe`: verify and log, log no one in. `enforce`: verified assertions are let in. |
| `team_domain` | none | Your Access team domain. A bare team name is expanded to `<name>.cloudflareaccess.com`. |
| `audience` | none | Accepted `aud` values. Required for `enforce`. |
| `allowed_emails` | none | Who may get in. Required for `enforce` unless `allow_any_email` is set. |
| `allow_any_email` | `false` | Admit any identity the Access policy admits. |
| `capture_raw_header` | `false` | Write full assertions to the log. Debug only. |
| `log_file` | `<HERMES_HOME>/logs/cf-access-sso.log` | Where the JSON lines go. |

Finding the AUD tag: it is on the Access application's overview page in the
Cloudflare dashboard. You can also run in `observe` mode, open the site once
through Access, and read `aud` (or `unverified.aud`) from the log.

To admit another person, add them to the Access policy **and** to
`allowed_emails`, then restart the dashboard.

## Check it

```bash
tail ~/.hermes/logs/cf-access-sso.log                       # accept / reject (+reason) / outage / observe
grep request_auth_success ~/.hermes/logs/dashboard-auth.log | tail -3
```

`cfaccess` doesn't appear in `/api/auth/providers`, because that lists the
login page's choices and there is nothing to click. Once you are in,
`/api/plugins/cf-access-sso/status` shows the resolved config and the counters
(verified, rejected, accepted, outages).

## Tested on

hermes-agent PR #93180 at `ec50e769a7` (2026-11-28), Python 3.14, uvicorn
0.54.0, run from source with the web UI built, behind a real Cloudflare Access
application with Google sign-in. Checked on 2026-11-29.

Through Access in a real browser:

| Case | Result |
|---|---|
| Open the dashboard through Access | loads, no password prompt; 40 `request_auth_success` audit lines in about a minute |
| Chat tab (`/api/pty` websocket) | the websocket ticket is minted from the request-auth session, with no session cookie (6 tickets, `pty accepted ... cred=ticket`) |
| Sign out, then open the dashboard again | Sign out lands on the password page; the next page load is let straight back in (see "Sign out" above) |

Replaying a real Access assertion captured from that login, against the same
build:

| Case | Result |
|---|---|
| Valid assertion: `/api/auth/me`, `/`, `/api/config` | 200, `provider: cfaccess`, `expires_at` equals the assertion's `exp`, no `Set-Cookie` |
| Valid assertion: `POST /api/auth/ws-ticket` with no cookie | 200, ticket issued |
| Dead password cookies (tampered) plus the assertion | 200, and the dead cookies are cleared |
| Stale password cookie (basic secret rotated) plus the assertion | 200 on `/` and `/api/config`, cookies cleared |
| Stale password cookie, no assertion | 302 to `/login` |
| Valid password cookie plus the assertion | served by the password session (`provider: basic`) |
| Audience pinned to another app | 401 / 302 to `/login`, `reject: InvalidAudienceError` |
| Real email not on the allowlist | 401 / 302 to `/login`, `reject: ... not in allowed_emails` |
| Real assertion with the clock moved 2 minutes past `exp` (in process) | rejected, `ExpiredSignatureError` |

Synthetic tokens against the same build:

| Case | Result |
|---|---|
| Forged signature with the team's real `kid` | 401 / 302 to `/login`, `reject: InvalidSignatureError` |
| `alg=none` with the real `kid` | 401, `reject: InvalidAlgorithmError` |
| Unknown `kid` | 401 (not 503) |
| Not a JWT | 401 |
| No header | 302 to `/login`; the password login works; a wrong password gets 401 |
| Key endpoint unreachable, cold cache | 503 `Auth provider 'cfaccess' unreachable`; with no header, still 401 |

Cost of verifying on every request, measured in process with the real
assertion and the real key set:

| | p50 | p95 | p99 |
|---|---|---|---|
| `verify_request_auth`, key cache warm, 500 calls | 0.40 ms | 0.44 ms | 0.48 ms |
| first call (fetches the keys) | 190 to 280 ms, once per 5 minutes | | |

Over HTTP, `GET /api/auth/me` 300 times each: request auth p50 3.90 ms and
p95 5.07 ms, a password session cookie p50 4.01 ms and p95 5.26 ms. The
difference is within the noise.

`hermes plugins validate` passes with no warnings on `ec50e769a7` and on
v0.22.5.

## Run the tests

The tests make their own RSA keys and stub Cloudflare's key endpoint, so they
run offline. They import Hermes, so run them with a Python that has Hermes
installed. They also pass on v0.22.5, which has no seam: they call the
provider directly.

```bash
python -m pytest tests -q              # or: python tests/test_cf_access_sso.py  (35 passed, 0 failed)
```

In a clean environment (this is what CI does on this branch). Hermes pins its
dependencies in `uv.lock`, so install it with `uv sync`, not `pip install`:

```bash
git init hermes-agent && cd hermes-agent
git fetch --depth 1 https://github.com/tubaman/hermes-agent ec50e769a7d3d5f00578ae5360589eec2d945da0
git checkout FETCH_HEAD && uv sync --frozen -p 3.14 && uv pip install -p .venv/bin/python pytest && cd ..
hermes-agent/.venv/bin/python -m pytest tests -q
```

## Limits

- Needs the request-auth seam (PR #93180). Without it the plugin is inert.
- One Access application per dashboard. Several `aud` values are accepted, but
  they all have to belong to one team.
- While Cloudflare's key endpoint is unreachable and the cache is cold, a
  request that carries an assertion gets 503 rather than the password page.
  Through Access every request carries one, so use the LAN and the password in
  that case.

## Changes

- **1.1.0** (request-auth-seam branch, unreleased): ported to the dashboard's
  request-auth seam (`supports_request_auth` / `verify_request_auth`). Removed
  the ASGI middleware, the cookie injection and the `hermes_cli.web_server`
  import. The provider is no longer a cookie-session provider and is not
  offered on the login page. `accept` is logged once per assertion instead of
  once per request.
- **1.0.2** (2026-11-29): the default log path comes from Hermes's
  `get_hermes_home()`, so it follows the active profile instead of reading
  `HERMES_HOME` directly.
- **1.0.1** (2026-11-24): a well-formed JWT whose `kid` the team never issued
  now counts as "not my token", so the gate answers 401. 1.0.0 treated it as a
  key-endpoint outage, and the gate answered 503 "Auth provider unreachable". It
  never let anyone in either way. Found by sending a forged token to the live
  deployment. Upstream Hermes made the same fix in its bundled providers
  (hermes-agent #136773).
- **1.0.0** (2026-11-05): first version.

## License

MIT. See `LICENSE`.
