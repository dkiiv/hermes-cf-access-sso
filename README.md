# hermes-cf-access-sso

A Hermes Agent plugin that lets Cloudflare Access log you in to the Hermes web
dashboard. If Access already let you in, you don't get a second password
prompt. The signed Access token (the `Cf-Access-Jwt-Assertion` header) becomes
your dashboard session.

Plugin name: `cf-access-sso`. Provider name on the login page: `cfaccess`.

## Why it exists

The Hermes dashboard always asks for a login when it listens on anything but
loopback, and `--insecure` no longer turns that off. Binding to loopback and
publishing through a Cloudflare Tunnel doesn't work either: Hermes rejects the
public `Host` header unless you declare it in `dashboard.public_url`, and
declaring it turns the login back on.

So the dashboard needs a credential, and Cloudflare Access has already checked
one. This plugin is an auth provider that trusts Access, after verifying the token Access sends.

## How it works

Two pieces. Neither one ever blocks a request.

1. **Bridge** (`CfAccessBridgeMiddleware` in `core.py`). An ASGI middleware that
   sits in front of the dashboard's auth gate. If a request carries an Access
   assertion and the assertion verifies, the bridge adds it to the request's
   `Cookie` header as `hermes_session_at`, the cookie the gate already reads,
   under every name the gate may look for (`__Host-`, `__Secure-`, bare). Over
   HTTPS the gate reads only the prefixed name its own setter writes. The bridge
   then checks with Hermes's own cookie reader that the gate will see it. A
   request without a valid assertion passes through unchanged.
2. **Provider** (`CfAccessProvider` in `core.py`). A `DashboardAuthProvider` the
   gate calls to check the session cookie. It verifies the token again on its
   own. The bridge only offers a token; it can't create a session by itself.

The session has no state. The assertion is the session token, so the session
ends when the Access session ends. The plugin stores no secret and issues no
refresh token.

## Threat model

### What a token has to pass

Every check runs in the bridge and again in the provider:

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

### A request that didn't come through Access

If a request reaches the dashboard some other way (the LAN, a port forward, a
misrouted tunnel), it has no `Cf-Access-Jwt-Assertion` header. The bridge does
nothing and the normal gate runs: browsers go to `/login`, API calls get 401.

If someone adds the header themselves, the token fails the signature check.
The bridge logs a `reject` line, adds nothing, and the gate runs as usual. A
token also fails if it was signed for a different Access application, has
expired, or names an email that isn't allowed. A junk value in the session
cookie fails the provider's check the same way.

### The password fallback

The plugin adds a provider. It doesn't remove one. The bundled password
provider stays registered, so:

- From the wired LAN, where requests reach the dashboard port directly with no
  Access in the path, you log in with the dashboard password as before.
- If Access, the tunnel or this plugin breaks, the password still works.

If a browser already holds a real Hermes session (for example from a password
login), the bridge leaves it alone.

### What it doesn't protect against

- **A stolen assertion.** Anyone holding a valid assertion can use it until it
  expires, but only for this application's `aud`. That is the same exposure as
  a stolen Access cookie. Keep Access session lengths short.
- **An exposed origin.** Access should be the only way in from the internet.
  If the dashboard port is reachable from the internet directly, the password
  form is exposed to the internet too, as it would be without this plugin.
- **Debug capture.** `capture_raw_header: true` writes full assertions to the
  plugin log. Those are live credentials until they expire. Leave it off unless
  you are debugging, and turn it off afterwards.

### Fail-closed defaults

- `mode` defaults to `observe`: verify and log, never log anyone in.
- `enforce` refuses to run without `team_domain`, `audience` and
  `allowed_emails` (or an explicit `allow_any_email: true`). It drops back to
  `observe` and logs why.
- An empty `allowed_emails` admits nobody, even in `observe` mode.
- If the bridge hits an error, the request passes through untouched. A plugin
  bug means no SSO, not a broken dashboard.
- If Cloudflare's key endpoint can't be reached, the provider raises a provider
  error instead of reporting "not logged in". A token that isn't a JWT at all
  just counts as "not mine".

## What it touches

- **Network:** fetches `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`
  (Cloudflare's public keys for your team) at most once per key every 5
  minutes.
- **Files:** appends JSON lines to `<HERMES_HOME>/logs/cf-access-sso.log`
  (`inject`, `reject` with a reason, `observe`, and `inject_unread` if a Hermes
  update stops the gate reading the injected cookie). Tokens are not written unless
  `capture_raw_header` is on.
- **Config:** reads its own `plugins.entries.cf-access-sso.settings` from
  `config.yaml`.
- **Hermes internals:** `dashboard/api.py` imports `hermes_cli.web_server` to
  add the bridge middleware to the dashboard app while it starts. Hermes has
  no public plugin hook for dashboard request middleware yet, so a Hermes
  update could break this. If it does, the password login keeps working.
- No shell commands, no background processes, no stored credentials.

## Install

Requirements: Hermes Agent with the web dashboard, and a Cloudflare Access
self-hosted application in front of the dashboard's hostname (usually through a
Cloudflare Tunnel). PyJWT and cryptography are already Hermes dependencies.

```bash
hermes plugins install dkiiv/hermes-cf-access-sso --no-enable
```

Or copy the repo into `~/.hermes/plugins/cf-access-sso/`.

Then configure it (next section), enable it, and restart the dashboard:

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
| `mode` | `observe` | `off`: inert. `observe`: verify and log, log no one in. `enforce`: verified assertions become sessions. |
| `team_domain` | none | Your Access team domain. A bare team name is expanded to `<name>.cloudflareaccess.com`. |
| `audience` | none | Accepted `aud` values. Required for `enforce`. |
| `allowed_emails` | none | Who may hold a session. Required for `enforce` unless `allow_any_email` is set. |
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
curl -s localhost:9119/api/auth/providers     # lists basic and cfaccess
tail ~/.hermes/logs/cf-access-sso.log         # inject / reject (+reason) / observe
```

Once you are logged in, `/api/plugins/cf-access-sso/status` shows the resolved
config and counters for verified, rejected and injected requests. It sits
behind the gate like any other API route.

## Tested on

- Hermes Agent v0.22.5+1578.gbe32e21 (a build from 2026-10-25), Python 3.11,
  PyJWT 2.13.0, cryptography 50.0.0. This is the setup the live checks below
  ran on.
- The unit tests also pass against the `v0.22.5` release tag (Python 3.14.4,
  PyJWT 2.15.1, cryptography 50.0.1). CI runs that setup.
- 1.0.3: unit and real-gate tests pass against `v0.22.5` and `v0.23.5`
  (Python 3.14.9). CI runs both tags.

Checked against a live dashboard behind Cloudflare Access with a real Access
assertion on 2026-11-05:

| Request | Result |
|---|---|
| `/` with a real assertion | 200 |
| `/api/auth/me` with a real assertion | `provider: cfaccess`, the allowlisted email |
| `/auth/login?provider=cfaccess` (the login button) | 302 to `/` |
| `/` with no assertion | 302 to `/login` |
| `/api/sessions` with no token, a junk token, or a cookie-only junk token | 401 |
| a real token with the wrong `aud`, an email not on the list, or a changed payload | rejected |
| the public URL without signing in to Access | 302 to the Access login |
| the password login | still works (a wrong password gets 401) |

Checked again on 2026-11-24 after deploying 1.0.1:

| Request | Result |
|---|---|
| `/api/sessions` with a forged assertion header (valid JWT, unknown signing key) | 401, `reject` logged |
| `/api/sessions` with that token in the session cookie | 401 (1.0.0 answered 503, see Changes) |
| `/` with no assertion | 302 to `/login` |
| the public URL without signing in to Access | 302 to the Access login |

`hermes plugins validate` passes. It warns about the `hermes_cli.web_server`
import described above.

## Run the tests

The tests make their own RSA keys and stub Cloudflare's key endpoint, so they
run offline. They import Hermes, so run them with a Python that has Hermes
installed.

With an existing Hermes install:

```bash
PYTHONPATH=~/.hermes/hermes-agent ~/.hermes/hermes-agent/venv/bin/python tests/test_cf_access_sso.py
```

The file runs without pytest and prints `40 passed, 0 failed`.
`tests/test_real_gate.py` runs the bridge in front of Hermes's real dashboard
app and auth gate (over https and http) in a child process with a throwaway
`HERMES_HOME`, so it never touches a real install:

```bash
PYTHONPATH=~/.hermes/hermes-agent ~/.hermes/hermes-agent/venv/bin/python tests/test_real_gate.py
```

With pytest available:

```bash
python -m pytest tests -q
```

In a clean environment (this is what CI does). Hermes pins its dependencies
in `uv.lock`, so install it with `uv sync`, not `pip install`:

```bash
git clone --depth 1 --branch v0.23.5 https://github.com/NousResearch/hermes-agent
(cd hermes-agent && uv sync --frozen -p 3.14 && uv pip install -p .venv/bin/python pytest)
hermes-agent/.venv/bin/python -m pytest tests -q
```

## Limits

- It depends on dashboard internals: the `hermes_session_at` cookie names, and
  the dashboard importing plugin APIs early enough to add middleware. After a
  `hermes update`, run both test files. If login breaks, use the password and
  check the log (`inject_unread` means the cookie names changed again).
- One Access application per dashboard. Several `aud` values are accepted, but
  they all have to belong to one team.

## Changes

- **1.0.3** (2026-12-01): Access login works again on Hermes v0.23.x. Since
  hermes-agent #136773 the gate reads only the `__Host-` (or, behind a proxy
  prefix, `__Secure-`) session cookie over HTTPS. 1.0.2 offered the bare name,
  so behind cloudflared the gate saw no session and the browser looped on
  `/login`. The bridge now offers every variant, asks Hermes's own cookie reader
  whether a browser cookie counts as a session (a bare one over HTTPS no longer
  blocks the bridge), and logs `inject_unread` if the gate still can't read what
  it offered. New `tests/test_real_gate.py` drives the real gate; it fails on
  1.0.2.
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
