# DECOY-X: Living Hacker Trap (Smart Decoy System)

DECOY-X is a smart, context-aware deception assistant for security teams. It runs a convincing fake server that attackers
want to break into. Every move they make is captured and scored with explainable rules. The attacker is profiled from
their behaviour, and the system decides what to recommend next: alert, block-rule review, or burn-and-rebuild of the trap.
It never changes a firewall by itself; a human administrator always makes the final call.

## Chosen vertical

**Cybersecurity: Build a Living Hacker Trap (Smart Decoy System).**

| What the challenge asks for | How DECOY-X delivers it |
|---|---|
| Smart, dynamic assistant | The decoy shell adapts to the attacker: known commands are answered from a per-instance fake machine, unknown ones are generated on the fly by an LLM (optional) using the decoy's own host facts, so answers stay consistent. |
| Logical decision making based on user context | Each event is scored from its type, payload patterns, scanner user agent, repeat activity from the same source and threat-intel reputation. The session as a whole is profiled (bot, script kiddie, human operator). Score thresholds then drive the next action. |
| Practical, real-world usability | Docker Compose deployment, role-based console, canary tokens you can plant in real documents, Active Directory honey accounts, SIEM (CEF/syslog, signed webhook) and Slack/Teams alerts. |
| Responsible implementation | Human-in-the-loop for every block rule; the decoy never executes attacker input, never stores passwords and has no internet access. |

## Approach and decision logic

```
attacker ─► decoy (port 8080) ──report──► monitor /api/ingest
                                            │
         1. normalise    clamp and validate untrusted fields
         2. identify     honey-user login? planted canary API key?
         3. score        base score by event type
                         + payload patterns (SQLi, traversal, reverse shell, credential files ...)
                         + scanner / scripted user agent
                         + repeat activity from this source (last 10 min)
                         + bad reputation from threat intel
                         = 0..100, every point listed with its reason
         4. decide       >= 65  -> block-rule recommendation for admin review
                         >= 65  -> Slack / Teams alert with action buttons
                         every event -> SIEM, live dashboard
         5. profile      timing, regularity, techniques, assets explored
                         -> Automated Bot / Script Kiddie / Targeted Human Operator + evidence
         6. respond      admin approves -> audit trail + decoy burned and rebuilt
                         session idle 15 min -> tainted decoy replaced automatically
```

Severity bands: Low < 40 <= Medium < 65 <= High < 85 <= Critical. Canary and honey-user hits are Critical on their own,
because no legitimate user ever touches them.

## How it works

| Component | Responsibility | Code |
|---|---|---|
| Decoy | Fake admin portal, database console, bait files, API and simulated terminal. A seed generates a whole fake machine (vendor hardware, MAC prefix, kernel, users, live-looking logs) with no VM or container tells. | `decoys/decoy_server.py`, `decoys/fakehost.py` |
| Decision engine | Normalise, score, recommend, notify. | `app/routes.py` (`process`), `app/detection.py`, `app/response.py` |
| Profiling | Explainable attacker classification. | `app/profiling.py` |
| Threat intel | AbuseIPDB, VirusTotal, Shodan for public IPs only, cached 24 h, at most one lookup per IP per hour. | `app/intel.py` |
| Adaptive shell | LLM output for unknown commands, run from the monitor, rate-limited and cached. | `app/adaptive.py` |
| Lifecycle | Burn and rebuild through the docker CLI with argv lists (never a shell), new seed, new bait, optional new IP. | `app/lifecycle.py` |
| Canary tokens | Web beacon, fake API key, Word and PDF documents that call home. | `app/canary_tokens.py`, `app/admin.py` |
| Integrations | CEF over syslog, HMAC-signed webhook, Slack Block Kit buttons (signature checked, user allow-list), Teams card. | `app/integrations.py` |
| Live console | Server-Sent Events stream, falls back to polling automatically. | `app/stream.py`, `app/static/dashboard.js` |
| Access control | `analyst` read-only, `admin` acts. Login throttling, CSRF header, audit log. | `app/auth.py` |

## Quick start

Local demo (Python 3.11+):

```
pip install -r requirements-dev.txt
python run.py            # prints a one-time admin password, or set ADMIN_PASSWORD first
```

Open http://127.0.0.1:5000, sign in, choose a demo scenario and press **Run safe demo**. The demo uses RFC 5737
documentation addresses only, no real traffic.

Full stack with the decoy:

```
cp .env.example .env     # replace every change-me value (both services refuse to start otherwise)
docker compose up --build
```

Console on http://127.0.0.1:5000 (bound to localhost only), decoy on port 8080: `/admin`, `/db`, `/files/`,
`/api/v1/status`, `POST /terminal`.

### Three-minute demo

1. Run **Automated bot**. Open an event: the profile says Automated Bot with its evidence, and the intel card shows sample data.
2. Run **Human operator** (about 60 s). The honey-user login and the bait file turn Critical. Press **Replay session**.
3. Approve the block recommendation. The audit trail names you and the Fleet tab shows the decoy was burned and rebuilt.
4. Fleet tab, **Team accounts**: add an analyst, sign in as them; approve buttons are gone and the API returns 403.
5. Canary tokens tab: create a web beacon, open its URL from another device and watch the hit arrive live.

## Testing

```
pytest                   # 88 tests
```

The suite covers scoring and severity boundaries, profiling, intel parsing and lookup de-duplication, RBAC and CSRF,
login throttling, session cookie flags, rule-text injection, docker argv safety, burn-and-rebuild and idle sweeps,
Slack signature checks and actions, SIEM payload escaping, canary tokens end to end, the SSE stream, security headers,
weak-secret refusal, the decoy's stealth and proxy-header handling, and accessibility checks on the served HTML
(labels, tabs, skip link, no inline scripts). GitHub Actions runs the tests and a syntax check of the front-end
scripts on every push (`.github/workflows/tests.yml`).

## Security

- **Secrets:** no hard-coded keys. The monitor and the decoy refuse to start with `.env.example` placeholders or keys
  shorter than 16 characters. With no keys at all, the local demo generates random per-run values.
- **Browser:** strict Content-Security-Policy (`script-src 'self'`, no inline script or style), `frame-ancestors 'none'`,
  `nosniff`, no-referrer, `Cache-Control: no-store` on the API. Attacker data is only ever inserted with `textContent`.
- **Sessions:** HttpOnly, SameSite=Strict, 8-hour lifetime, `Secure` and HSTS when `COOKIE_SECURE=1`. Every
  state-changing request (including logout) needs the `X-Requested-With` header.
- **Login:** constant-time comparison against a dummy hash for unknown users, lockout after 5 failures per IP or 10 per
  username in 5 minutes.
- **Inputs:** all ingest fields clamped and validated; block rules are built only from a parsed IP address; docker
  identifiers, port maps and env-file paths are validated and passed as argv; request bodies capped at 64 KB (decoy 8 KB).
- **Decoy containment:** read-only filesystem, all capabilities dropped, no-new-privileges, PID/memory/CPU limits,
  no internet. Proxy headers are ignored unless `TRUST_PROXY=1`, so an attacker cannot spoof their source address.
- **Third parties:** only public IPs are ever sent to intel services; attacker text is escaped before it reaches Slack.

## Efficiency

- SQLite in WAL mode with indexes on every lookup path (source+time, canary id, event type, audit ref, recommendations).
- Live updates via Server-Sent Events instead of polling; the browser debounces bursts into one refresh and only
  reloads the visible tab. Polling is used only while the stream is down.
- Slow integrations, intel lookups and LLM calls run on background threads; a dead SIEM never slows event capture.
- Bounded memory everywhere: rate-limiter keys are pruned, the adaptive cache is an LRU of 500 entries, SSE queues
  drop messages for slow clients, session queries are capped at 500 events.
- No front-end framework or CDN: one small CSS file and two script files.

## Accessibility (WCAG 2.1 AA)

- Landmarks (`header`, `nav`, `main`, `aside`) and a working **Skip to main content** link that appears on focus.
- Dashboard sections are real ARIA tabs (`tablist`, `tab`, `tabpanel`, `aria-selected`) with arrow, Home and End keys.
- Every input has a visible `<label>`; table headers are scoped, the feed has a caption, and scrollable tables are keyboard-focusable.
- A polite live region announces High and Critical events, demo progress and completed actions without re-reading
  the whole feed. Errors appear in an `role="alert"` banner instead of browser pop-ups.
- Keyboard focus is kept when the feed refreshes and moves to the incident panel when one is opened.
- Colour contrast checked for both dark and light themes (text at least 4.5:1, focus rings and field borders at least
  3:1). Severity is always shown as text, never by colour alone.
- Respects `prefers-color-scheme` and `prefers-reduced-motion`; layout works down to 320 px wide.

## Assumptions

- The decoy is deployed where attackers can reach it but real users have no reason to (unused port or hostname), so
  any interaction with it is treated as suspicious.
- One monitor process (one gunicorn worker with threads). The live stream and rate limiter are in-process, so scale
  out would need a shared store such as Redis.
- Canary tokens need `PUBLIC_BASE_URL` to be reachable from outside your network.
- Block rules are produced for ufw/iptables on Linux; administrators apply them in their own change process.
- Threat intel, LLM and chat integrations are optional and switched on only when their keys are set.

## Known limits

- The decoy is a simulation, not a real OS: a determined attacker can still find tells (timing, shallow filesystem,
  unimplemented commands).
- The decoy joins an `exposed` network to publish port 8080; also block its outbound traffic at the host firewall.
- A new IP on rebuild needs `DECOY_IP_POOL`; otherwise Docker chooses. The docker lifecycle backend expects the
  monitor to run on the host; never mount the docker socket into a container.
- Word and PDF tokens may be blocked by Protected View or a reader prompt; web beacons and API-key tokens are reliable.
- Profiling labels are heuristics for triage, not attribution.
- The decoy itself runs on Werkzeug's threaded server (it is a fake target); the monitor runs under gunicorn in Docker.

## Project structure

```
app/            monitor: decision engine, API, console
  static/       app.css, dashboard.js, login.js
  templates/    dashboard.html, login.html
decoys/         attacker-facing decoy and fake host profile
tests/          pytest suite
run.py          local entry point (gunicorn uses run:app)
Dockerfile, docker-compose.yml, .env.example
```
