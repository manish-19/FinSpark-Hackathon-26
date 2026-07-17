# CausalRed — Provable Web Attack-Surface Defense

> Don't just *detect* attacks. **Prove** why they work — and prove the fix.

### 🎥 Demo video: **https://youtu.be/HVRrwk7IYkk**

[![Watch the demo](https://img.shields.io/badge/▶_Watch_the_2--min_demo-FF2D55?style=for-the-badge)](https://youtu.be/HVRrwk7IYkk)

CausalRed attaches to a company's public website, maps its live attack surface,
builds a **causal model of *why*** each attack chain is exploitable, and then
**machine-checks the result with the Z3 theorem prover**. Every "this is
exploitable" verdict comes with a satisfying model; every recommended fix comes
with a formal (UNSAT) proof that it eliminates the goal.

This is the differentiator vs. LLM red-teaming tools (PyRIT, RedAGPT, Mindgard):
they *run prompts and see what sticks*. CausalRed produces **provable attack
chains** and **verified mitigations** — across both **runtime** (a live URL) and
**code** (a GitHub repo or upload).

### Capabilities at a glance

- **Prove business impact** — locates fund-movement endpoints and Z3-answers
  *“can an attacker reach money transfer?”* with a proof, then proves the fix.
- **Runtime scanning** — passive recon + authorized active exploit probes
  (XSS, SQLi, traversal, CORS, sensitive files) with formal verification.
- **Authorized auth testing** — active **username enumeration** (CWE-204) and a
  non-destructive **brute-force protection test** (CWE-307) — no credential cracking.
- **Code audit (SAST)** — scan a repo/upload for AWS · database · JWT-signing ·
  Azure · Google · payment-gateway secrets (each with an *exploit-impact* line),
  plus injection, weak crypto, IaC and dependency risks — CWE + OWASP mapped.
- **Threat intelligence** — CVE correlation, CISA-KEV / ransomware linkage,
  OWASP Top 10 (web + API), MITRE ATT&CK, and a live threat-feed ticker.
- **Third-party / supply-chain risk** — fingerprints Razorpay, Stripe, AWS, Azure,
  Salesforce, Zoho, Cloudflare and maps each to its risk chain.
- **Host-log detection** — a separate Sysmon-log modality (Sigma + IOC → Z3-proven
  escalation chain) for mimikatz / pwdump / getmail / mapiget.
- **Built for banking** — findings roll up to auditable, compliance-aligned
  (OWASP · MITRE · CWE · CISA-KEV) evidence, not just a score.

> All intrusive checks are **authorization-gated, non-destructive, and rate-limited**.
> No credential cracking, no DoS, no detection-evasion.

---

## What actually runs (and what's a plug-in point)

This is a hackathon build. The core value proposition is **fully real and
demoable**; the heavy research-grade ML is stubbed behind clean interfaces so it
can be swapped in without touching the API.

| Layer | Status | Implementation |
| --- | --- | --- |
| **Passive scanner** | ✅ real | Live HTTP + TLS handshake + security-header / cookie analysis (`app/scanner.py`) |
| **Active scanner** | ✅ real | Intrusive, authorized-only exploit probes: reflected-XSS, error-based SQLi, path-traversal, open-redirect, CORS, HTTP-methods, sensitive-file (`app/active_scan.py`) |
| **Username enumeration** | ✅ real | Authorized-only active check: differential analysis (status/length/message/timing) on login·register·forgot-password to confirm account enumeration — CWE-204, T1589, non-destructive (`app/login_enum.py`) |
| **Brute-force protection test** | ✅ real | Authorized-only: sends ≤8 wrong logins to a *non-existent* account and checks for rate-limit/lockout/backoff/CAPTCHA — flags missing protection (CWE-307, T1110). Does **not** crack credentials (`app/bruteforce.py`) |
| **Network scanner** | ✅ real | Authorized-only, bounded async TCP connect scan (nmap-style) of top ports + exposed-service findings (`app/netscan.py`) |
| **CVE verification arsenal** | ✅ real | Authorized-only, non-destructive probes that *confirm* correlated CVEs (e.g. Apache path-traversal) — not weaponized exploits (`app/cve_probe.py`) |
| **AI-exposure checks** | ✅ real | 12 passive data-governance checks: which AI crawlers (GPTBot/ClaudeBot/…) can ingest the site, robots/llms.txt policy, scrapeable PII, leaked paths (`app/aiexposure.py`) |
| **Code audit (SAST)** | ✅ real | Static analysis of a GitHub repo or uploaded archive: secrets (AWS/DB/JWT-signing/Azure/payment keys with exploit-impact), injection, weak crypto, deserialization, IaC & dependency risks — CWE + OWASP mapped, read in memory, never executed (`app/codescan.py`, `app/codesource.py`) |
| **Business-impact reachability** | ✅ real | Locates fund-movement endpoints + JWT/session weaknesses and Z3-proves *“can an attacker reach money transfer?”* as a causal goal with a proven mitigation (`app/bizflow.py`) |
| **Third-party vendor risk** | ✅ real | Fingerprints integrations (Razorpay, Stripe, AWS, Azure, Salesforce, Zoho…) → supply-chain risk, misconfig classes & CVEs (`app/vendors.py`) |
| **CVE correlation** | ✅ real | Version-aware detected/potential CVEs from fingerprints (`app/cve.py`) |
| **CISA KEV / ransomware linkage** | ✅ real | Flags correlated CVEs that are actively exploited / tied to ransomware campaigns (`app/kev.py`) |
| **Host-log detection (Sigma + Z3)** | ✅ real | Separate modality: uploaded Sysmon logs → mimikatz/pwdump/getmail detections → Z3-proven host escalation chain (`app/hostlog.py`, `POST /api/hostscan`) |
| **OWASP Top 10** | ✅ real | 2021 web + 2023 API Top 10 coverage scorecards (`app/owasp.py`, `app/apis.py`) |
| **Causal Engine (SCM)** | ✅ real | Rule-based structural causal model: observation → condition → goal, with `do()`-interventions (`app/causal.py`) |
| **Formal Verification** | ✅ real | **Z3 SMT solver** proves exploitability (SAT + model) and proves mitigations (UNSAT) (`app/verify.py`) |
| **Knowledge graph** | ✅ real | Local MITRE ATT&CK technique mapping — no paid API (`app/mitre.py`) |
| **Live threat feed** | ✅ real | CISA KEV catalog ticker, no API key (`app/threatfeed.py`) |
| **Spiking risk scorer** | 🔌 stub | Heuristic with snnTorch-compatible contract (`app/neural.py`) |
| **RL red-team planner** | 🔌 stub | Greedy heuristic with RLlib-compatible contract (`app/neural.py`) |
| **Redis store** | ✅ optional | In-memory by default; uses Redis automatically if `REDIS_URL` is set (`app/store.py`) |

### Passive vs. Active scanning

- **Passive (default)** — ordinary browser-like GETs only. Non-intrusive, safe on any reachable host.
- **Active (intrusive)** — sends crafted probes to *confirm* vulnerabilities. Governed by three hard guardrails in `app/active_scan.py`:
  1. **Authorization gate** — runs only when the request sets `mode:"active"` + `authorized:true` **and** the target is an *attached* site (asserted ownership). The server enforces this; it is not trusted from the client. Unauthorized active requests silently degrade to passive.
  2. **Non-destructive techniques** — benign canary/marker payloads, error-signature matching, and read-only requests. **No** destructive payloads, **no** DoS/flooding, **no** detection-evasion.
  3. **Bounded budget** — global request cap (60) + concurrency limit (5), so a scan can never become a hammering event.

> ⚠️ **Only run active mode against systems you own or have written permission to test.**
> Active scanning of third-party systems without authorization may be illegal.

---

## Tech stack

- **Backend:** FastAPI · httpx · **Z3** · Pydantic · (optional) Redis
- **Frontend:** React 18 · Vite · TailwindCSS · **React Flow** (causal graph)
- **Fonts/theme:** Space Grotesk / Inter / JetBrains Mono, dark "Causal Red" palette
- **Deploy:** Docker Compose (frontend + backend + redis)

All dependencies are open source — no paid external APIs.

---

## Optional add-ons (all off by default, fail-safe)

Configure via a `.env` file (copy `.env.example`). None of these touch the
correctness path — the Z3 verdict is unchanged whether they are on or off.

| Add-on | Enable with | What it does |
| --- | --- | --- |
| **Webhook alerts** | `ALERT_WEBHOOK_URL` (Slack/Discord) | Pages a channel **only when Z3 confirms an exploitable goal** and risk ≥ `ALERT_MIN_RISK` (default 70). No paid service. |
| **Plain-English proof gloss** | `LLM_API_KEY` (+ `LLM_BASE_URL`/`LLM_MODEL`) | An LLM (default **DeepSeek-V3**) *narrates* each Z3 verdict in plain English. It never decides exploitability, never sees the target, never runs code — if the call fails, the built-in text is used. |
| **Vulnerable demo target** | `docker compose --profile demo up` | Starts **VAmPI** (intentionally-vulnerable REST API) at `http://localhost:5000` to scan. |

Check what's active: `GET /api/health` → `addons` block.

---

## Run it

### Option A — Docker (one command)

```bash
docker compose up --build
```

- UI:      http://localhost:8080
- API:     http://localhost:8000/api/health

To also launch the vulnerable demo target (VAmPI) for an active-scan demo:

```bash
docker compose --profile demo up --build
# then attach  http://localhost:5000  in the UI and run an authorized Active scan
```

### Option B — Local dev (two terminals)

You need **two terminals** open at the repo root
(`E:\FinSpark-Hackathon-26\FinSpark-Hackathon-26`): one for the API, one for the UI.

**Terminal 1 — Backend** (Python 3.12–3.14) — run from the `backend/` folder:

```powershell
# Windows PowerShell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

```bash
# macOS / Linux / Git-Bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

Backend is up when http://localhost:8000/api/health returns `{"status":"ok",...}`.

**Terminal 2 — Frontend** (Node 18+) — run from the `frontend/` folder:

```bash
cd frontend
npm install
npm run dev
```

**Then open → http://localhost:5173** and paste a domain (e.g. `example.com`) into
**Attach & Scan**. The Vite dev server proxies `/api` to the backend on `:8000`,
so you only ever visit port **5173** in the browser.

> The **Live Threat Feed** ticker needs outbound internet to reach the CISA KEV
> catalog; offline, it falls back to a bundled snapshot automatically.

---

## API

| Method | Route | Purpose |
| --- | --- | --- |
| `GET`  | `/api/health` | Engine status |
| `GET`  | `/api/sites` | List attached sites |
| `POST` | `/api/sites` | Attach a site `{url, label?}` |
| `DELETE` | `/api/sites/{id}` | Detach |
| `POST` | `/api/scans` | Start an assessment `{url, label?, mode?, authorized?}` → `{id}`. `mode:"active"` + `authorized:true` on an attached site runs intrusive probes; otherwise passive. |
| `GET`  | `/api/scans/{id}` | Poll assessment (findings, causal graph, proofs, MITRE, **OWASP Top 10, CVEs, APIs**) |
| `GET`  | `/api/scans/{id}/redteam` | Suggested adversary next moves |
| `GET`  | `/api/threatfeed?limit=N` | Live "latest attacks & CVEs" feed (CISA KEV) for the UI ticker |
| `POST` | `/api/hostscan` | Analyze an uploaded Sysmon log `{events:[...]}` → Sigma detections + Z3 escalation proof. Empty body runs the bundled mimikatz sample. |
| `POST` | `/api/codescan` | SAST on a codebase. Multipart form: `github_url=<public repo>` OR `file=<.zip/source>` → CWE/OWASP-mapped findings. |

---

## How the proof works (the interesting part)

For each attacker goal we compile a **closed-world** boolean theory:

```
condition  ==  OR(enabling observations)
goal       ==  condition AND NOT(mitigation)
```

- **Exploitable?** Assert the observed facts with `mitigation = false`, ask Z3 for
  a model. If `goal` is true in that model → *exploitable*, and we return the
  satisfying assignment.
- **Does the fix work?** Assert the same facts with `mitigation = true` and
  `goal = true`, and ask Z3. An **UNSAT** result is a machine-checked proof that
  the goal is unreachable once mitigated — not just a lower risk score.

Using biconditionals (`==`) rather than one-directional implications is what lets
the mitigation actually drive the goal to UNSAT.

---

## Extending toward the full research vision

The stubs in `app/neural.py` expose the exact output contracts the planned models
would satisfy:

- `SpikingRiskScorer.score(findings) -> (risk, grade)` → replace with a **snnTorch** SNN.
- `RedTeamPlanner.next_actions(goals) -> [action]` → replace with an **RLlib** policy.
- `app/causal.py` `build_graph()` → replace hand-authored rules with a **DoWhy +
  PyTorch-Geometric** causal-discovery GNN emitting the same `CausalGraph`.

Nothing else in the pipeline changes.

## Project layout

```
backend/
  app/
    main.py       FastAPI routes
    pipeline.py   scan → causal → verify → score orchestration
    scanner.py    real passive recon (HTTP/TLS/headers/cookies)
    causal.py     structural causal model + interventions
    verify.py     Z3 formal verification
    neural.py     snnTorch / RLlib compatible stubs
    mitre.py      MITRE ATT&CK knowledge slice
    store.py      in-memory / Redis persistence
    models.py     Pydantic schemas
frontend/
  src/
    pages/        Dashboard, ScanView
    components/   Layout, CausalGraph (React Flow), ui primitives
docker-compose.yml
```
