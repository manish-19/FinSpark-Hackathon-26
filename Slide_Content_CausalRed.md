# FinSpark Hackathon 2026 — Slide Content

**Project: CausalRed — Provable Web Attack-Surface Defense**
*Don't just detect attacks. Prove why they work — and prove the fix.*

Fill each slide with the content below. Placeholders in `[brackets]` are yours to complete.

---

## Slide 1 — Title

**Team Name:** [your team name]
**Team Bio:** [1–2 lines — who you are, background]
**Date:** [presentation date]

Project title: **CausalRed — Provable Web Attack-Surface Defense**
Tagline: Don't just *detect* attacks — **prove** why they work, and **prove** the fix with a theorem prover.

---

## Slide 2 — Problem Statement

Modern security tools tell you *that* something is vulnerable, but not *why*, and they can't prove a fix actually closes the hole. LLM red-teaming tools (PyRIT, RedAGPT, Mindgard) just run prompts and see what sticks — the output is a probabilistic guess, not evidence.

For banks and enterprises this is a real gap: security teams drown in unranked "findings," waste effort on issues that aren't truly exploitable, and ship "fixes" with no guarantee they work. Audit and compliance need *proof*, not confidence scores.

We chose this problem because trust in a security verdict should be verifiable. CausalRed maps a site's live attack surface, builds a causal model of *why* each attack chain is exploitable, and **machine-checks every verdict with the Z3 theorem prover** — every "exploitable" comes with a satisfying model, every recommended fix comes with a formal (UNSAT) proof that it eliminates the goal.

---

## Slide 3 — Pre-Requisite

- **Runtime:** Python 3.12–3.14 (backend), Node 18+ (frontend), or Docker + Docker Compose for one-command run.
- **Inputs the tool needs:** a target URL to attach and scan; optionally a public GitHub repo URL or source archive for the code audit (SAST); optionally an uploaded Sysmon log for host-log detection.
- **Authorization:** Active (intrusive) scanning runs *only* on sites you own or have written permission to test — enforced server-side via an ownership/authorization gate.
- **Network:** outbound internet for the live CISA KEV threat feed (falls back to a bundled snapshot offline).
- **No paid APIs or datasets required.** All dependencies are open source. Optional add-ons (webhook alerts, plain-English proof narration, vulnerable demo target) are off by default and configured via `.env`.

---

## Slide 4 — Tools or Resources

**Backend:** FastAPI · httpx · **Z3 SMT solver** (formal verification) · Pydantic · optional Redis
**Frontend:** React 18 · Vite · TailwindCSS · **React Flow** (interactive causal graph)
**Security knowledge bases (local, no paid API):** MITRE ATT&CK technique mapping · CISA KEV catalog · OWASP Top 10 (2021 web) + API Top 10 (2023) · CWE mapping
**Analysis engines:** custom passive/active web scanners, network (TCP) scanner, CVE correlation, SAST code scanner, AI-exposure/data-governance checks, Sigma rules for host logs
**ML contract stubs (swap-in ready):** snnTorch-compatible spiking risk scorer, RLlib-compatible red-team planner, DoWhy + PyTorch-Geometric for causal discovery
**Deploy:** Docker Compose (frontend + backend + redis)

All open source — no paid external APIs.

---

## Slide 5 — Supporting Functional Documents

- **README** — full architecture, run instructions, API reference, and the formal-proof explanation.
- **Core workflow (user/logic flow):** Attach a site → run scan (passive by default, or authorized active) → pipeline runs recon → builds causal graph → Z3 verifies exploitability & mitigations → risk scored → results returned to UI (findings, causal graph, proofs, MITRE, OWASP, CVEs, APIs).
- **How the proof works:** for each attacker goal we compile a closed-world boolean theory — `condition == OR(enabling observations)` and `goal == condition AND NOT(mitigation)`. Assert facts with `mitigation=false` and ask Z3 for a model → if `goal` is true it's *exploitable* (with the satisfying assignment). Assert `mitigation=true` and `goal=true` → an **UNSAT** result is a machine-checked proof the goal is unreachable once mitigated. Using biconditionals (`==`) is what lets a fix drive the goal to UNSAT.
- **Separate modality:** upload Sysmon logs → Sigma detections (mimikatz/pwdump/getmail) → Z3-proven host escalation chain.

---

## Slide 6 — Key Differentiators & Adoption Plan

**Key differentiators**
- **Provable, not probabilistic** — every verdict is backed by a Z3 model; every fix by a formal UNSAT proof. Competitors (PyRIT, RedAGPT, Mindgard) only run prompts and observe outcomes.
- **Causal, not correlational** — a structural causal model explains *why* a chain is exploitable and supports `do()`-interventions to test fixes.
- **Real scanning, safe by design** — active probes are non-destructive, authorization-gated, and rate-limited (60-request cap, concurrency 5).
- **Breadth** — web + API + network + code (SAST) + host-log detection, mapped to MITRE ATT&CK, OWASP, CWE, and CISA KEV.

**Adoption plan**
- Start as a self-serve tool for security teams / pentesters (Docker, one command).
- Integrate into CI/CD as a pre-deploy gate (fail the build on a Z3-confirmed exploitable goal).
- Roll into SOC workflows via webhook alerts that fire only on proven, high-risk findings.
- Enterprise path: swap ML stubs (SNN scorer, RL planner, causal-discovery GNN) for research-grade models without changing the API.

---

## Slide 7 — GitHub Repository Link & Supporting Diagrams / Screenshots

- **GitHub:** [paste your repository URL]
- Supporting visuals to include: the React Flow **causal graph** view, a Z3 proof (SAT model + UNSAT mitigation), the OWASP Top 10 scorecard, and the live CISA KEV threat ticker.
- Project layout (backend `app/` = FastAPI routes, pipeline, scanners, causal engine, Z3 verify, MITRE, store, models; frontend `src/` = Dashboard, ScanView, CodeAudit pages + CausalGraph component).

---

## Slide 8 — Business Potential and Relevance

- **Market:** application security testing, red-teaming, and continuous compliance — a large, growing spend for banks, fintech, and any org with a public web/API footprint.
- **Why it matters now:** AI-driven attacks and AI data-ingestion (which crawlers can scrape your site/PII) are new risk surfaces CausalRed already checks.
- **Real-world use cases:** pre-deployment security gate in CI/CD; continuous attack-surface monitoring; audit-ready evidence for compliance (proofs, not scores); third-party/vendor assessment; SOC alert triage on *proven* exploitable findings.
- **Long-term:** the "provable verdict + provable fix" model extends beyond web — to cloud IaC, internal apps, and host/endpoint chains (already demonstrated via the Sysmon → Z3 escalation path).

---

## Slide 9 — Uniqueness of Approach and Solution

- **Formal verification of security verdicts** — using an SMT theorem prover (Z3) to *prove* exploitability and *prove* mitigations is rare in commercial tooling.
- **Causal structural model** — reasons about *why* (observation → condition → goal) and supports interventions, versus flat vulnerability lists.
- **Closed-world biconditional theory** — the modeling trick (`==` not one-way implication) is what makes a fix provably drive the goal to UNSAT.
- **Evidence over confidence** — differentiates sharply from LLM red-teamers that "run prompts and see what sticks."
- **Unified, mapped output** — web + API + network + code + host, all correlated to MITRE ATT&CK, OWASP, CWE, and CISA KEV in one pipeline.

---

## Slide 10 — User Experience

- **Simple entry:** open the UI, paste a domain into **Attach & Scan** — passive scan runs by default, safe on any reachable host.
- **One dashboard:** findings, the interactive causal graph (React Flow), formal proofs, MITRE mapping, OWASP scorecards, CVEs, and API risks in a single view.
- **Progressive depth:** casual users get a clear risk grade and plain-English narration; advanced users can inspect the Z3 model and intervene on the causal graph.
- **Guardrails are invisible but firm:** intrusive scans require explicit authorization; unauthorized active requests silently degrade to safe passive.
- **Live context:** a threat-feed ticker shows the latest actively-exploited CVEs (CISA KEV).

---

## Slide 11 — Scalability

- **Stateless API + pluggable store:** in-memory by default, automatically uses **Redis** when `REDIS_URL` is set — enabling horizontal scaling across workers/branches.
- **Async, bounded scanning:** httpx async I/O with hard request caps and concurrency limits keeps load predictable as target/scan volume grows; scans never become a hammering event.
- **Containerized:** Docker Compose services (frontend + backend + redis) scale independently; ready for orchestration (e.g. Kubernetes) in banking environments.
- **Model-swap without API change:** heuristic ML stubs expose fixed output contracts, so research-grade SNN/RL/causal-GNN models can be scaled in behind the same interfaces.
- **Multi-tenant ready:** per-site attachment and authorization model supports many sites/users across an enterprise.

---

## Slide 12 — Ease of Deployment and Maintenance

- **One command:** `docker compose up --build` brings up UI (8080) and API (8000); an optional `--profile demo` starts a vulnerable target (VAmPI) for live active-scan demos.
- **Local dev is two terminals:** standard `pip install` + uvicorn for backend, `npm install` + Vite for frontend; the dev server proxies `/api` so you only visit one port.
- **Fail-safe add-ons:** webhook alerts, LLM proof narration, and demo target are all off by default and never touch the correctness path — the Z3 verdict is identical whether they're on or off.
- **Clean interfaces:** ML components are stubbed behind fixed contracts, so upgrades don't ripple through the pipeline.
- **Health/observability:** `GET /api/health` reports engine status and which add-ons are active.

---

## Slide 13 — Security Considerations

- **Authorization gate (server-enforced):** intrusive active scans run only when the request is `mode:"active"` + `authorized:true` **and** the target is an attached, ownership-asserted site — never trusted from the client. Unauthorized requests degrade to passive.
- **Non-destructive by design:** benign canary/marker payloads, error-signature matching, read-only requests. No destructive payloads, no DoS/flooding, no detection-evasion.
- **Bounded budget:** global 60-request cap + concurrency limit of 5 — a scan can never become an attack.
- **Safe code audit:** repos/archives are read in memory and **never executed**; findings mapped to CWE + OWASP.
- **CVE arsenal is confirmatory, not weaponized:** probes *confirm* correlated CVEs non-destructively rather than exploiting them.
- **Compliance-friendly:** local knowledge bases (MITRE, KEV), no data shipped to paid third parties; alerts fire only on Z3-confirmed, high-risk goals.

---

## Slide 14 — Architecture Diagram & Images

Suggested flow to draw:

```
User / UI (React + React Flow)
        │  attach site / start scan
        ▼
FastAPI  (main.py)  ──►  Pipeline (pipeline.py)
        │                       │
        │            ┌──────────┼─────────────────────────┐
        │            ▼          ▼            ▼             ▼
        │      Passive/Active  Network    Code SAST   AI-exposure
        │       scanners       scanner    scanner      checks
        │            │          │            │             │
        │            └──────────┴─────►  Findings  ◄───────┘
        │                                   │
        │                     CVE correlation + CISA KEV + MITRE
        │                                   │
        │                        Causal Engine (SCM, do())
        │                                   │
        │                     Z3 Formal Verification
        │                     (SAT=exploitable, UNSAT=fix proven)
        │                                   │
        │                     Spiking risk scorer → grade
        ▼                                   ▼
   Store (in-memory / Redis)  ◄────  Results (findings, graph, proofs,
                                     MITRE, OWASP, CVEs, APIs) → UI
```

Add screenshots of the causal graph, a Z3 proof, and the OWASP scorecard.

---

## Slide 15 — Solution Screenshots & Video & GitHub Link

- **GitHub:** [repository URL]
- **Demo video:** [link]
- **Screenshots to include:** Dashboard (attach & scan), ScanView with findings + causal graph, a Z3 SAT model + UNSAT mitigation proof, OWASP/API Top 10 scorecards, Code Audit (SAST) results, host-log escalation proof, live threat ticker.
- **Live demo tip:** run `docker compose --profile demo up`, attach `http://localhost:5000` (VAmPI), and run an authorized active scan to show a proven exploitable chain and its verified fix.

---

## Slide 16 — Thank You

**Team members:**
- [Name — role — contact]
- [Name — role — contact]
- [Name — role — contact]

Closing note: *CausalRed — because a security verdict you can't verify is just a guess. We prove the attack, and we prove the fix.*
