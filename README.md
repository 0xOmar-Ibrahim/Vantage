# Vantage

**A standalone, scope-enforcing bug bounty orchestrator for authorized security testing.**

Vantage runs a disciplined, repeatable hunting methodology — `recon → map & rank → hunt → validate → report` — over targets you **own or are explicitly authorized to test**. It wraps maintained open-source recon/scan engines, persists state across runs, deduplicates findings, and gates every report behind a scope check, a pre-submission checklist, and evidence hygiene.

> ⚠️ **Authorized use only.** Vantage is for programs that invite testing and for assets you own or have written permission to assess. Scope is enforced in code: nothing is probed unless it is on an explicit in-scope allowlist. Using it against systems you are not authorized to test is prohibited.

---

## Why Vantage

Vantage is **self-contained**. It does not load external plugins or skill bundles at runtime. Its hunting methodology was distilled by studying established bug-bounty references (methodology guides, disclosed-report technique patterns, pre-submission gates) and then **re-implemented natively** as Vantage's own modules and knowledge data files. The references are a textbook, not a dependency — Vantage ships and runs on its own.

What you get:

- **Scope enforced in code** — a hard authorization gate every target must pass before any probe fires.
- **A 5-phase, non-linear workflow** — findings loop back into recon; validation can send work back to hunt.
- **Native vulnerability knowledge** — detection logic and severity mapping live in Vantage's own `knowledge/` data files.
- **A 7-Question Gate** — no finding reaches a report until it passes a pre-submission checklist.
- **Evidence hygiene** — PII, credentials, and tokens are redacted from captured output automatically.
- **Reproducible runs** — persistent per-phase state, cross-run diffing ("what's new since last scan").

---

## Methodology

Vantage implements a **5-phase, non-linear workflow**. Phases are not strictly sequential: assets discovered during `hunt` feed new `recon`, and `validate` can return a finding to `hunt` for more work.

```
         ┌──────────────────────────────────────────────┐
         ▼                                                │
   ① RECON  ──►  ② MAP & RANK  ──►  ③ HUNT  ──►  ④ VALIDATE  ──►  ⑤ REPORT
   enum/osint    attack-surface    vuln          7-Q Gate +      evidence
   scope-gated   scoring/routing   detection     repro capture   hygiene
         ▲                                         │
         └─────────── new assets / pivots ◄────────┘
```

| Phase | Purpose |
|-------|---------|
| **① Recon** | Scope-gated asset discovery: subdomain enum, DNS resolution, HTTP probing, tech fingerprinting. |
| **② Map & Rank** | Score the attack surface and route each asset to the relevant hunting techniques. |
| **③ Hunt** | Run native detection logic per vulnerability class, driven by `knowledge/techniques.yml`. |
| **④ Validate** | Capture reproduction steps and enforce the 7-Question Gate before a finding is accepted. |
| **⑤ Report** | Emit Markdown/HTML/JSON reports with CVSS scoring and evidence hygiene applied. |

### The 7-Question Gate

Every finding must pass a native pre-submission checklist (`core/gate.py`) before it can be exported — e.g. *is the asset in scope? is the impact on the program's accepted-impact list? is it reproducible? is the evidence redacted?* A failed gate blocks report emission.

### Scope boundary

Vantage deliberately targets the **external attack surface**: web apps, APIs, OAuth/JWT, cloud misconfiguration, and external perimeter. It **excludes** internal Active Directory attacks, C2 frameworks, post-exploitation/persistence, and evasion. This boundary is a deliberate design choice that keeps Vantage squarely within authorized-testing use.

---

## Architecture

```
vantage/
├── core/
│   ├── scope.py        # hard authorization gate (allowlist / denylist)
│   ├── gate.py         # 7-Question pre-submission gate
│   ├── engine.py       # async scheduler + rate limiting
│   ├── store.py        # SQLite: assets, findings, runs, phase-state
│   └── config.py       # per-program profiles
├── modules/
│   ├── recon/          # phase 1 — enum, DNS, HTTP probe
│   ├── rank/           # phase 2 — attack-surface scoring + routing
│   ├── hunt/           # phase 3 — vulnerability detection logic
│   └── validate/       # phase 4 — reproduction + gate enforcement
│   └── knowledge/      # Vantage's OWN distilled data (not external plugins)
│       ├── techniques.yml  #  vuln classes, signals, routing weights
│       ├── models.py       #  Technique / Signals data models
│       └── loader.py       #  validated YAML loader
├── adapters/           # OSS CLI wrappers + native fallbacks (crt.sh, DNS, HTTP)
├── reports/            # CVSS scoring + Markdown/JSON renderers + cross-run diff
├── orchestrator.py     # `vantage run` — chains all five phases over one store
└── cli.py              # vantage run|recon|rank|hunt|validate|report <program>
```

### Design principles

- **Scope and gate live in `core/`**, never in a module — they cannot be bypassed.
- **Knowledge is data, not code** — vulnerability techniques and severity rules live in editable `knowledge/*.yml` files that Vantage owns.
- **External engines are wrapped, not reimplemented** — Vantage shells out to maintained OSS tools via `adapters/`, which is what keeps it stable.
- **State is persistent and reproducible** — SQLite tracks assets, findings, runs, and per-phase state for cross-run diffs.

---

## Tech stack

| Concern | Choice |
|---------|--------|
| Language | Python 3.12 + `asyncio` |
| Storage | SQLite (DuckDB optional for analytics) |
| External engines | subfinder · dnsx · httpx · naabu · nuclei (wrapped via `adapters/`) |
| Config | YAML program profiles |

---

## Roadmap

| Phase | Deliverable | Status |
|-------|-------------|--------|
| **0** | Scaffold + `scope.py` + `gate.py` + SQLite schema + tests | ✅ v0.2.0 |
| **1** | `recon/` — subfinder → dnsx → httpx, scope-gated, into asset store | ✅ v0.3.0 |
| **2** | `rank/` — attack-surface scoring + technique routing | ✅ v0.4.0 |
| **3** | `knowledge/techniques.yml` + `hunt/` native detectors | ✅ v0.5.0 |
| **4** | `validate/` — 7-Question Gate + reproduction capture | ✅ v0.6.0 |
| **5** | `reports/` — evidence hygiene, CVSS, templates, cross-run diffs | ✅ v0.7.0 |

---

## Quick start (Phase 0)

```bash
pip install -e ".[dev]"

# Run the whole pipeline in one command: recon -> rank -> hunt -> validate -> report
# (progress on stderr, the report on stdout)
vantage run programs/example.yml --db vantage.sqlite
vantage run programs/example.yml --db vantage.sqlite --format json --out report.json

# ...or drive each phase individually:

# Validate a program profile (rejects profiles with no authorization or scope)
vantage validate-profile programs/example.yml

# Check whether a target is in scope before touching it
vantage scope programs/example.yml https://api.example.com/x

# Check which external recon tools are installed
vantage doctor

# Run scope-gated recon (subfinder -> dnsx -> httpx) into the asset store
vantage recon programs/example.yml --db vantage.sqlite

# Score the discovered assets and route each to relevant techniques
vantage rank programs/example.yml --db vantage.sqlite --top 20

# Hunt the top-ranked assets with safe, detection-only detectors
vantage hunt programs/example.yml --db vantage.sqlite --max-assets 25

# Gate every candidate finding; passers are marked validated, the rest explained
vantage validate programs/example.yml --db vantage.sqlite

# Report the validated findings (Markdown or JSON; --record tracks what's new)
vantage report programs/example.yml --db vantage.sqlite --format md --record
vantage report programs/example.yml --db vantage.sqlite --format json --out report.json

# Run the test suite
pytest -q
```

### Hunt safety

The hunt phase sends **active but non-destructive** requests: GET-only, benign
non-resolving canaries, no exploitation. Every request is funneled through one
choke point (`HuntContext.fetch`) that enforces scope and the per-program rate
limit. Detectors produce **candidates** (not validated findings) — reflected
input, permissive CORS, open redirects, exposed management paths — each of which
must still clear the 7-Question Gate in the validate phase before it can be
reported.

### External tools (optional)

Recon prefers ProjectDiscovery's `subfinder`, `dnsx`, and `httpx` when installed
(`vantage doctor` reports what's present). When they are **not** installed,
Vantage falls back to native, dependency-free sources so recon still produces
real, live assets:

| Stage | External tool | Native fallback |
|-------|---------------|-----------------|
| enumerate | `subfinder` | **crt.sh** (certificate transparency) |
| resolve | `dnsx` | `socket.getaddrinfo` |
| probe | `httpx` | `UrllibClient` prober (status, title, tech fingerprint) |

Installing the external tools improves subdomain coverage and speed, but is no
longer required to get results. Tip: list specific authorized hosts explicitly
in a profile's `in_scope` — they are always probed, even if crt.sh is rate-limited.

## Status

**All five phases complete (v0.7.0).** The full `recon → rank → hunt → validate
→ report` methodology is implemented end to end. The report phase renders the
validated findings as Markdown or JSON with CVSS-aligned scores, redacted
evidence, numbered reproduction steps, and cross-run diffing (new findings are
flagged and, with `--record`, tracked so later reports show only what changed).
Only findings that passed the 7-Question Gate are ever reported. Currently **205
tests** passing (unit, CLI, live HTTP server, full-pipeline integration,
concurrency), with a clean `ruff` lint.

**`vantage run` (v0.8.0)** chains all five phases over one store in a single
command, so a whole engagement runs end to end: `vantage run programs/example.yml`.
Progress is written to stderr and the final report to stdout.

**Native recon fallbacks (v0.9.0)** mean recon works with **zero external tools
installed** — subdomains via crt.sh, resolution via the standard library, and
HTTP probing (with tech fingerprinting) via Vantage's own client. Currently
**225 tests** passing, clean `ruff`.

## License

TBD.
