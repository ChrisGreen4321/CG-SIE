# CG-SIE: a lightweight, self-evolving SIEM

CG-SIE is a full-featured SIEM that runs as one Python process on one SQLite
file. It needs no Elasticsearch, Kafka or JVM, and its only runtime dependency is
PyYAML. It also **watches the SIEM market**: it scores what vendors are
shipping, measures its own capabilities against a market capability catalog, and
**closes gaps automatically** where it can do so safely.

```
pip install -e .            # or: pip install -e '.[ai,dev]'
cgsie demo                  # load synthetic benign + attack traffic
cgsie alerts                # see what it caught
cgsie serve                 # dashboard + API on http://127.0.0.1:8080
cgsie market run            # monitor the market, analyse gaps, build features
```

## What's in the box

| Area | Capabilities |
|---|---|
| **Ingestion** | Syslog UDP/TCP (RFC 6587 framing), file tailing with rotation and persisted offsets, HTTP ingest API (JSON, JSON array, NDJSON, raw lines), batched async pipeline |
| **Parsing** | JSON, CEF, LEEF, syslog RFC 3164/5424, key=value, Apache/Nginx access logs, sshd/sudo/useradd, plus **declarative YAML regex parsers** with built-in sample tests |
| **Schema** | ECS-style flat dotted fields; aliases map Sigma, Windows and vendor names (`Image`, `CommandLine`, `src_ip`…) |
| **Storage & search** | SQLite WAL + FTS5; CQL query language with boolean logic, wildcards, CIDR, comparisons and pipes (`stats`, `dc`, `sum/avg/min/max`, `timechart`, `sort`, `head`, `fields`); saved searches; retention |
| **Detection** | Streaming **Sigma** engine (modifiers `contains/startswith/endswith/all/re/cidr/base64/base64offset/windash/gt…/exists/fieldref`, `1 of`/`all of`/`them` conditions); **correlation** (`event_count`, `value_count`, `temporal`, `sequence`); building-block rules; MITRE ATT&CK mapping and coverage |
| **UEBA** | EWMA rate baselines per entity (z-score), first-seen user→source/host |
| **Threat intel** | IOC store (IP/CIDR, domain, hash, URL) with TTLs, feed ingestion (plain lines or CSV) |
| **Alerting** | Deduplication/suppression, **risk-based alerting** (per-entity risk accumulation), webhooks (JSON/Slack), email |
| **Response** | Triage workflow, cases, audit log, **SOAR playbooks** (IOC blocklisting, case creation, webhooks, assignment) |
| **UI/API** | Token-protected REST API; dashboard with overview, search, alerts/cases, detections, ATT&CK and market views |
| **Extensibility** | Python plugins (`enrich`, `on_alert`, custom API routes) that declare the capabilities they add |
| **Detection-as-code** | Rules carry their own positive/negative test events; `cgsie rules test` is a CI gate |

Out of the box, the demo dataset triggers SSH brute force, brute force followed
by a successful login (which opens a case and blocklists the IP through a
playbook), malicious sudo, backdoor account creation, SQLi, path traversal,
XSS, Log4Shell, scanner user agents, password spraying, a C2-port connection,
and a risk-threshold alert on the attacker's IP. None of the benign traffic
raises an alert.

## How the self-evolution works

```
 market sources ──► monitor ──► momentum per capability ─┐
 (vendor RSS, GitHub          + emerging phrases          │
  releases, analyst notes)                                ▼
 capability registry  ◄── every module/plugin/rule   gap analysis ──► prioritised gaps
 (what CG-SIE really has)   registers what it does   priority = gap × (prevalence, momentum)
                                                          │
           ┌──────────────────────────────────────────────┘
           ▼  builder, per gap strategy
   sigma_pack  → import matching SigmaHQ rules           (automatic; compiled + logsource-checked)
   rule        → Claude writes a Sigma rule + tests      (automatic if tests pass)
   parser_spec → Claude writes a declarative parser      (automatic if its samples pass)
   plugin      → Claude writes Python plugin + pytest    (staged for review; tests run in a subprocess)
   manual      → engineering backlog
```

* **The catalog** (`catalog/capabilities.yaml`) lists about 80 capabilities
  across leading SIEMs, with a prevalence estimate, keywords and a build
  strategy. With the AI builder on, CG-SIE also asks Claude to turn recurring
  unknown market phrases into new catalog entries (`catalog/discovered.yaml`),
  so the catalog grows on its own.
* **Coverage is measured, not claimed.** A capability counts only if code,
  a rule (`x-cgsie.capability`), a parser spec or a loaded plugin registers it.
  A test fails if the catalog marks something `builtin` that the code does not
  provide.
* **Content stays current automatically.** Every cycle syncs SigmaHQ rules
  (filtered to log sources CG-SIE can evaluate, each compiled before it is
  accepted) and the MITRE ATT&CK matrix for coverage maps.
* **Scheduling.** `cgsie serve` runs a cycle every `market.interval_hours`
  (default 24). You can also run one from the Market tab or with `cgsie market run`.

### Turning on the AI feature builder

```
pip install -e '.[ai]'
ant auth login        # or set ANTHROPIC_API_KEY
cgsie market run --ai # or set market.builder.ai_enabled: true
```

The builder uses `claude-opus-5-5` with structured outputs, adaptive thinking
and server-side refusal fallbacks. It builds at most
`market.builder.max_features_per_cycle` features per cycle (default 2).

### Safety model (read this)

* **Declarative content** (Sigma rules, parser specs, IOC feeds) is enabled
  automatically, and only after validation. Generated rules must fire on their
  positive test events and stay silent on their negative ones.
* **Generated Python code is not enabled automatically.** It goes to
  `plugins/proposed/<name>/` with a test file and `REVIEW.json`. Read it, then
  `cgsie market approve <name>` (or use the Approve button) and restart.
  `auto_enable_generated_code: true` skips the review. Leave it off unless
  you sandbox the SIEM, because a plugin runs inside your SIEM.
* Generated plugin tests run in a subprocess with a timeout and a stripped
  environment. That limits damage but is **not** a sandbox. Run CG-SIE in a
  container if you turn on the AI builder.

## Configuration

Copy `config.example.yml` and run `cgsie -c config.yml serve`. Key settings:
collectors (`ingest`), `retention_days`, API `token` (or `CGSIE_API_TOKEN`,
required if you bind beyond localhost), intel feeds, notifications, and
`market.*`. Market sources live in `catalog/sources.yaml`. You can also drop
analyst reports, RFP requirement lists or webinar notes into
`catalog/market_notes/`: they are scored like any other source, which keeps the
monitor useful without internet access. Check reachability with
`cgsie market sources`.

## Writing content

* **Rules**: Sigma YAML in `rules/` (custom rules go anywhere under
  `rules/builtin`, or add a directory to `rules_dirs`). Optional `x-cgsie`
  block: `alert: false` (building block), `group_by`, `capability`, `tests`.
* **Correlations**: see `rules/correlation/correlations.yml`.
* **Parsers**: YAML in `parsers/` (see `parsers/windows_text.yml`).
* **Playbooks**: YAML in `playbooks/` (see `playbooks/bruteforce_response.yml`).
* **Plugins**: `plugins/enabled/*.py` exposing `PLUGIN = MyPlugin()`; see `cgsie/plugins.py`.

## Limits

CG-SIE targets small and medium environments: a single node, with SQLite
handling tens of millions of events comfortably. It has no RBAC, multi-tenancy
or clustering yet. Those gaps are tracked honestly in the market report as
`manual` items. Sigma v1 aggregation conditions (`| count() > n`) are rejected;
use correlation rules instead.

## Development

```
pip install -e '.[dev]'
pytest                 # parsers, Sigma engine, pipeline, API, market, plugin flow
cgsie rules test       # validates every rule and its embedded tests
```
