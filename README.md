# PyAPICheck

Every API risk score traces back to a named, checkable reason—never a black-box number.

<!-- badges:start -->
[![PyPI Version](https://img.shields.io/pypi/v/pyapicheck?logo=pypi&logoColor=white)](https://pypi.org/project/pyapicheck/)
[![PyPI Downloads](https://img.shields.io/pypi/dm/pyapicheck?label=downloads%2Fmonth&logo=pypi&logoColor=white)](https://pypistats.org/packages/pyapicheck)
[![Python Versions](https://img.shields.io/badge/python-3.9%2B-blue?logo=python&logoColor=white)](https://pypi.org/project/pyapicheck/)
[![License](https://img.shields.io/github/license/Mullassery/PyAPICheck)](https://github.com/Mullassery/PyAPICheck/blob/main/LICENSE)

[![CI](https://github.com/Mullassery/PyAPICheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mullassery/PyAPICheck/actions/workflows/ci.yml)

[![GitHub Stars](https://img.shields.io/github/stars/Mullassery/PyAPICheck?style=social)](https://github.com/Mullassery/PyAPICheck/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/Mullassery/PyAPICheck?style=social)](https://github.com/Mullassery/PyAPICheck/forks)
[![Last Commit](https://img.shields.io/github/last-commit/Mullassery/PyAPICheck)](https://github.com/Mullassery/PyAPICheck/commits/main)
[![Open Issues](https://img.shields.io/github/issues/Mullassery/PyAPICheck)](https://github.com/Mullassery/PyAPICheck/issues)
<!-- badges:end -->

> **Not to be confused with [PyNetworkIntel](../PyNetworkIntel):** PyNetworkIntel discovers network hosts/services; PyAPICheck scores API security risk (real traffic, agent/MCP, Cedar policy).

## Which project do I need?

Part of the Mullassery open-source family. These tools have similar names — here is the short version of who does what:

| If you need to… | Use |
| --- | --- |
| Build a repository's dependency graph and match it against vulnerability advisories (Python, Rust, Node, containers) | [PyDeepMesh](../PyDeepMesh) |
| Understand *why* a Python dependency exists, who added it, and whether it is actually used | [PyDependencyCheck](../PyDependencyCheck) |
| Statically analyze a **dbt** project (risky tests, test blast radius, cost) | [PyDBTGuard](../PyDBTGuard) |
| Statically analyze **Apache Beam / Dataflow** pipelines (cost, hot keys, reliability) | [PyBeamGuard](../PyBeamGuard) |
| Validate **Airflow** DAGs and dbt runs | [PyAirflowTester](../PyAirflowTester) |
| Simulate cascading-failure **blast radius** across infrastructure, data pipelines, and AI systems | [PyBlastRadius](../PyBlastRadius) |
| Check the **quality of the data itself** at runtime (schema, drift, anomalies) | [StatGuardian](../StatGuardian) |
| Discover **devices, services, and vulnerabilities on a network** | [PyNetworkIntel](../PyNetworkIntel) |
| Discover and score **API security** risk (real traffic, agent/MCP, Cedar policy) | [PyAPICheck](../PyAPICheck) |
| Trace and root-cause **AI agent** failures | [PyAgentHound](../PyAgentHound) |
| Diagnose **RAG retrieval** failures | [PyVectorHound](../PyVectorHound) |
| Orchestrate **local, dependency-aware tasks** (DAG scheduler + content-addressed cache) | [PyTaskWireCheck](../PyTaskWireCheck) |

[Browse all projects →](../Mullassery-profile)

## What it is

PyAPICheck analyzes OpenAPI specifications and cross-references them with real gateway traffic to detect API security issues with full traceability. Unlike generic vulnerability scanners that return opaque severity scores, PyAPICheck produces concrete findings that cite the exact factors causing each risk, enabling teams to verify and act on them with confidence.

Built with a Rust core and Python bindings (via PyO3), PyAPICheck focuses on business-logic authorization gaps—like endpoints that should require authentication but don't, missing security schemes, or inconsistent authorization across operations. It also supports security graph modeling for AI agents/MCP tools, behavioral baselining, and Cedar policy generation.

## Features / Highlights

- **Evidence-backed findings**: Every risk factor includes a named severity and description explaining exactly why the finding exists.
- **Spec discovery**: Scan single OpenAPI specs, entire directories/monorepos, or Postman collections to inventory API surface.
- **Drift detection**: Compare spec revisions to catch newly added, removed, or changed endpoints before they ship.
- **Observed vs. declared analysis**: Cross-reference specs with access logs to identify zombie (declared but unused) and shadow (observed but undeclared) endpoints.
- **MCP/agent security graph**: Build a graph of agents, tools, and resources from live MCP configurations to analyze reachability and blast radius.
- **Behavioral baselining**: Detect BOLA-shaped access patterns and first-time operations per identity based on real traffic.
- **Cedar policy generation**: Recommend, validate, and diff Cedar authorization policies with findings backed by concrete evidence.
- **Automated remediation**: Generate machine-readable remediation plans for OpenAPI specs.
- **Traceable by design**: All findings maintain full provenance back to the specific spec locations and traffic evidence that produced them.

## Who it's for / Use cases

- **Security reviews**: Evaluate OpenAPI specs before shipping, whether for a single service or across an entire monorepo.
- **CI/CD gating**: Fail builds on high/critical findings or on API security regressions detected via spec diffing.
- **API lifecycle management**: Identify unused ("zombie") endpoints or undocumented ("shadow") endpoints by reconciling with production traffic.
- **AI agent governance**: Model MCP servers and agents to understand what they can reach, assess blast radius if compromised, and generate enforceable Cedar policies.
- **Authorization hardening**: Catch missing authentication, inconsistent security requirements, and overly permissive endpoint exposure.

## What it is not

- **Not a generic web vulnerability scanner**: PyAPICheck focuses on authorization and API surface correctness, not broad classes like XSS, SQLi, or server misconfiguration exploits. Tools like ZAP and pyapicheck are complementary.
- **Not a live enforcement engine**: It generates Cedar policies and an Envoy configuration artifact, but does not wire or deploy them to gateways. Deployment remains a manual step.
- **Not production-hardened as an enforcement control plane yet**: The system is advisory/artifact-oriented for many workflows (see Project status).
- **Not LLM-powered out of the box**: Sensitive field classification uses a lightweight keyword heuristic (designed to be swappable for models like Presidio); the AI Security Analyst (Phase 5) has a rule-based investigator with citations, but no LLM.

## Project status

- **Core functionality (Phases 0-4, 6-7):** Discovery, diffing, traffic reconciliation, graph modeling, behavioral baselining, Cedar policy operations, and Envoy artifact emission are implemented and covered by tests.
- **AI Security Analyst (Phase 5):** Partly built. `pyapicheck investigate` runs a fixed sequence of checks and cites the tool call behind every finding. No LLM chooses the checks or writes the text yet.
- **Maturity**: Advisory-first. Artifacts are designed to be validated and reviewed by humans before deployment. Envoy configs should be validated in a staging environment before production use.

## What is tested

**Well**: automated tests run the real code, including failures, against the real database or service it needs. **Partly**: only some paths are tested, or a local stand-in replaces the outside service. **No**: no automated test runs it. Try anything not marked **Well** with your own setup before you rely on it.

| Area | Tested | How | Not tested |
|---|---|---|---|
| OpenAPI risks, drift, observed against declared | **Well** | 74 Rust tests, and Python tests | Very large collections |
| Remediation, SARIF | **Well** | Python tests | No known gap |
| Keeping findings and the graph in PostgreSQL | **Well** | Real PostgreSQL in CI. The tests pass without running when `DATABASE_URL` is not set | No known gap |
| Agent graph, Cedar policies, access patterns | **Partly** | Rust tests with sample files | Real traffic |
| vacuum, Spectral and Schemathesis | **Partly** | Stand-ins, or the tool when it is installed | Active tests against a real service |
| Command line | **Partly** | The main commands | Some options |

Last checked: 2026-12-23.

## Installation

PyAPICheck is distributed as a Python package via PyPI and includes Rust-compiled extensions. Requires Python ≥ 3.9.

```bash
pip install pyapicheck
```

From source (development):

```bash
maturin develop
```

## Quick start

Analyze an OpenAPI spec and view risk findings with traceable reasons:

```bash
pyapicheck discover openapi.yaml
```

Output includes each endpoint, risk level and score, the exact risk factors (each with severity), and any sensitive fields identified (with location: query/path/body/header).

## OpenAPI linting (vacuum / Spectral)

Lint the contract itself with vacuum (MIT) or Spectral (Apache-2.0):

```bash
brew install vacuum                     # Go binary (quobix/vacuum)
npm install -g @stoplight/spectral-cli  # Node CLI
```

```bash
pyapicheck lint openapi.yaml --tool auto --fail-on-findings
pyapicheck lint openapi.yaml --json
```

The adapter uses whichever binary is installed, parses JSON findings when the
tool provides them, and reports missing linters explicitly.

## Active testing (Schemathesis)

Static discovery tells you which operations look risky. Active testing proves
it by generating property-based and stateful tests from the same OpenAPI
schema:

```bash
pip install "pyapicheck[active]"

pyapicheck active openapi.yaml --url http://127.0.0.1:8000 \
  --checks all --phases coverage,fuzzing --max-time 60 --fail-on-failure
```

The adapter invokes the MIT-licensed Schemathesis CLI, parses its JSON report
and prints failures/errors. `--json` returns the structured summary. Network
errors, missing binaries, and non-zero exits are surfaced honestly; a failed
run is never reported as a pass.

## Usage

- **Discover API surface** (single file or entire repo):
  ```bash
  pyapicheck discover openapi.yaml
  pyapicheck discover ./services/
  ```

- **Gate on regressions in CI**:
  ```bash
  pyapicheck discover openapi.yaml --fail-on-high
  ```

- **Detect drift between revisions**:
  ```bash
  pyapicheck diff old.yaml new.yaml
  ```

- **Cross-reference with access logs (zombie/shadow detection)**:
  ```bash
  pyapicheck report openapi.yaml access.log
  ```

- **Build/inspect agent security graph from MCP config** (requires a Postgres+AGE `--db-url`):
  ```bash
  pyapicheck graph load-mcp mcp.json --db-url postgresql://user:pass@host/db
  pyapicheck graph reachable <agent_name> --db-url postgresql://user:pass@host/db
  pyapicheck graph blast-radius <resource_name> --db-url postgresql://user:pass@host/db
  ```

- **Behavioral baselining and Cedar policies** (baseline and recommend each take a historical *and* a current access log):
  ```bash
  pyapicheck baseline openapi.yaml historical.log current.log --json > baseline.json
  pyapicheck policies recommend openapi.yaml historical.log current.log > policy.cedar
  pyapicheck policies validate policy.cedar
  pyapicheck policies emit-envoy policy.cedar --out envoy.yaml
  ```

- **Generate remediation plan**:
  ```bash
  pyapicheck remediate openapi.yaml --json > plan.json
  ```

For all subcommands and flags, run:

```bash
pyapicheck --help
```

## SARIF / GitHub code scanning

```bash
pyapicheck discover openapi.yaml --sarif > pyapicheck.sarif
```

Upload the result with `github/codeql-action/upload-sarif`. One SARIF result is
emitted per named risk factor (no opaque endpoint-level result), with the
source spec as the artifact location.

## Part of the Data Pipeline Reliability & Quality family

PyAPICheck belongs to the Data Pipeline Reliability & Quality family: it
checks the security of the APIs a pipeline exposes or calls, alongside the
tools that check its DAGs, dbt models, streaming jobs, dependencies and data.
The family shares one finding format, PAIF 1.0, so every tool's results merge
into one report.

`discover`, `diff`, `report`, `lint` and `active` take `--paif` to write their
results as PAIF instead of the usual report:

```bash
pyapicheck discover openapi.yaml --paif --output api.paif.json
pyapicheck diff old.yaml new.yaml --paif --fail-on medium
```

* Resources are `api.endpoint:<METHOD> <path>`, each `part_of` an
  `api:<title>` resource; rule ids are `API.<AREA>.<NAME>`.
* With `PAIF_OUTPUT_DIR` set, a copy goes to the family's inbox, and
  `TRACEPARENT` / `PAIF_CORRELATION_ID` tie the run to the others.
* Exit codes: 0 ok, 1 a finding at `--fail-on` or worse (default `high`),
  2 bad input.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — Version history and release notes.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, testing, and contribution guidelines.
- [ROADMAP.md](ROADMAP.md) — Phase-by-phase plan and what's done vs. deferred.
- [docs/internal/ROADMAP_HONEST.md](docs/internal/ROADMAP_HONEST.md) — Honest assessment of maturity, gaps, and technical debt.
- [SECURITY.md](SECURITY.md) — Vulnerability reporting.

## Known issues and deferred work

**Blocked / failed:**
- Live traffic connectors and Presidio PII; Linux/Windows wheels.

**Rejected / deferred:**
- DAST parity or live enforcement.

Full shipped/blocked/rejected detail: [`docs/internal/QUEUE_STATUS.md`](docs/internal/QUEUE_STATUS.md).

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes. CI runs Rust tests/clippy/fmt, builds the Python extension via maturin, runs the Python test suite, and performs a `cargo audit` dependency vulnerability check.

## Which family tools are here: `pyapicheck family`

PyAPICheck is one of the 16 tools of the Data Pipeline Reliability & Quality family, which hand
findings to each other as PAIF 1.0 files ([who owns what](https://github.com/Mullassery/PyTaskWireCheck/blob/main/docs/family/ownership.md)).
`pyapicheck family` shows, from what is on this machine:

- which of the other tools are installed (in this Python environment, or on `PATH`), their
  versions and what each one covers; a tool found on `PATH` that cannot run is reported as
  broken, with the reason;
- which pipeline phases none of the installed tools covers, and which tool would;
- each tool's newest report in the findings inbox (`PAIF_OUTPUT_DIR`, or `--inbox DIR`):
  when it ran, which command, and how many findings of each severity.

```bash
pyapicheck family              # readable report
pyapicheck family --json       # family-report/1 JSON
pyapicheck family --no-probe   # do not run '<tool> --version' on the tools found
```

It exits 0, or 2 when `--inbox` names a directory that does not exist. Every PAIF report PyAPICheck writes carries the
same view, without running anything, under `provenance.family`; `PAIF_FAMILY=0` leaves it
out.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
