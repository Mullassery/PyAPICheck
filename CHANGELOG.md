# Changelog

All notable changes to this project are documented here. Format loosely
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Entries below are reconstructed from git history and `ROADMAP.md`'s
phase records, not a changelog that was maintained turn-by-turn as
commits landed. **No git tags exist for any of these versions** — version
numbers come from `Cargo.toml`/`pyproject.toml` bumps in the commits
noted, not from `git tag`/GitHub Releases. See `docs/internal/ROADMAP_HONEST.md` for
that gap.

## [Unreleased]

## [0.9.0] - 2026-12-14

### Added
- `pyapicheck family [--json] [--inbox DIR] [--no-probe]`: which tools of the Data Pipeline
  Reliability & Quality family are installed (versions, what each covers, and any found on
  `PATH` that cannot run), which pipeline phases none of them covers, and each tool's newest
  report in the findings inbox. Every PAIF report carries the same view under
  `provenance.family` (`PAIF_FAMILY=0` leaves it out).
- `--paif` on `discover`, `diff`, `report`, `lint` and `active`: endpoint risk, spec drift
  (removals are high), shadow and zombie endpoints, linter results and Schemathesis failures on
  `api.endpoint:<METHOD> <path>`, `part_of api:<title>`. With `--paif`, `--fail-on` (default
  `high`) sets exit 1 and input errors exit 2; without it, exit codes are unchanged.
  Part of the Data Pipeline Reliability & Quality family: findings are written as PAIF 1.0, the family's shared format, and with `PAIF_OUTPUT_DIR` set a copy goes to the family's inbox, where PyTaskWireCheck merges them.

### Fixed
- A release with no PyPI publishing method configured (no `PYPI_API_TOKEN` secret, no trusted
  publisher) now fails, saying what is missing. Before, it passed green with nothing on PyPI.
- Reports are scoped by their input specs, so `discover` on a second spec no longer replaces the
  first one's findings in the inbox.

## [0.8.1] - 2026-10-23

### Security
- Updated `rustls` to 0.23.46, `rustls-webpki` to 0.103.16, and
  `webpki-roots` to 1.0.10, clearing the current `cargo audit` advisories.

### Fixed
- Fixed `pyapicheck active` for Schemathesis 4.x by invoking its console entry point.

## [0.8.0] - 2026-10-19

### Added
- `pyapicheck discover <spec> --sarif` emits SARIF 2.1.0 for GitHub code
  scanning. One result per named risk factor, with the endpoint, risk score,
  factor weight, and source spec as the artifact location. Rules are stable
  `pyapicheck/<factor-id>` identifiers.
- `tests/test_sarif.py` covers the SARIF shape, rule IDs, severity mapping,
  and empty inventories.

## [0.7.2] - 2026-10-18

### Fixed

- **README usage examples now match the real CLI** (RECHECK-063). The
  `graph reachable` / `graph blast-radius` examples passed `--agent <id>`
  when the commands actually take a positional agent/resource name and a
  required `--db-url`; `baseline` / `policies recommend` were documented with
  a nonexistent `--out` flag and a single log file when they take a
  historical *and* a current log and emit to stdout; and `remediate` was
  shown with `--out` instead of `--json`. Copy-pasted commands no longer
  fail with argparse errors.

## [0.7.1] - 2026-09-22

### Fixed

- Deduplicated the sample OpenAPI fixture: `examples/sample-openapi.yaml`
  was a byte-for-byte copy of `core/tests/fixtures/sample-openapi.yaml`
  that could silently drift out of sync. `examples/sample-openapi.yaml`
  is now a symlink to `../core/tests/fixtures/sample-openapi.yaml`, so
  there is exactly one copy on disk; verified the README's documented
  `pyapicheck discover examples/sample-openapi.yaml` command still reads
  the file correctly through the symlink.
- CI (`maturin-build` job): added a `python-version` matrix (`3.9`,
  `3.12`, `3.13`) so the pytest suite runs against the oldest and newest
  supported interpreters, not just 3.12 — the extension module is built
  once as an `abi3-py39` wheel, so this should genuinely catch a
  version-specific regression without needing per-version rebuilds.
  Verified locally: built the release wheel and ran `pytest tests/ -v`
  (8/8 pass) against both a fresh Python 3.13 venv and the project's
  Python 3.12 venv using the same wheel. Did not add an OS matrix — the
  `rust` job's Postgres/AGE service container is Linux-runner-only, and
  the `maturin-build` job's cross-platform behavior can't be verified
  from this sandbox, so that gap is left open (see `docs/internal/ROADMAP_HONEST.md`).
  Ran `actionlint` on the changed workflow file (clean).

- CI: added a `security` job (`cargo audit` against the RustSec advisory
  database) and fixed a gap where the `maturin-build` job built the
  Python wheel but never ran the Python test suite against it — it now
  installs the built wheel and runs `pytest tests/ -v`.
- Added `.github/dependabot.yml` (cargo, pip, github-actions ecosystems).
- Added `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`,
  `docs/internal/ROADMAP_HONEST.md`, and GitHub issue/PR templates.
- `.gitignore`: added `.pytest_cache/`, `.env`, `.idea/`, `.vscode/`;
  broadened the egg-info pattern.

## [0.7.0] — 2026-08-30

### Added
- Phase 7: Envoy `envoy.filters.http.rbac` enforcement-artifact generation
  from Cedar `forbid` policies (`core/src/enforcement.rs`,
  `pyapicheck policies emit-envoy`). Schema verified against a real
  `envoyproxy/envoy:v1.31` Docker container (`envoy --mode validate` plus
  a live 403 check) per the commit implementing it.

## [0.6.0] — 2026-08-30

### Added
- Phase 6: agent/MCP policy via Cedar — real `cedar-policy` crate
  integration, policy recommendations from Phase 4 findings, and
  policy-drift detection against an existing policy file
  (`core/src/policy.rs`, `pyapicheck policies validate/recommend/diff`).

## [0.5.0] — 2026-08-30

### Added
- Phase 4: behavioral baselining — per-identity traffic baselines,
  sequential-ID (BOLA-shaped) access detection, and first-time-observed-
  operation detection (`core/src/baseline.rs`, `pyapicheck baseline`).

## [0.4.0] — 2026-08-27

### Added
- Phase 3: security graph (Postgres + Apache AGE) and MCP server
  discovery, including live stdio JSON-RPC tool enumeration
  (`core/src/graph.rs`, `core/src/mcp.rs`, `pyapicheck graph ...`).

## [0.3.0] — 2026-08-27

### Added
- Phase 2: gateway access-log ingestion, observed-vs-declared
  (shadow/zombie endpoint) classification, and optional PostgreSQL
  persistence (`core/src/traffic.rs`, `core/src/lifecycle.rs`,
  `core/src/db.rs`, `pyapicheck report`).

## [0.2.0] — 2026-08-27

### Added
- Phase 1: directory/repo-wide spec discovery, OpenAPI drift detection
  (`pyapicheck diff`), and Postman Collection v2.1 import
  (`core/src/discover_dir.rs`, `core/src/drift.rs`, `core/src/postman.rs`).
- Automated remediation (`pyapicheck remediate`, commit `c8baab8`):
  safe, mechanical fixes for `no_auth` and `missing_metadata` findings
  (`core/src/remediate.rs`, `core/src/text_patch.rs`). Landed in the same
  version bump as Phase 1, ahead of Phase 1's own commit.
- CI workflow added (`cargo test`/`clippy`/`fmt` for `core`, `maturin
  build`), including a fix for the maturin sdist omitting `LICENSE`.

## [0.1.0] — 2026-08-16

### Added
- Initial release: OpenAPI 3.x discovery, keyword-based sensitive-field
  classification, and a transparent risk engine where every score traces
  to a named, human-readable factor (`core/src/openapi.rs`,
  `core/src/classify.rs`, `core/src/risk.rs`). PyO3 bindings + the
  `pyapicheck` CLI (`discover`, `--json`, `--fail-on-high`).
