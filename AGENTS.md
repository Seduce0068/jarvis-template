---
type: Reference
title: "AGENTS.md for jarvis-template"
description: "Repository-specific guidance and developer workflows for the sanitized Tier 0 JARVIS template."
tags:
  - agents
  - jarvis
  - opencode
  - rust
generated:
  by: Sovereign AI Agent
  at: "2026-10-09T00:00:00+09:00"
---

## Tier 0 Public Template Boundary

- **Repository:** `jarvis-template` — sanitized public template derived from the
  private `jarvis` Personal AI System.
- **Excluded private artifacts:** host-specific systemd units / deploy scripts
  under `infra/` (except build-time config templates under `infra/config/`),
  `todo.md`, `docs/integration/remaining-tasks.md`, `docs/integration/dsh.md`,
  and `evidence/` are intentionally omitted from this public template.
- **Sanitization rule:** never commit personal domains, Tailscale hostnames,
  real secrets, or machine-specific paths. Run `make secret-scan` before opening
  a PR.
- If a downstream fork inherits global rules from `~/.agents/AGENTS.md`, this
  file records repository-specific deltas and takes precedence on conflict.

## Overview

- **Architecture:** Unified ADR at [adr/0001-unified-architecture.md](adr/0001-unified-architecture.md);
  local-only infra in [adr/0004-local-only-no-oci.md](adr/0004-local-only-no-oci.md);
  GPUI desktop UI in [adr/0005-gpui-desktop-adoption.md](adr/0005-gpui-desktop-adoption.md).
- **Core Decision:** OpenCode V2 = Official Agent Runtime; JARVIS Rust services = Policy/MCP/Event/Context sidecars.

## Project Structure

```text
jarvis-template/
├── adr/                          # Architecture Decision Records (adr/index.md)
│   ├── 0001-unified-architecture.md
│   ├── 0002-runtime-agnostic.md
│   ├── 0003-native-web-fetch.md
│   ├── 0004-local-only-no-oci.md
│   └── 0005-gpui-desktop-adoption.md
├── rust/                         # JARVIS Rust Services (Cargo Workspace)
│   ├── Cargo.toml                # Workspace root
│   ├── jarvis-policy/            # Policy Engine (Cedar/Casbin, Kill Switch)
│   ├── jarvis-mcp-gw/            # MCP Gateway (Allowlist, Sandbox)
│   ├── jarvis-event/             # Event Normalizer (HA, Android, Webhooks)
│   └── jarvis-context/           # Context Builder (PostgreSQL, Qdrant, PII)
├── ui/                           # GPUI approval console (standalone crate)
│   ├── Cargo.toml                # gpui-pre / gpui-pre-platform / ureq
│   └── src/                      # approvals.rs, policy_client.rs, main.rs
├── ci/                           # Review-flow pipeline definitions
│   ├── review-gate.yml           # review-flow reference pipeline (not wired to Actions)
│   └── scripts/                  # review-run.sh, secret_scan.py, check-shell.sh, check-workflow-pins.sh
├── config/templates/             # Sanitized .env examples
└── docs/                         # Architecture reports and integration docs
    ├── architecture/             # report.md (legacy OCI reference), calc.rs, index.md
    └── integration/              # local-operations-runbook.md, tool-matrix.md, index.md
```

## Development Workflows

### Rust Services (Cargo Workspace)

```bash
# Build all services (local x86_64)
cd rust
cargo build --release --workspace --locked

# Run tests
cargo test --workspace --locked

# Lint
cargo clippy --all-targets --locked -- -D warnings -D clippy::undocumented_unsafe_blocks

# Format
cargo fmt --all --check

# Check types
cargo check --workspace --locked
```

### Infrastructure (local systemd; OCI unused)

OCI is not used ([ADR-0004](adr/0004-local-only-no-oci.md)). Services run as
systemd units on the local host. 本テンプレートには `infra/`（systemd unit・
デプロイスクリプト）は含まれません。利用者は自分の環境に合わせて用意してください。
なお `infra/config/` 配下のポリシー・許可リスト・PII パターンは、ビルド時に
参照されるため本テンプレートに含まれています。

### CI/CD

Pushes to `main` and pull requests run `.github/workflows/ci.yml`, which
delegates to the shared `Seduce0068/workflows` `rust-gates.yml@v1` workflow
(fmt, check, test, clippy) with `working_directory: rust`.

`ci/review-gate.yml` is the (unwired) 3-stage reference pipeline: it includes
auto-merge and OpenCode credentials, so it stays unwired until those policies
are decided. The safe part is wired as
`.github/workflows/review-gate.yml` (manual dispatch only, read-only gates).
The unwired reference pipeline has 3 stages: Stage 1 automated gates,
Stage 2 cross review, Stage 3 merge gate (auto-merge). The wired manual
workflow runs only the read-only gate stage (`make ci-local`); it never
comments, merges, or changes repository state.

```bash
# Runtime-agnostic adapter (JARVIS_REVIEW_RUNNER, default: opencode)
bash ci/scripts/review-run.sh "/review-flow gate-check <pr-number>" --json
bash ci/scripts/review-run.sh "/cross-review"
bash ci/scripts/review-run.sh "/review-flow metrics --days 30 --json"
```

### Operational Scripts

```bash
# Deploy/verify: 本テンプレートにはデプロイスクリプトは含まれません。
# 自分の環境に合わせて用意してください（例: systemd unit の配置と再起動）。

# View logs (on a deployed host)
sudo journalctl -u jarvis-policy -u jarvis-mcp-gw -u jarvis-event -u jarvis-context -f

# Backup: ローカル専用バックアップ（ADR-0004）。
# 設計・復旧手順は docs/integration/backup-restore-runbook.md を参照してください。
```

## Key Commands

| Task | Command |
|------|---------|
| Build all Rust services | `cd rust && cargo build --release --workspace --locked` |
| Run tests | `cd rust && cargo test --workspace --locked` |
| Lint | `cd rust && cargo clippy --all-targets --locked -- -D warnings -D clippy::undocumented_unsafe_blocks` |
| Format check | `cd rust && cargo fmt --all --check` |
| Run gate-check | `bash ci/scripts/review-run.sh "/review-flow gate-check <pr>" --json` |
| Run cross-review | `bash ci/scripts/review-run.sh "/cross-review"` |
| Build/run approval UI | `make ui-build` / `make ui-run`（詳細は [ui/README.md](ui/README.md)） |
| Verify UI gates | `make ui-test` |
| Local CI gates (CI 停止時の代替) | `make ci-local` |
| Secret scan (値を出力しない) | `make secret-scan` |
| Workflow pin check | `make check-workflow-pins` |
| Legacy guard regression | `make safety-test`（`ci-local` にも含まれる） |

## Service Ports (localhost only, accessed via Tailscale)

| Service | Port | Health Endpoint |
|---------|------|-----------------|
| jarvis-policy | 50051 (gRPC), 8081 (HTTP) | http://localhost:8081/health |
| jarvis-mcp-gw | 50052 (gRPC), 8082 (HTTP) | http://localhost:8082/health |
| jarvis-event | 50053 (gRPC), 8083 (HTTP), 8085 (webhooks) | http://localhost:8083/health |
| jarvis-context | 50054 (gRPC), 8084 (HTTP) | http://localhost:8084/health |
| OpenCode V2 | 49374 (Web) | http://localhost:49374 |
| code-server | 8080 | http://localhost:8080 |
| OpenTelemetry | 4317 (gRPC), 4318 (HTTP), 13133 (health), 1777 (pprof), 55679 (zpages), 8888 (internal metrics) | [health](http://localhost:13133) |

All OTLP/extension listeners bind to `127.0.0.1` in the reference setup; on a
deployed host, configure the unit to read its config from `/etc/jarvis/otelcol-config.yaml`.

## Configuration

In the reference host setup, Rust services receive secrets from **Bitwarden
Secrets Manager** via `bws run`, using a root-owned `/etc/jarvis/bws.env`
(`BWS_ACCESS_TOKEN`). Environment variable templates for local development live
in `config/templates/jarvis.env.example` and `config/templates/mobile.env.example`.

## Architecture Boundaries

| Component | Responsibility | Technology |
|-----------|----------------|------------|
| **OpenCode V2** | Agent runtime, sessions, MCP client, model router, UI | TypeScript/Node |
| **jarvis-policy** | Authorization (Cedar/Casbin), approval gates, kill switch | Rust |
| **jarvis-mcp-gw** | MCP tool allowlist, native handlers + upstream MCP servers (ADR-0002) | Rust |
| **jarvis-event** | Event normalization (HA, Android, Gmail, Calendar) | Rust |
| **jarvis-context** | Memory (PostgreSQL + Qdrant), PII filtering, prompt assembly | Rust |
| **code-server** | Browser IDE for human development | TypeScript/Node |

## Security Notes

- All services bind to `127.0.0.1` only; external access via Tailscale
- systemd hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, etc.
- MCP tools require allowlist + policy approval; destructive ops need explicit approval
- Kill switch (`jarvis-policy`) can disable all automated actions instantly
- PII filtering on all context sent to LLMs
- Audit logging to PostgreSQL（OCI は使用しない）

## References

- [ADR-0001: Unified Architecture](adr/0001-unified-architecture.md)
- [ADR-0002: Runtime-agnostic architecture](adr/0002-runtime-agnostic.md)
- [ADR-0003: web.fetch native implementation](adr/0003-native-web-fetch.md)
- [ADR-0004: Local-only (no OCI)](adr/0004-local-only-no-oci.md)
- [ADR-0005: GPUI desktop adoption](adr/0005-gpui-desktop-adoption.md)
- [Integration Docs Index](docs/integration/index.md)
- [Test Specs Index](specs/index.md)
- [OpenCode V2 Docs](https://opencode.ai/v2/docs)
- [Cedar Policy Language](https://www.cedarpolicy.com/)
- [rmcp - Rust MCP SDK](https://github.com/rmcp-rs/rmcp)
