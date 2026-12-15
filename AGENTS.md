---
type: Reference
title: "AGENTS.md for jarvis"
description: "Repository-specific guidance and developer workflows for JARVIS Personal AI."
tags:
  - agents
  - jarvis
  - opencode
  - rust
generated:
  by: Sovereign AI Agent
  at: "2026-10-09T00:00:00+09:00"
---

## Global Settings

- Common rules are inherited from the shared canonical
  `~/.agents/AGENTS.md`.
- This file records only project-specific deltas. Do not duplicate global
  rules; override them only where this project differs.
- The project TODO source of truth is [todo.md](todo.md) (cross-review
  consolidated). The global TODO `~/.config/opencode/todo.md` is only for
  cross-project tasks.
- If this file conflicts with the global rules, the project-specific
  statement here takes precedence.

## Overview

- **Repository:** `jarvis` — JARVIS Personal AI System
- **Architecture:** Unified ADR at `adr/0001-unified-architecture.md`; local-only infra in `adr/0004-local-only-no-oci.md`; GPUI desktop UI in `adr/0005-gpui-desktop-adoption.md`
- **Core Decision:** OpenCode V2 = Official Agent Runtime; JARVIS Rust services = Policy/MCP/Event/Context sidecars

## Project Structure

```
jarvis/
├── adr/                          # Architecture Decision Records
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
│   ├── review-gate.yml           # review-flow pipeline (not wired to Actions yet)
│   └── scripts/                  # review-run.sh, secret_scan.py, check-shell.sh
├── docs/                         # Architecture reports and integration docs
│   ├── architecture/             # report.md (authoritative), calc.rs, index.md
│   └── integration/              # remaining-tasks.md, tool-matrix.md, index.md
└── todo.md                       # Cross-review consolidated TODO (project source of truth)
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
systemd units on the local host. 本テンプレートには infra/（systemd unit・
デプロイスクリプト）は含まれません。利用者は自分の環境に合わせて用意してください。
なお `infra/config/` 配下のポリシー・許可リスト・PII パターンは、ビルド時に
参照されるため本テンプレートに含まれています。

### CI/CD

Pushes to `master` and pull requests run `.github/workflows/ci.yml`, which
delegates to the shared `Seduce0068/workflows` `rust-gates.yml@v1` workflow
(fmt, check, test, clippy) with `working_directory: rust`.

`ci/review-gate.yml` is the (unwired) 3-stage reference pipeline: it includes
auto-merge and OpenCode credentials, so it stays unwired until those policies
are decided. The safe part is wired as
`.github/workflows/review-gate.yml` (manual dispatch only, read-only gates;
see CI-1/CI-2 in [docs/integration/remaining-tasks.md](docs/integration/remaining-tasks.md)).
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

# View logs
sudo journalctl -u jarvis-policy -u jarvis-mcp-gw -u jarvis-event -u jarvis-context -f

# Backup: ローカル専用バックアップ（ADR-0004, BK-1/BK-2）。
# バックアップ手順は自分の環境に合わせて用意してください。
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
| Backup preflight (read-only) | `make backup-preflight` |
| Install backup timer (dry-run default) | `make install-backup-timer`（適用は `sudo ... --apply`） |
| Verify backup integrity | `make verify-backup`（読み取り専用・作業コピーのスクリプトを使用） |
| Install verify script | `sudo make install-verify-backup`（root 必須） |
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

All OTLP/extension listeners bind to `127.0.0.1` in the repo template
(`infra/config/otelcol-config.yaml`); the live unit reads its own config at
`/etc/jarvis/otelcol-config.yaml`.

## Configuration

Rust services receive secrets from **Bitwarden Secrets Manager** via
`bws run`, using the root-owned `/etc/jarvis/bws.env` (`BWS_ACCESS_TOKEN`).
`otelcol` runs directly (no `op run` / `bws run` in its unit, SEC-1 2026-11-16);
the Grafana credential supply path is not yet identified. Do not assume
`infra/config/otel.env` is in use.

The `infra/config/*.env` files are reference templates and retain legacy
`op://` references; the current systemd units do not use them directly.

Config files live in `/etc/jarvis/` on the local host and are provisioned by the
deploy scripts.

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
- [OpenCode V2 Docs](https://opencode.ai/v2/docs)
- [Cedar Policy Language](https://www.cedarpolicy.com/)
- [rmcp - Rust MCP SDK](https://github.com/rmcp-rs/rmcp)
