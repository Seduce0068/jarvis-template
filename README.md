# jarvis-template

OpenCode V2 をエージェントランタイムとし、Rust サイドカーでポリシー・MCP
ゲートウェイ・コンテキスト境界を管理する個人 AI システムの汎用テンプレート（Tier 0 公開版）です。

本リポジトリはサニタイズ済みの配布用テンプレートです。実機固有の運用設定
（`infra/` 配下の systemd unit やデプロイスクリプト、`todo.md`、`docs/integration/remaining-tasks.md`、
`evidence/` 等）は含まれません。履歴として残るレガシーな遠隔デプロイスクリプト
（`rust/scripts/deploy.rs`）と実測記録（`docs/integration/tool-matrix.md`）以外の現行ローカル運用手順は
[ローカル運用ランブック](docs/integration/local-operations-runbook.md) を参照してください。

## クイックスタート

```bash
git clone https://github.com/Seduce0068/jarvis-template
cd jarvis-template

# 1. Rust サイドカーのビルドとテスト（rust/ 配下のワークスペース）
cd rust && cargo test --workspace --locked

# 2. ローカルゲート一括検証（テンプレートに含まれないスクリプトは自動スキップ）
cd .. && make ci-local

# 3. 承認コンソール UI のビルド・テスト（任意）
make ui-test
```

環境変数の雛形は `config/templates/jarvis.env.example` および
`config/templates/mobile.env.example` にあります。実運用では `.env` へコピーし、
Git 追跡外で管理してください。

## 構成と導線

| パス | 内容 | 入口 |
| --- | --- | --- |
| `AGENTS.md` | リポジトリ固有のエージェント指示・開発コマンド | [AGENTS.md](AGENTS.md) |
| `rust/` | Rust サイドカー群（policy / mcp-gw / event / context） | `rust/Cargo.toml` |
| `ui/` | GPUI 承認コンソール | [ui/README.md](ui/README.md) |
| `adr/` | アーキテクチャ決定記録 | [adr/index.md](adr/index.md) |
| `specs/` | テスト仕様 | [specs/index.md](specs/index.md) |
| `docs/` | 設計・ローカル運用・バックアップ復旧ドキュメント | [docs/integration/index.md](docs/integration/index.md) |
| `ci/` | レビューゲート参照定義と検証スクリプト | `ci/scripts/` |
| `config/templates/` | 環境変数テンプレート | `config/templates/jarvis.env.example` |
| `infra/config/` | ポリシー・PII・allowlist の設定雛形 | `infra/config/mcp_allowlist.toml` |

## 同梱資産と利用者用意資産

本テンプレートにはアプリ本体・設定雛形・検証ゲートを同梱していますが、ホスト固有の運用スクリプトや systemd unit 等は同梱していません。運用ランブック（`docs/integration/*`）内の `infra/scripts/*` / `infra/systemd/*` 参照は、利用者側（またはプライベート本体）で配置する資産を前提としています。

| 区分 | 資産パス | 本テンプレートでの扱い |
| --- | --- | --- |
| 同梱資産 | `rust/`, `ui/` | サイドカー本体および承認コンソール UI を同梱 |
| 同梱資産 | `infra/config/*` | Casbin / Cedar ポリシー・PII・MCP allowlist の設定雛形を同梱 |
| 同梱資産 | `config/templates/*.env.example` | 環境変数テンプレートを同梱（実運用時は `.env` へコピーし Git 追跡外で管理） |
| 同梱資産 | `Makefile`, `ci/`, `scripts/`, `.github/workflows/` | ローカルゲート（`make ci-local`）および CI 定義を同梱 |
| 同梱資産 | `docs/`, `adr/`, `specs/` | 設計書・運用ランブック・ADR・テスト仕様を同梱 |
| 利用者用意（非同梱） | `infra/systemd/*.{service,timer}` | ホスト固有の systemd unit / timer 定義は利用者が配置 |
| 利用者用意（非同梱） | `infra/scripts/*` | `backup-local.sh` / `restore-local.sh` / `verify-backup.sh` / `install-backup-timer.sh` / `deploy-mcp-gw-safe.sh` / `build-selfhost.sh` 等のホスト運用スクリプトは利用者が用意 |
| 利用者用意（非同梱） | `.env`, `bws.env`, API・admin トークン | 秘密情報は Git 追跡外で管理・配置 |
| 利用者用意（非同梱） | `todo.md`, `docs/integration/remaining-tasks.md`, `evidence/` | 実機固有の運用進捗・証跡は各運用リポジトリ側で管理 |

## テンプレート利用者向けチェックリスト

配布・利用前に以下を必ず置換・確認してください。

- `rust/Cargo.toml` と `ui/Cargo.toml` の `authors` / `repository`（プレースホルダが残っています）
- `LICENSE` への著作権者表示（氏名・年）と、適用ライセンスの宣言（AGPL-3.0-or-later）
- API トークンと承認用 admin トークンの両方（admin トークン未設定時は API トークンで
  承認できる互換動作があり、自己承認を防げません。本番運用では必ず両方を設定してください）
- ローカル運用用の systemd unit とバックアップ設定
  （[docs/integration/local-operations-runbook.md](docs/integration/local-operations-runbook.md)
  および
  [docs/integration/backup-restore-runbook.md](docs/integration/backup-restore-runbook.md)
  を参照）

## ライセンス

[AGPL-3.0-or-later](./LICENSE)
