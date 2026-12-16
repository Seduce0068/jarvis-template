# jarvis-template

OpenCode V2 をエージェントランタイムとし、Rust サイドカーでポリシー・MCP
ゲートウェイ・コンテキスト境界を管理する個人AIシステムの汎用テンプレートです。

本リポジトリは配布用テンプレートです。実機固有の設定（systemd unit 等）は含まれて
いませんが、レガシーな遠隔デプロイスクリプト（`rust/scripts/deploy.rs`）と実測記録
（`docs/integration/tool-matrix.md`）は履歴として含まれます。現行手順は Deployment を
参照してください。

## 使い方

```bash
git clone https://github.com/Seduce0068/jarvis-template
cd jarvis-template
# 依存関係の確認とテスト（rust/ 配下のワークスペース）
cd rust && cargo test --workspace --locked
```

## 構成

| パス | 内容 |
| --- | --- |
| `rust/` | Rust サイドカー群（jarvis-policy / jarvis-mcp-gw / jarvis-event / jarvis-context） |
| `adr/` | アーキテクチャ決定記録 |
| `specs/` | テスト仕様 |
| `docs/` | 運用・設計ドキュメント |
| `ci/` | レビューゲート定義と検証スクリプト |
| `ui/` | GPUI 承認コンソール |

詳細は `AGENTS.md` を参照してください。

## ライセンス

[AGPL-3.0-or-later](./LICENSE)

## テンプレート利用者向けチェックリスト

配布前に以下を必ず置換・確認してください。

- `rust/Cargo.toml` と `ui/Cargo.toml` の `authors` / `repository`（プレースホルダが残っています）
- `LICENSE` への著作権者表示（氏名・年）と、適用ライセンスの宣言（AGPL-3.0-or-later）
- API トークンと承認用 admin トークンの両方（admin トークン未設定時は API トークンで
  承認できる互換動作があり、自己承認を防げません。本番運用では必ず両方を設定してください）
