# jarvis-template

OpenCode V2 をエージェントランタイムとし、Rust サイドカーでポリシー・MCP ゲートウェイ・コンテキスト境界を管理する個人AIシステムの汎用テンプレートです。

本リポジトリはサニタイズ済みの配布用テンプレートです。実機固有の設定（systemd unit・デプロイスクリプト・実測エビデンス）は含まれていません。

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
