# Integration Documents

JARVIS の連携・ローカル運用・バックアップに関する文書の索引です。
内容の根拠は各本文を参照してください（索引は候補選択の材料であり保証ではありません）。

> 注記: 本リポジトリ（`jarvis-template`）は Tier 0 公開テンプレートのため、
> 非公開リポジトリ固有の `remaining-tasks.md` と `dsh.md` は除外されています。

## 文書一覧

- [unknown-tasks-survey.md](unknown-tasks-survey.md)
  — 5観点のエージェント並列調査と6回目の吸収で洗い出した未掲載の残タスク・機能追加案（2026-11-17）。
- [tool-matrix.md](tool-matrix.md)
  — MCP ツールの allowlist・承認・ネイティブ実装の突き合わせ。
- [backup-redesign-notes.md](backup-redesign-notes.md)
  — OCI 非使用前提のバックアップ再設計メモ（前提棚卸し・安全ゲート・実装状況）。
- [backup-restore-runbook.md](backup-restore-runbook.md)
  — ローカルバックアップの復旧手順（隔離先での非破壊検証を前提）。
- [local-operations-runbook.md](local-operations-runbook.md)
  — ローカル systemd サービスの起動・検証・停止、手動変更のロールバック、
    `make verify-backup` の扱い方針、clippy 表記の統一。
- [evidence-regeneration.md](evidence-regeneration.md)
  — テスト仕様変更時のエビデンス再生成手順（7ステップ・ハッシュのみ書き換え禁止）。
- [local-restore-design.md](local-restore-design.md)
  — ローカルバックアップ復元の安全な経路（ADR-0004 準拠）。整合性検証を必須ゲートとし、dry-run 既定・サービス安全停止を備えた復元設計。

## 関連

- [ADR-0004](../../adr/0004-local-only-no-oci.md): OCI 非使用・ローカル運用
- [ADR-0005](../../adr/0005-gpui-desktop-adoption.md): GPUI 承認コンソール
