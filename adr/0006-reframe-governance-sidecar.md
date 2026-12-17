---
type: Architecture-Decision
title: "ADR-0006: Reframe JARVIS as an agent governance sidecar / personal agent control plane"
description: "JARVIS の実体に合わせて個人向けペルソナ型アンビエント AI ではなく runtime 非依存の agent governance sidecar / personal agent control plane として再定義し、ペルソナ実装を追わないことを決定する。"
tags:
  - adr
  - jarvis
  - governance
  - control-plane
  - reframe
status: accepted
deciders:
  - "Seduce0068"
date: "2026-12-17T00:22:00+09:00"
generated:
  by: "Gemini"
  at: "2026-12-17T00:22:00+09:00"
---

## Context

当初の構想（`docs/architecture/personal-ai-architecture.md`、superseded）では、
常時稼働サーバーを「脳」、スマートフォンを「目と手」、Home Assistant をイベントバスとした
イベント駆動のアンビエント AI（いわゆる Iron Man JARVIS 型ペルソナ）を想定していた。

しかし、その後の設計判断により実装の重心は明確に変化した。

- [ADR-0001](0001-unified-architecture.md): エージェントランタイム（思考・実行主体）を
  外部（OpenCode V2 等）へ分離
- [ADR-0002](0002-runtime-agnostic.md): ACP / MCP 契約によるランタイム非依存化
- [ADR-0004](0004-local-only-no-oci.md): OCI クラウド常駐の廃止と自宅 Kubuntu PC 上のローカル運用化
- [ADR-0005](0005-gpui-desktop-adoption.md): 人間による非可逆操作承認のための GPUI デスクトップコンソール採用

現在のコードベースの実体は、以下の 4 つの Rust サイドカーと承認 UI からなる
**runtime 非依存の制御プレーン**である。

- `jarvis-policy`: 認可（Cedar / Casbin）、承認キュー、kill switch
- `jarvis-mcp-gw`: MCP ツール許可リスト、ポリシー検査、SSRF/パス検証
- `jarvis-event`: Home Assistant / Android / webhook イベントの正規化
- `jarvis-context`: PostgreSQL + Qdrant による記憶管理・PII フィルタリング
- `ui/`: GPUI 承認コンソール

思考主体（脳）は外部ランタイムにあり、ペルソナや能動会話ループは未実装のまま、
名前とドキュメント上の表現だけが「Personal AI System」として残っていたため、
外部読者・将来の自分にとって責務境界が誤解されやすい状態になっていた。

## Decision

1. **実体合わせの再定義（Reframe）**:
   `jarvis` を **runtime 非依存の agent governance sidecar /
   personal agent control plane**
   （エージェント向けガバナンス・サイドカー／個人エージェント制御プレーン）として正式に定義する。
2. **ペルソナは追わない**:
   Iron Man JARVIS 的な人格・雑談・能動会話エージェントの実装は本リポジトリのスコープ外とする。
3. **能動ループが必要な場合の責務分離**:
   将来的に「イベント検知 → 判断 → 自律アクション」やペルソナ応答が必要になった場合は、
   本制御プレーン（`jarvis-event` / `jarvis-policy` / `jarvis-mcp-gw` /
   `jarvis-context`）を
   基盤（substrate）として利用しつつ、判断ループ・プロンプト・ペルソナ設定は上位の
   エージェントランタイム側（OpenCode / DSH / Gemini 等）の配線として実装する。

## Consequences

### Positive

- 実装済みの責務（ポリシー・承認・MCP ゲートウェイ・イベント正規化・PII 境界）と
  ドキュメント上の位置づけが完全に一致する。
- スコープクリープ（ペルソナ機能や独自 LLM ランタイムの再実装）を防ぎ、
  セキュリティ境界と決定論的制御の品質に注力できる。
- 公開テンプレート（`jarvis-template`）の利用者が「そのまま導入するチャットボット」ではなく
  「ガバナンス制御プレーンの参照実装」として正しく理解・パターン抽出できる。

### Trade-offs / Notes

- リポジトリ名 `jarvis` 自体は既存参照・systemd unit・クレート名（`jarvis-*`）との互換性のため維持し、
  意味づけを README / AGENTS / ADR で明確化する。
- 本番運用時の注意として、`jarvis-policy` 現行実装は admin トークン未設定時に
  警告のみで API トークン承認フォールバックを許すため、運用上は両トークン分離を
  必須とし、将来的に fail-closed な起動検証へ移行することを前提とする。
