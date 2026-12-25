---
type: Reference
title: "JARVIS FSL Formal Specifications"
description: "FSL 5 and fsl-ai specifications for jarvis-mcp-gw allowlist authority and jarvis-policy approval state transitions."
tags:
  - fsl
  - formal-verification
  - jarvis-policy
  - jarvis-mcp-gw
generated:
  by: "gemini-task"
  at: "2026-12-23T16:15:00+09:00"
status: "draft"
---

## Overview

This directory holds formal specifications written in
[FSL (fsl-lang/fsl)](https://gitlab.com/fsl-lang/fsl) (`fslc` 5.5.0+) for the
high-risk state and authority boundaries in JARVIS.

- `jarvis_mcp_gateway.fsl`: `ai_component` hard-contract model grounded in
  `infra/config/mcp_allowlist.toml` (14 declared tools plus undeclared sentinel).
- `jarvis_policy_approval.fsl`: `fsl 5` kernel model grounded in
  `specs/test-policy-approval.md` (`REQ-1` through `REQ-15`: kill switch,
  API/admin token separation, `max_pending` conservation, terminal transitions,
  and fail-closed execution re-check).
- `fixtures/mcp_conformant.jsonl` and `fixtures/mcp_bypass.jsonl`: sample
  event logs for `fslc ai replay`.

## Verification Commands

Run on a host with `fslc` 5.5.0+ installed (Linux x86_64 requires glibc 2.39+):

```bash
fslc ai check specs/fsl/jarvis_mcp_gateway.fsl
fslc ai replay specs/fsl/jarvis_mcp_gateway.fsl --logs specs/fsl/fixtures/mcp_conformant.jsonl
fslc ai replay specs/fsl/jarvis_mcp_gateway.fsl --logs specs/fsl/fixtures/mcp_bypass.jsonl
fslc check specs/fsl/jarvis_policy_approval.fsl
fslc verify specs/fsl/jarvis_policy_approval.fsl --depth 8 --vacuity error
fslc verify specs/fsl/jarvis_policy_approval.fsl --engine induction
fslc mutate specs/fsl/jarvis_policy_approval.fsl
```

`mcp_bypass.jsonl` is a negative fixture and is expected to exit `1` with
`ai_hard_contract_violation` (`human_approval_required_before_irreversible_tool`).
