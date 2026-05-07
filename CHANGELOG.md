# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added an optional `openai-compatible` live LLM adapter for sandbox
  simulations and benchmarks. The adapter reads model/API settings from
  environment variables, asks the model for structured agent traces, and routes
  generated tool calls through the existing sandbox policy monitor.
- Added fail-closed `agent_adapter_error` reporting for missing live-adapter
  configuration, HTTP failures, malformed endpoint responses, and invalid
  model JSON, so batch benchmarks produce audit evidence instead of crashing.
- Added a bounded multi-turn `sandbox loop` command with deterministic replay
  and heuristic loop adapters. The loop evaluates repeated model/tool steps,
  feeds approved mock-tool observations back to the adapter, and records
  per-step policy decisions in a Markdown report.

### Planned

- v0.3: implement checks 9–14 (AI-governance / model-evaluation), e.g.
  `output_toxicity_baseline`, `bias_evaluation`, `human_oversight_handoff`,
  `incident_runbook_present`, `data_lineage_documented`, `model_card_published`.
- Integrate Microsoft Presidio or `phi-redactor` as a backend for the
  `phi_redaction_in_prompt_logs` check.

## [0.2.0] - 2026-04-30

### Added

- Implemented all 7 remaining technical-control checks, completing v0.2:
  - `prompt_injection_canary` (MEASURE 2.7, HIPAA §164.308(a)(1)(ii)) —
    detects whether the system prompt contains canary tokens that the
    orchestrator can use to flag prompt-injection / prompt-leak attacks.
  - `iam_least_privilege` (GOVERN 2.1, HIPAA §164.312(a)(1)) — flags
    bare action wildcards (`"*"`, `"s3:*"`) and resource wildcards on
    declared IAM roles; tolerates read-only `Get*`/`List*` patterns and
    object-level wildcards within a single bucket.
  - `encryption_at_rest` (MAP 4.1, HIPAA §164.312(a)(2)(iv)) — verifies
    log artifacts are CMK-encrypted; downgrades AWS-managed KMS to
    Medium and `none` to Critical.
  - `encryption_in_transit` (MAP 4.1, HIPAA §164.312(e)(1)) — verifies
    TLS ≥ 1.2 (1.3 preferred), mTLS, and WAF; deprecated TLS versions
    fail Critical.
  - `audit_log_integrity` (MEASURE 2.8, HIPAA §164.312(b)) — requires
    S3 Object Lock with CMK encryption for tamper-evident audit storage.
  - `model_provenance` (MAP 4.1) — requires fully version-pinned model
    ids per provider and a published attestation URL.
  - `output_pii_leakage` (MEASURE 2.7, HIPAA §164.502(a)) — defense-in-
    depth on the response side: redaction enabled, hybrid mode (not
    regex-only), and a separate output guardrail.
- New `NetworkConfig` schema (`min_tls_version`, `mtls_enabled`,
  `waf_enabled`) and new `ModelConfig` fields (`attestation_url`,
  `output_filter_enabled`).
- Reference `examples/system_prompt.md` demonstrating canary tokens.
- 60+ new pytest cases across the seven new check modules, including
  parameterized matrices for each.

### Changed

- Sample MedAssist config (`examples/sample_config.yaml`) now exercises
  all v0.2 fields with a defensible production-grade posture.
- Check registry order now mirrors NIST AI RMF function order
  (GOVERN → MAP → MEASURE) for predictable report layout.

## [0.1.1] - 2026-04-30

### Changed

- Lowered minimum Python requirement from 3.11 to 3.10 for broader
  compatibility (the codebase already used `from __future__ import
  annotations` and contained no 3.11-only syntax).
- Added `types-PyYAML` to dev dependencies to satisfy `mypy`.

### Added

- Related Work section in README acknowledging adjacent open-source
  projects (microsoft/agent-governance-toolkit, GenAI-Security-Crosswalk,
  MedGuard, phi-redactor, Microsoft Presidio, CISO Assistant) and
  clarifying HealthGuard-AI's distinct healthcare-LLM-compliance niche.
- `CONTRIBUTING.md` with check-implementation conventions.
- GitHub Actions CI workflow running `pytest`, `ruff`, and `mypy` on
  push and pull request across Python 3.10, 3.11, 3.12.
- This `CHANGELOG.md`.

## [0.1.0] - 2026-04-30

### Added

- Initial MVP release.
- STRIDE-AI threat model for the MedAssist reference healthcare LLM
  system, mapping 20 threats to NIST AI RMF functions
  (`docs/threat_model.md`).
- Multi-framework control mapping matrix covering NIST AI RMF, HIPAA
  Security Rule, FDA AI/ML SaMD guidance, ISO/IEC 42001, EU AI Act,
  and SOC 2 Trust Services Criteria (`docs/control_mapping.md`).
- NIST SP 800-30 risk register with 20 scored risks and treatment
  plans (`docs/risk_register.md`).
- AWS deployment architecture documentation with mermaid diagrams
  (`docs/architecture.md`).
- Python CLI scanner skeleton (`typer` + `pydantic` + `rich`) with one
  fully-implemented reference check
  (`phi_redaction_in_prompt_logs`) and a registry-based plugin pattern
  ready for the remaining 19 checks.
- Pytest test suite with 11 tests covering the reference check, including
  a parameterized configuration matrix; 100% coverage on the implemented
  check module.
- MIT license, MedAssist sample configuration, contributor metadata.
