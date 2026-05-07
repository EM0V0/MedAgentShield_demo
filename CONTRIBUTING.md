# Contributing to HealthGuard-AI

Thanks for considering a contribution. This document covers the local
setup, the conventions for adding compliance checks, and the review
expectations.

## Local development

```bash
git clone https://github.com/EM0V0/healthguard-ai.git
cd healthguard-ai

# Recommended: Python 3.10+
python -m venv .venv
source .venv/bin/activate            # macOS / Linux
.\.venv\Scripts\Activate.ps1         # Windows PowerShell

pip install -e ".[dev]"

# Run the full quality gate
pytest
ruff check healthguard tests
mypy healthguard
```

The CI workflow runs the same three commands on Python 3.10, 3.11, and
3.12. Please make sure they all pass before opening a pull request.

## Adding a new compliance check

Each check lives in `healthguard/checks/<check_id>.py` and exports a
single `run(config: ApplicationConfig) -> Finding` function. Follow the
pattern in [`healthguard/checks/phi_redaction.py`](healthguard/checks/phi_redaction.py).

### Required elements

1. **Module docstring** stating the regulatory citations across all
   six frameworks (NIST AI RMF, HIPAA, FDA, ISO/IEC 42001, EU AI Act,
   SOC 2). Use a `△` annotation for partial / interpretive mappings.
2. **`CHECK_ID`, `TITLE`, `FRAMEWORK_REFS`** module constants so the
   registry can introspect the check without instantiating it.
3. **`run(config)`** implementation with the explicit failure-mode
   reasoning written into the `evidence` field (an auditor must be able
   to read the report and understand exactly which configuration field
   triggered the finding).
4. **Severity** mapped to NIST SP 800-30 tiers — CRITICAL only for
   findings that would constitute a reportable breach if exploited.
5. **Tests** in `tests/test_<check_id>.py` covering at minimum:
   the happy path (PASS), each failure path (FAIL), and a parameterized
   matrix of representative configurations.
6. **Registry entry** added to
   [`healthguard/checks/__init__.py`](healthguard/checks/__init__.py).
7. **README status table update** — flip the check status from
   `[ ]` to `[v]`.
8. **CHANGELOG entry** under the `[Unreleased]` section.

### Naming convention

Check IDs are `snake_case_short_phrases` describing what is verified:

- Good: `prompt_injection_canary`, `iam_least_privilege`, `audit_log_integrity`.
- Bad: `check_iam`, `verify_logs`, `test_redaction`.

### Severity guidance

| Severity tier | When to use                                                                            |
|---------------|----------------------------------------------------------------------------------------|
| CRITICAL      | Failure would constitute a reportable HIPAA breach or patient-safety incident.         |
| HIGH          | Failure exposes the system to a likely attack with significant blast radius.           |
| MEDIUM        | Governance / process gap that does not directly cause a breach but blocks audit.       |
| LOW           | Hygiene issue or deviation from best practice with limited compliance impact.          |
| INFO          | The check passed and no remediation is required.                                       |

## Documentation contributions

If you find a mapping in `docs/control_mapping.md` that is wrong,
incomplete, or interpretive when it should be definitive, please open
an issue with the regulatory citation. Mapping accuracy is the most
important property of this project.

## Conduct and tone

This project welcomes critique. The control mapping is opinionated and
the threat model is incomplete by design — both are starting points for
a healthcare GRC team to adapt. Please prefer concrete, citable feedback
over generic disagreement.

## License

By contributing you agree that your contributions will be licensed
under the project's [MIT License](LICENSE).
