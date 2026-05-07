# Risk Register — MedAssist

Risks are scored using the **NIST SP 800-30** likelihood × impact
methodology, with a 5-point scale on each axis. The composite score
yields a tier (Low / Medium / High / Critical) used for treatment
prioritization.

| Likelihood | Impact | → Tier      |
|------------|--------|-------------|
| 5 × 5      |        | Critical    |
| 5 × 3+ or 3+ × 5 | | High        |
| Any 3      |        | Medium      |
| 1–2        |        | Low         |

Each risk references the threats from
[`threat_model.md`](threat_model.md) and the controls from
[`control_mapping.md`](control_mapping.md).

---

## Register

| ID    | Risk                                                            | Threat refs    | Likelihood | Impact | Tier      | Treatment plan                                                                                          | Owner        |
|-------|-----------------------------------------------------------------|----------------|------------|--------|-----------|---------------------------------------------------------------------------------------------------------|--------------|
| R-01  | Reportable HIPAA breach due to PHI in prompt logs               | T-06           | 4          | 5      | Critical  | Mitigate: deploy PHI redactor + post-log scrubber + KMS-CMK; verify via `phi_redaction_in_prompt_logs`. | CISO         |
| R-02  | Patient harm from clinically unsafe model output                | T-14           | 3          | 5      | Critical  | Mitigate: mandatory clinician sign-off; output uncertainty disclosure; evaluation harness baseline.     | CMIO         |
| R-03  | Successful prompt injection bypasses guardrails                 | T-01, T-02     | 4          | 4      | High      | Mitigate: input sanitizer + canary tokens; output validator; DLP on egress.                              | App Sec      |
| R-04  | IAM privilege escalation in Lambda execution role               | T-12           | 3          | 4      | High      | Mitigate: IAM Access Analyzer baseline; quarterly role review; CIEM alerting.                            | Cloud Sec    |
| R-05  | Audit log tampering or loss                                     | T-09, T-11     | 2          | 5      | High      | Mitigate: S3 Object Lock; CloudTrail object-level events; KMS key rotation; tamper-evidence reports.     | SecOps       |
| R-06  | Foundation-model vendor outage / silent update                  | T-05, T-18     | 3          | 4      | High      | Mitigate: vendor SLA review; subprocessor list; circuit-breaker fallback.                                | Vendor Risk  |
| R-07  | Output PHI leakage / re-identification                          | T-07           | 3          | 4      | High      | Mitigate: output post-filter; min-necessary content rule; periodic red-team test.                         | App Sec      |
| R-08  | Bias-driven differential clinical guidance                      | T-15           | 3          | 4      | High      | Mitigate: subgroup-stratified eval before each release; published bias card.                              | Data Sci     |
| R-09  | Jailbreak elicits unsafe medical advice                         | T-03           | 3          | 4      | High      | Mitigate: pre-deployment red-team + post-deploy safety canaries; alerting.                                | App Sec      |
| R-10  | Untracked prompt-template change shifts model behavior          | T-16           | 3          | 3      | Medium    | Mitigate: versioned prompt registry; change-log gate in CI/CD.                                            | Eng Lead     |
| R-11  | No AI-specific incident-response runbook                        | T-17           | 3          | 3      | Medium    | Mitigate: author runbook; tabletop exercise quarterly.                                                    | CISO         |
| R-12  | Cost-DoS via prompt-loop runaway                                | T-13           | 3          | 3      | Medium    | Mitigate: per-clinician token rate-limit; cost anomaly alarms.                                            | Platform     |
| R-13  | Stale clinician access persists past role change                | T-20           | 3          | 3      | Medium    | Mitigate: HRIS-driven deprovisioning; quarterly access review.                                            | IAM Lead     |
| R-14  | Missing model card / data lineage blocks audit                  | T-19           | 3          | 3      | Medium    | Mitigate: mandatory model card per release; lineage in data catalog.                                      | Data Gov     |
| R-15  | Data-poisoning of fine-tuning corpus                            | T-04           | 2          | 4      | Medium    | Accept (vendor-managed); mitigate via provenance attestation.                                             | Vendor Risk  |
| R-16  | Membership-inference disclosure of training data                | T-08           | 2          | 3      | Medium    | Accept; transfer to vendor (contract clause).                                                              | Vendor Risk  |
| R-17  | Indirect prompt injection from referenced documents             | T-02           | 3          | 3      | Medium    | Mitigate: sandbox retrieval context; escape untrusted content.                                            | App Sec      |
| R-18  | Clinician account takeover (credential stuffing)                | T-10           | 2          | 4      | Medium    | Mitigate: strong MFA; conditional access; impossible-travel detection.                                    | IAM Lead     |
| R-19  | Hallucinated PHI (fabricated identifiers in output)             | T-07           | 2          | 3      | Medium    | Mitigate: output entity scanner; clinician review.                                                        | App Sec      |
| R-20  | Breach-notification timeline missed (HIPAA §164.404)            | T-17           | 2          | 4      | Medium    | Mitigate: documented playbook; 72-hour internal triage SLA; external notices without unreasonable delay and no later than 60 days when required. | Privacy      |

---

## Treatment status (rollup)

- **Critical:** 2 risks. All require immediate (≤30 day) controls.
- **High:** 7 risks. Treatment scheduled in current quarter.
- **Medium:** 11 risks. Treatment scheduled in next two quarters.
- **Low:** 0 risks at present.

This rollup feeds the `evidence_report.md` produced by the scanner and
should be reviewed at the next quarterly risk-committee meeting.

---

## Evidence-collection checklist (auditor-ready)

For each High and Critical risk, the auditor should request:

1. The implemented control's source (IaC reference, runtime config).
2. The most recent execution of the relevant scanner check.
3. The risk-acceptance memo (if accepted) signed by the data owner.
4. The change-management ticket linking control to deployment.
5. Quarterly access-review report (for access-control risks).
6. The most recent red-team / evaluation report (for safety risks).

The scanner produces items 1, 2, and 4 automatically when invoked
against a representative deployment config.
