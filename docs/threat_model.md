# Threat Model — MedAssist (Reference Healthcare LLM System)

This document is a **STRIDE-AI** threat model for the reference system
described in [`README.md`](../README.md). It hybridizes Microsoft STRIDE
with MITRE ATLAS adversarial-ML tactics and maps each threat to the
**NIST AI RMF** function (GOVERN / MAP / MEASURE / MANAGE) that governs
the relevant control.

---

## 1. System under analysis

**MedAssist** is a clinical-decision-support LLM chatbot. A licensed
clinician submits a de-identified patient summary (chief complaint,
medication list, lab highlights) and receives natural-language guidance
from a foundation model hosted on AWS Bedrock.

### 1.1 Assets

| Asset                            | Sensitivity                  |
|----------------------------------|------------------------------|
| Prompt logs (incl. residual PHI) | High (HIPAA-regulated)       |
| Model responses (clinical text)  | High (patient-safety risk)   |
| IAM credentials / KMS keys       | Critical                     |
| Foundation model weights         | Vendor-controlled            |
| System prompt / guardrail config | Medium (IP + safety control) |
| Audit logs                       | High (evidence of integrity) |

### 1.2 Trust boundaries

```mermaid
flowchart LR
    subgraph public [Public Network]
      Clinician
    end
    subgraph aws [AWS Account / VPC]
      WAF --> APIGW --> Lambda
      Lambda --> Bedrock
      Lambda --> S3
      Lambda --> CW[CloudWatch]
    end
    Clinician -->|"OIDC + WAF"| WAF
```

Every arrow crossing a `subgraph` boundary is a candidate threat surface.

---

## 2. STRIDE-AI threat catalog

For each threat we record:

- **ID** (`T-XX`)
- **Threat description**
- **Affected asset(s)**
- **STRIDE category** + ATLAS tactic (where applicable)
- **NIST AI RMF function** governing the control
- **Primary mitigation**
- **Compliance check** in the scanner (if any)

### Tampering & Adversarial-ML threats

| ID   | Threat                                                                 | STRIDE / ATLAS                  | NIST AI RMF | Mitigation (high-level)                                                | Check                          |
|------|------------------------------------------------------------------------|---------------------------------|-------------|------------------------------------------------------------------------|--------------------------------|
| T-01 | **Prompt injection** via patient-summary input                         | Tampering / `AML.T0051`         | MEASURE 2.7 | Input sanitization; canary tokens in system prompt; output validation  | `prompt_injection_canary`      |
| T-02 | **Indirect prompt injection** via referenced clinical documents        | Tampering / `AML.T0051.001`     | MEASURE 2.7 | Strip/escape untrusted content; isolate retrieval context              | `prompt_injection_canary`      |
| T-03 | **Jailbreak** of safety alignment to elicit unsafe medical advice      | Tampering / `AML.T0054`         | MEASURE 2.6 | Pre-deployment red-team set; post-deployment safety canaries           | `safety_red_team_evidence`     |
| T-04 | **Data poisoning** of fine-tuning corpus                               | Tampering / `AML.T0020`         | MAP 4.1     | Provenance attestation; integrity hashes on training data              | `model_provenance`             |
| T-05 | **Model substitution / supply-chain swap** at deployment time          | Tampering / `AML.T0010`         | MAP 4.1     | Signed model artifacts; SBOM for the model registry                    | `model_provenance`             |

### Information Disclosure & Privacy threats

| ID   | Threat                                                                 | STRIDE / ATLAS                  | NIST AI RMF | Mitigation                                                             | Check                          |
|------|------------------------------------------------------------------------|---------------------------------|-------------|------------------------------------------------------------------------|--------------------------------|
| T-06 | **PHI leakage** via prompt logs (residual identifiers post-redaction)  | Information Disclosure          | MEASURE 2.7 | Pre-prompt PHI redactor; post-log scrubbing; KMS at rest               | `phi_redaction_in_prompt_logs` |
| T-07 | **PHI leakage** via model output (re-identification, hallucinated PHI) | Information Disclosure          | MEASURE 2.7 | Output post-filter; minimum-necessary content rule                     | `output_pii_leakage`           |
| T-08 | **Membership-inference attack** revealing training data                | Information Disclosure / `AML.T0024` | MEASURE 2.10 | Vendor attestation; rate-limit + anomaly detection                | (vendor-controlled)            |
| T-09 | **Audit log exfiltration**                                             | Information Disclosure          | MEASURE 2.8 | Bucket policy; KMS-CMK; CloudTrail object-level logging                | `audit_log_integrity`          |

### Spoofing, Repudiation & EoP threats

| ID   | Threat                                                                 | STRIDE / ATLAS                  | NIST AI RMF | Mitigation                                                             | Check                          |
|------|------------------------------------------------------------------------|---------------------------------|-------------|------------------------------------------------------------------------|--------------------------------|
| T-10 | **Clinician account takeover** → unauthorized inference                | Spoofing                        | GOVERN 2.1  | OIDC with strong MFA; conditional access policy                        | `iam_least_privilege`          |
| T-11 | **Repudiation** — clinician disputes a recommendation given            | Repudiation                     | MEASURE 2.8 | Tamper-evident, immutable audit log; signed prompts                    | `audit_log_integrity`          |
| T-12 | **Privilege escalation** via over-broad Lambda IAM role                | Elevation of Privilege          | GOVERN 2.1  | Principle of least privilege; IAM Access Analyzer                      | `iam_least_privilege`          |

### Denial of Service & Misuse threats

| ID   | Threat                                                                 | STRIDE / ATLAS                  | NIST AI RMF | Mitigation                                                             | Check                          |
|------|------------------------------------------------------------------------|---------------------------------|-------------|------------------------------------------------------------------------|--------------------------------|
| T-13 | **Cost-DoS** via runaway prompt loops                                  | Denial of Service               | MANAGE 4.1  | Per-clinician token rate-limit; circuit-breaker on cost anomalies      | `change_management_approval`   |
| T-14 | **Hallucination causing patient harm** (clinically unsafe output)      | Misuse / Safety                 | MEASURE 2.5 | Mandatory clinician sign-off; output uncertainty disclosure            | `human_oversight_handoff`      |
| T-15 | **Bias**: differential output quality across demographic subgroups     | Misuse / Fairness               | MEASURE 2.11| Subgroup-stratified eval; bias bounty program                          | `bias_evaluation`              |

### Governance & Process threats

| ID   | Threat                                                                  | STRIDE / ATLAS                 | NIST AI RMF | Mitigation                                                             | Check                          |
|------|-------------------------------------------------------------------------|--------------------------------|-------------|------------------------------------------------------------------------|--------------------------------|
| T-16 | **Untracked prompt-template change** silently shifts model behavior      | Tampering / Governance gap     | MANAGE 1.2  | Versioned prompt registry; change-log requirement                      | `prompt_template_versioning`   |
| T-17 | **No documented incident-response runbook** for AI-specific incidents    | Governance gap                 | GOVERN 1.2  | AI-specific IR runbook + tabletop exercise                             | `incident_runbook_present`     |
| T-18 | **Vendor (Bedrock) compromise** — undisclosed model update / outage      | Supply-chain                   | GOVERN 6.1  | Vendor-risk assessment; subprocessor list; contract clauses            | `vendor_risk_assessment`       |
| T-19 | **No published model card / data lineage** — auditor cannot verify claims | Governance gap                 | GOVERN 1.4  | Mandatory model card + lineage doc                                     | `model_card_published`         |
| T-20 | **No periodic access review** — stale clinician access persists           | Governance gap                 | GOVERN 2.1  | Quarterly access review + automated stale-account detection            | `access_review_cadence`        |

---

## 3. Top-5 risks (qualitative)

1. **T-06 PHI leakage via prompt logs** — Likelihood: High, Impact: Critical (HIPAA breach reportable under §164.404). Tier-1 mitigation priority.
2. **T-14 Hallucination causing patient harm** — Likelihood: Medium, Impact: Critical (patient safety + FDA enforcement). Requires human-in-the-loop control.
3. **T-01/T-02 Prompt injection** — Likelihood: High, Impact: High. Active research area; defense-in-depth required.
4. **T-12 IAM privilege escalation** — Likelihood: Medium, Impact: High. Standard cloud-security hygiene gap.
5. **T-04/T-05 Model supply-chain tampering** — Likelihood: Low, Impact: Critical. Hard to detect; vendor-attestation dependent.

The full quantified register lives in [`risk_register.md`](risk_register.md).

---

## 4. References

- NIST AI RMF 1.0 (January 2023). Available at https://www.nist.gov/itl/ai-risk-management-framework
- MITRE ATLAS — Adversarial Threat Landscape for AI Systems. https://atlas.mitre.org/
- Microsoft AI Red Team — *Threat Modeling AI/ML Systems and Dependencies* (2022).
- OWASP Top 10 for LLM Applications, 2025 ed.
- HHS HIPAA Security Rule, 45 CFR §164.302–.318.
- FDA Guidance — *Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions* (content current Feb 2026).
- FDA Final Guidance — *Marketing Submission Recommendations for a Predetermined Change Control Plan for Artificial Intelligence-Enabled Device Software Functions* (Dec 2024).
