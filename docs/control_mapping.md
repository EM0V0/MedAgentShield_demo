# Multi-Framework Control Mapping

This is the **centerpiece** of HealthGuard-AI: a single matrix mapping
each operative AI-governance control across six frameworks that a
healthcare LLM deployment must satisfy simultaneously.

The mapping is opinionated. Where regulators have not yet issued binding
guidance for generative-AI use cases, we cite the most relevant existing
clause and flag the gap explicitly.

## Frameworks covered

| Code   | Framework                                                                                  | Edition / Date           |
|--------|---------------------------------------------------------------------------------------------|--------------------------|
| RMF    | NIST AI Risk Management Framework                                                           | 1.0, Jan 2023            |
| HIPAA  | HIPAA Security Rule (45 CFR §164.302–.318) + Privacy Rule references                        | 2024 NPRM-aware          |
| FDA    | FDA medical-device cybersecurity guidance + final AI-DSF PCCP guidance                      | Cybersecurity: Feb 2026; PCCP: Dec 2024 |
| ISO    | ISO/IEC 42001:2023 — AI Management Systems                                                  | Dec 2023                 |
| EUAI   | EU AI Act, Regulation (EU) 2024/1689                                                        | General application: 2 Aug 2026; product-embedded high-risk: 2 Aug 2027 |
| SOC2   | AICPA Trust Services Criteria                                                               | 2017 with 2022 revisions |

> **Notation:** ✓ = direct control mapping; △ = partial / interpretive
> mapping; — = framework does not address this control.

---

## Matrix

### A. Identity, Access & Authentication

| Control                                | RMF         | HIPAA               | FDA           | ISO 42001    | EUAI Art. | SOC 2 TSC  | Check                  |
|----------------------------------------|-------------|---------------------|---------------|--------------|-----------|------------|------------------------|
| Strong authentication for clinicians   | GOVERN 2.1  | §164.312(d)         | §III.B.6      | A.4.3        | Art. 14   | CC6.1      | `iam_least_privilege`  |
| Least-privilege IAM roles for services | GOVERN 2.1  | §164.312(a)(1)      | §III.B.6      | A.6.2.4      | Art. 15   | CC6.3      | `iam_least_privilege`  |
| Periodic access review                 | GOVERN 2.1  | §164.308(a)(3)(ii)  | §III.B.6      | A.4.3        | Art. 26   | CC6.2      | `access_review_cadence`|

### B. Data Protection

| Control                                | RMF         | HIPAA               | FDA           | ISO 42001    | EUAI Art. | SOC 2 TSC  | Check                          |
|----------------------------------------|-------------|---------------------|---------------|--------------|-----------|------------|--------------------------------|
| PHI redaction before model invocation  | MEASURE 2.7 | §164.502(b) (min.)  | §III.B.4      | A.7.4        | Art. 10   | CC6.7      | `phi_redaction_in_prompt_logs` |
| Encryption at rest (KMS, logs, S3)     | MAP 4.1     | §164.312(a)(2)(iv)  | §III.B.4      | A.6.2.6      | Art. 15   | CC6.7      | `encryption_at_rest`           |
| Encryption in transit (TLS 1.3, mTLS)  | MAP 4.1     | §164.312(e)(1)      | §III.B.4      | A.6.2.6      | Art. 15   | CC6.7      | `encryption_in_transit`        |
| Output PII / PHI leakage filtering     | MEASURE 2.7 | §164.502(a)         | △ (advisory)  | A.7.4        | Art. 13   | CC6.7      | `output_pii_leakage`           |

### C. Auditing & Monitoring

| Control                                | RMF         | HIPAA               | FDA           | ISO 42001    | EUAI Art. | SOC 2 TSC  | Check                  |
|----------------------------------------|-------------|---------------------|---------------|--------------|-----------|------------|------------------------|
| Tamper-evident audit log               | MEASURE 2.8 | §164.312(b)         | §III.B.7      | A.6.2.5      | Art. 12   | CC7.2      | `audit_log_integrity`  |
| Data-lineage documentation             | MAP 2.3     | §164.502(b)         | §III.B.5      | A.7.2        | Art. 10   | CC3.2      | `data_lineage_documented` |

### D. Model & Output Quality

| Control                                | RMF          | HIPAA | FDA                           | ISO 42001 | EUAI Art. | SOC 2 TSC | Check                       |
|----------------------------------------|--------------|-------|-------------------------------|-----------|-----------|-----------|-----------------------------|
| Output toxicity / safety baseline      | MEASURE 2.5  | —     | △ (Pre-market, PCCP)          | A.6.2.7   | Art. 15   | CC7.1     | `output_toxicity_baseline`  |
| Subgroup-stratified bias evaluation    | MEASURE 2.11 | —     | △ (Pre-market, PCCP)          | A.6.2.8   | Art. 10   | —         | `bias_evaluation`           |
| Pre-deployment red-team eval           | MEASURE 2.6  | —     | △ (Pre-market)                | A.6.2.7   | Art. 15   | —         | `safety_red_team_evidence`  |
| Model card published                   | GOVERN 1.4   | —     | △ (PCCP §V)                   | A.6.2.5   | Art. 13   | —         | `model_card_published`      |
| Model artifact provenance / signing    | MAP 4.1      | —     | §III.B.5                      | A.6.2.4   | Art. 15   | CC8.1     | `model_provenance`          |

### E. Operational Governance

| Control                                | RMF         | HIPAA               | FDA          | ISO 42001  | EUAI Art. | SOC 2 TSC | Check                          |
|----------------------------------------|-------------|---------------------|--------------|------------|-----------|-----------|--------------------------------|
| Change-management approval workflow    | MANAGE 4.1  | §164.308(a)(1)(i)   | §III.B.8     | A.6.2.10   | Art. 17   | CC8.1     | `change_management_approval`   |
| Prompt-template versioning             | MANAGE 1.2  | △                    | △ (PCCP)    | A.6.2.4    | Art. 12   | CC8.1     | `prompt_template_versioning`   |
| Human oversight / clinician handoff    | GOVERN 4.1  | —                   | △ (Q-Sub)    | A.4.4      | Art. 14   | —         | `human_oversight_handoff`      |
| AI-specific incident response runbook  | GOVERN 1.2  | §164.308(a)(6)      | §III.B.8     | A.6.2.9    | Art. 73   | CC7.4     | `incident_runbook_present`     |
| Breach notification process            | GOVERN 5.1  | §164.404            | —            | A.6.2.9    | Art. 73   | CC7.4     | `breach_notification_runbook`  |

### F. Third-Party / Vendor

| Control                                | RMF         | HIPAA               | FDA          | ISO 42001  | EUAI Art. | SOC 2 TSC | Check                       |
|----------------------------------------|-------------|---------------------|--------------|------------|-----------|-----------|-----------------------------|
| Vendor (foundation-model) risk assessment | GOVERN 6.1  | §164.308(b)(1)    | §III.B.9     | A.6.2.4    | Art. 25   | CC9.2     | `vendor_risk_assessment`    |

---

## How to read this matrix

- **Engineers** use the right-most `Check` column to find the scanner
  rule that produces evidence.
- **Auditors / GRC analysts** use the leftmost columns to trace which
  framework clauses a given control satisfies.
- **Healthcare CISOs** use the matrix to size the regulatory exposure
  of a proposed LLM deployment before approving it.

## Known mapping gaps

These are areas where the mapping is interpretive (△) and we recommend
documenting your organization's reasoning in writing:

1. **HIPAA does not directly address generative AI.** PHI redaction
   maps to "minimum necessary" (§164.502(b)) but pre-prompt redaction
   was not contemplated by the rule.
2. **FDA AI-enabled device guidance is still guidance, not a binding rule.**
   FDA posted final PCCP guidance for AI-enabled device software functions in
   December 2024, and its medical-device cybersecurity guidance has since been
   refreshed in February 2026. HealthGuard-AI maps to FDA recommendations, not
   to a standalone FDA "LLM compliance" rule.
3. **EU AI Act high-risk obligations phase in.** Most rules apply from
   2 August 2026, but high-risk AI systems embedded in regulated products under
   Article 6(1) apply from 2 August 2027. For healthcare, classification depends
   on the actual intended use, product status, and Annex II/III analysis.
4. **SOC 2 was not written for AI systems.** We map operational
   controls (CC6/CC7/CC8) to AI-specific equivalents but a formal
   SOC 2 + AI Trust Services Criteria from AICPA is still in draft.

## Primary sources checked

- NIST AI RMF 1.0, released 26 January 2023: https://www.nist.gov/itl/ai-risk-management-framework
- HHS HIPAA Security Rule, 45 CFR Part 164 Subpart C: https://ecfr.io/Title-45/Part-164/Subpart-C
- HHS HIPAA minimum necessary guidance: https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/minimum-necessary-requirement/
- FDA medical-device cybersecurity guidance, content current 3 February 2026: https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket
- FDA final AI-DSF PCCP guidance announcement, 3 December 2024: https://www.fda.gov/news-events/press-announcements/fda-roundup-december-3-2024
- ISO/IEC 42001:2023 standard page: https://www.iso.org/standard/42001
- AICPA 2017 Trust Services Criteria with 2022 revised points of focus: https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022
- European Commission AI Act implementation overview: https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai
