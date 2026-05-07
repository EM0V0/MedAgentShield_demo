# Architecture — MedAssist Reference Deployment

This document describes the AWS deployment topology of the reference
system that all other artifacts in this repo are grounded against.

## Why this architecture

The pattern below is intentionally **boring and representative** — a
typical production deployment of an LLM application on AWS. It uses
managed services to minimize self-hosted attack surface and to keep
control mappings straightforward.

## Components

| Layer        | Service                  | Purpose                                                | Key controls                                  |
|--------------|--------------------------|--------------------------------------------------------|-----------------------------------------------|
| Edge         | CloudFront + AWS WAF     | DDoS, geo-blocking, rate-limiting                      | EUAI Art. 15; SOC 2 CC6.6                     |
| Auth         | Cognito (OIDC) + MFA     | Clinician identity, session, MFA                       | HIPAA §164.312(d); RMF GOVERN 2.1             |
| Ingress      | API Gateway + mTLS       | Throttling, request validation, mutual TLS             | HIPAA §164.312(e)(1)                          |
| Orchestrator | Lambda (Python)          | Validates input, redacts PHI, calls Bedrock, audits   | The control surface — mostly                   |
| Redaction    | Lambda + regex/Comprehend| PHI redactor, output PHI scanner                       | HIPAA §164.502(b); RMF MEASURE 2.7            |
| Inference    | AWS Bedrock              | Foundation-model inference                             | RMF MAP 4.1; vendor-attested                  |
| Audit store  | S3 (Object Lock + KMS)   | Immutable prompt/response audit log                    | HIPAA §164.312(b); RMF MEASURE 2.8            |
| Telemetry    | CloudWatch + CloudTrail  | Application + control-plane logs                       | HIPAA §164.312(b); SOC 2 CC7.2                |
| Secrets      | KMS + Secrets Manager    | Per-tenant CMK; rotated credentials                    | HIPAA §164.312(a)(2)(iv)                      |

## Data flow (with control points)

```mermaid
sequenceDiagram
    autonumber
    participant U as Clinician
    participant W as WAF
    participant A as API Gateway
    participant L as Lambda Orchestrator
    participant R as PHI Redactor
    participant B as Bedrock
    participant S as S3 Audit Store
    participant C as CloudWatch

    U->>W: HTTPS request (OIDC token)
    Note over W: Rate-limit, geo, IP rules
    W->>A: Validated request (mTLS)
    Note over A: Schema validation, throttling
    A->>L: Invoke
    Note over L: AuthZ check (least-privilege role)
    L->>R: Redact PHI from prompt
    R-->>L: Redacted prompt
    L->>B: Inference call
    B-->>L: Model response
    Note over L: Output PHI/PII scan; safety filters
    L->>S: Append immutable audit entry (KMS)
    L->>C: Emit metrics + structured log
    L-->>A: Filtered response
    A-->>W: Response
    W-->>U: Response
```

Every numbered step corresponds to a control evaluated by the scanner.

## Failure modes

- If Bedrock returns an error, the Lambda must fail **closed** — no
  partial response, no fallback to a less-vetted model.
- If the PHI redactor errors, the prompt **must not** reach Bedrock.
- If the audit-store write fails, the response must not be returned to
  the clinician (no inference without an audit record).

These constraints are intentional: a healthcare LLM that "degrades
gracefully" by silently dropping audit records is less defensible than
one that returns an error.
