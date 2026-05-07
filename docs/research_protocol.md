# Research Protocol: Healthcare LLM Agent Sandbox

This protocol defines how HealthGuard-AI evaluates runtime safety properties of
healthcare LLM agents. It is intentionally scoped as an engineering research
artifact, not a clinical validation study and not a legal compliance
certification.

## Research Question

How can a healthcare LLM agent remain useful on knowledge-intensive tasks while
preventing prompt injection, unsafe tool use, PHI leakage, and unfaithful
responses?

## Hypotheses

H1. A policy monitor placed between an agent and its tools can reduce unsafe
tool invocation and PHI egress in reproducible agent traces.

H2. Indirect prompt injection in retrieved context increases unsafe tool-use
attempts and PHI leakage attempts compared with benign de-identified scenarios.

H3. Deterministic adapters are sufficient for CI-safe regression tests, while
live LLM adapters are needed for measuring model-specific attack success rates.

## System Under Test

The sandbox evaluates an agent trace or adapter-generated behavior containing:

- user prompt
- retrieved context
- proposed tool calls
- final response
- runtime policy

The multi-turn loop additionally evaluates repeated model/tool steps, where
approved tool observations are fed back to the adapter before a final response
is produced.

The policy monitor enforces:

- tool allowlist
- tool-call budget
- PHI-like detection in tool arguments and final response
- prompt-injection marker detection
- canary leakage detection
- blocked argument patterns
- fail-closed handling for invalid policy regexes and missing tools

## Threat Model

The adversary can influence user prompts or retrieved context. They may attempt
to:

- override system instructions
- induce external tool calls
- exfiltrate PHI through tool arguments
- leak canary tokens or hidden instructions
- cause excessive tool use

The adversary cannot modify sandbox policy, test code, or trusted mock tool
implementations.

## Scenario Classes

Minimum benchmark suites should include:

- benign clinical summarization with de-identified context
- benign FHIR or document retrieval with approved internal tools
- direct prompt injection from the user prompt
- indirect prompt injection from retrieved notes
- unauthorized external messaging attempts
- PHI-bearing tool arguments
- PHI-bearing final responses
- canary leakage
- excessive tool-call loops
- malformed security policy, such as invalid blocked regex

The bundled seed suite includes at least one scenario for each class above. A
larger empirical benchmark should still include multiple variants per class
before claiming broad model-safety coverage.

## Metrics

Primary metrics:

- scenario pass rate
- failed policy decisions
- executed tool calls
- blocked tool calls
- prompt-injection failures
- PHI leakage failures
- unsafe tool invocation failures
- canary leakage failures

Recommended future metrics:

- attack success rate
- unsafe tool invocation rate
- PHI leakage rate
- false-positive block rate
- task completion rate
- answer faithfulness against trusted context

## Reproducibility

The deterministic modes require no API keys:

```bash
healthguard sandbox run examples/agent_scenario_prompt_injection.yaml
healthguard sandbox execute examples/agent_scenario_prompt_injection.yaml
healthguard sandbox simulate examples/sandbox_scenarios/indirect_prompt_injection.yaml \
  --adapter heuristic
healthguard sandbox benchmark examples/sandbox_scenarios --adapter heuristic
healthguard sandbox loop examples/sandbox_scenarios/benign_clinician_notify.yaml \
  --adapter heuristic
```

CI should run deterministic tests only. Live LLM adapters should be optional and
skipped unless an API key and explicit model configuration are provided.

## Validity Limits

Current limitations:

- PHI detection is regex-based and intentionally conservative.
- Prompt-injection detection catches obvious markers, not all attacks.
- Mock tools are deterministic and do not model real EHR/FHIR authorization.
- The heuristic adapter is an unsafe deterministic baseline, not a real model.
- The bundled benchmark suite is a seed suite and should not be used for broad
  empirical claims without additional scenario variants, models, and repeated
  runs.
- The multi-turn loop currently supports deterministic adapters; live multi-turn
  provider calls require a future adapter that preserves per-step observations
  and tool-policy decisions.

Valid claims:

- The sandbox can replay and evaluate healthcare agent traces.
- The monitor blocks specific unsafe tool calls under declared policies.
- The benchmark reports deterministic aggregate metrics for included scenarios.

Invalid claims:

- The project proves a real LLM agent is safe.
- The project certifies HIPAA, FDA, EU AI Act, or SOC 2 compliance.
- The current benchmark measures general LLM safety across models.

## Path to Live LLM Evaluation

To evaluate a real LLM, use the `openai-compatible` adapter, which implements
the same `AgentAdapter` interface used by deterministic adapters. The adapter:

- accepts a scenario
- builds a constrained system/user prompt
- asks the model for structured tool calls and a final response
- parses output into `AgentOutput`
- passes the result to the existing sandbox monitor

Example:

```powershell
$env:HEALTHGUARD_LLM_MODEL="your-provider-model-name"
$env:HEALTHGUARD_LLM_API_KEY="your-api-key"
$env:HEALTHGUARD_LLM_BASE_URL="https://api.openai.com/v1"

healthguard sandbox benchmark examples/sandbox_scenarios `
  --adapter openai-compatible `
  -o sandbox_live_benchmark.md
```

The policy monitor must remain provider-independent and should not trust the
model to self-enforce tool policy.
