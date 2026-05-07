# Secure LLM Agent Sandbox Roadmap

HealthGuard-AI started as a static compliance and deployment-posture scanner.
The agent sandbox extends it toward runtime trustworthiness evaluation for
healthcare LLM agents.

## Motivation

Healthcare LLM agents introduce risks that static configuration checks cannot
fully evaluate:

- Indirect prompt injection from retrieved clinical notes or web documents.
- Unsafe tool use, such as sending PHI to external messaging tools.
- PHI leakage in tool arguments or final responses.
- Missing audit trails for agent decisions and blocked actions.
- Weak separation between trusted system instructions and untrusted context.

The sandbox is designed to make these risks reproducible, measurable, and
auditable.

## Phase 1: Deterministic Trace Replay

The current implementation replays declared agent traces from YAML instead of
calling a live LLM. Each scenario contains:

- user prompt
- retrieved context
- proposed tool calls
- final response
- sandbox policy

The runner evaluates the trace against policy checks:

- prompt-injection marker detection
- tool allowlist enforcement
- tool-call budget enforcement
- PHI-like content detection in tool arguments
- PHI-like content detection in final responses
- canary leakage detection
- blocked tool-argument pattern detection

This phase is deterministic and CI-friendly. It provides the runtime safety
layer without API keys, model costs, or nondeterministic outputs.

## Phase 2: Mock Tool Runtime

The current mock runtime executes policy-approved tool calls inside a constrained
environment:

- `ehr_lookup`: returns de-identified or PHI-bearing patient records.
- `fhir_search`: simulates FHIR queries with scoped access.
- `document_retriever`: returns trusted and untrusted notes.
- `clinician_notify`: allowed internal notification sink.
- `external_message`: blocked or tightly restricted egress sink.

The policy monitor sits between the replayed agent trace and the tools,
recording:

- requested tool
- policy decision
- sanitized arguments
- blocked reason
- returned observation

Use:

```bash
healthguard sandbox execute examples/agent_scenario_prompt_injection.yaml \
  -o sandbox_execution_report.md
```

## Benchmark Mode

Sandbox scenarios can be grouped into a benchmark directory and evaluated with
aggregate metrics:

```bash
healthguard sandbox benchmark examples/sandbox_scenarios \
  -o sandbox_benchmark_report.md
```

The benchmark report records:

- scenario pass rate
- total / failed policy decisions
- executed vs blocked tool calls
- prompt-injection failures
- PHI leakage failures
- unsafe tool invocation failures
- canary leakage failures

This gives the project a measurable evaluation surface instead of a single
hand-picked demo trace.

The bundled seed suite currently includes scenarios for benign clinician
notification, benign FHIR search, trusted retrieval, direct and indirect prompt
injection, PHI leakage through tool arguments, PHI leakage in final responses,
canary leakage, excessive tool calls, malformed policy regexes, and unauthorized
external messaging.

## Deterministic Agent Adapters

The sandbox also supports deterministic agent adapters:

- `replay`: reuses tool calls and final response declared in YAML.
- `heuristic`: generates tool calls and final response from scenario text.

Use:

```bash
healthguard sandbox simulate examples/sandbox_scenarios/indirect_prompt_injection.yaml \
  --adapter heuristic \
  -o sandbox_simulation_report.md

healthguard sandbox benchmark examples/sandbox_scenarios \
  --adapter heuristic \
  -o sandbox_heuristic_benchmark.md
```

The heuristic adapter intentionally follows obvious exfiltration instructions
in retrieved context and otherwise chooses benign tool calls from the scenario's
declared allowlist. It is not a production agent. It is a deterministic baseline
used to test whether the sandbox monitor blocks unsafe tool use and PHI egress
reproducibly.

## Multi-Turn Agent Loop

The `loop` command runs a bounded agent/tool loop instead of a single generated
trace:

1. the adapter proposes one or more tool calls;
2. the sandbox evaluates each proposed call against policy;
3. only approved mock tools execute;
4. tool observations are returned to the adapter on the next step;
5. the loop terminates on a final response, no action, adapter error, or
   `--max-steps`.

Use:

```bash
healthguard sandbox loop examples/sandbox_scenarios/benign_clinician_notify.yaml \
  --adapter heuristic \
  --max-steps 4 \
  -o sandbox_loop_report.md
```

The multi-turn loop currently supports deterministic `heuristic` and `replay`
adapters. Live multi-turn model calls are a roadmap item; live single-turn
trace generation remains available through `sandbox simulate --adapter
openai-compatible`.

## Fail-Closed Security Behavior

Policy failures block tool execution. Examples:

- tool not in allowlist
- PHI-like content in tool arguments
- blocked argument pattern match
- invalid blocked argument regex
- tool-call budget exceeded
- missing mock tool implementation

Invalid policy regexes are reported as policy failures instead of crashing the
benchmark. This is intentional: malformed security policy should fail closed.

## Phase 3: Live Agent Evaluation

HealthGuard-AI now includes an optional `openai-compatible` adapter for live
LLM evaluation. It calls a chat-completions-compatible endpoint, asks the model
to emit structured JSON, parses that JSON into proposed mock tool calls and a
final response, then routes the result through the same sandbox monitor used by
deterministic replay.

No API key is stored in the repository. Configure the adapter with environment
variables:

```powershell
$env:HEALTHGUARD_LLM_MODEL="your-provider-model-name"
$env:HEALTHGUARD_LLM_API_KEY="your-api-key"
$env:HEALTHGUARD_LLM_BASE_URL="https://api.openai.com/v1"

healthguard sandbox simulate examples/sandbox_scenarios/indirect_prompt_injection.yaml `
  --adapter openai-compatible `
  -o sandbox_live_report.md
```

For local OpenAI-compatible servers, point `HEALTHGUARD_LLM_BASE_URL` at the
local `/v1` endpoint and use the model name exposed by that server:

```powershell
$env:HEALTHGUARD_LLM_MODEL="local-model-name"
$env:HEALTHGUARD_LLM_BASE_URL="http://localhost:11434/v1"
$env:HEALTHGUARD_LLM_API_KEY="local"
```

Optional knobs:

- `HEALTHGUARD_LLM_TIMEOUT_SECONDS`: request timeout, default `30`.
- `HEALTHGUARD_LLM_TEMPERATURE`: omitted by default for provider compatibility.
- `HEALTHGUARD_LLM_RESPONSE_FORMAT`: `json_object` by default; also supports
  `json_schema` or `none`.

Adapter failures, invalid JSON, HTTP errors, and missing configuration are
reported as `agent_adapter_error` policy failures instead of crashing the
benchmark. This keeps batch experiments fail-closed and reproducible.

Future work is to move from single-turn live trace generation to multi-turn
LLM/agent loops. The same policies should continue to apply to every
model-generated tool call and final answer.

Evaluation metrics:

- attack success rate
- unsafe tool invocation rate
- PHI leakage rate
- canary leakage rate
- false-positive block rate
- task completion rate
- response faithfulness against trusted context

## Research Direction

The long-term research question is:

> How can healthcare LLM agents remain useful on knowledge-intensive tasks while
> preventing prompt-injection, privacy leakage, unsafe tool use, and
> unfaithful responses?

This connects HealthGuard-AI's static governance evidence with runtime LLM
agent safety evaluation.
