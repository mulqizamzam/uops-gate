# uops-gate

A DSH bundle that forces native file operations (read, write, edit, apply_patch, glob, grep) through the uops MCP server. Provides security, observability, and governance for tool execution.

## Features

### 1. Core Gate
- Forces file operations through uops MCP server
- Supports `read`, `write`, `edit`, `apply_patch`, `glob`, `grep`
- Auto-loads uops tools on startup

### 2. Shell Guard
- Intercepts `bash` tool calls
- Translates inspection commands (cat, head, tail, grep, ls, find, etc.) to uops equivalents
- Blocks pipelines, builds, git, and package managers (stay in bash)
- Error code: `UOPS_SHELL_REQUIRED`

### 3. Risk Analysis
Static analysis of shell commands before execution (inspired by cmdxray/sh-analysis, vet-run/vet):
- **Risk Levels**: safe, low, medium, high, critical
- **Categories**: file_access, network, process, privilege, data_exfil, destruction, injection, persistence, reconnaissance, crypto, supply_chain
- 50+ regex patterns for dangerous constructs
- 20+ secret detection patterns (AWS keys, GitHub tokens, JWTs, private keys, etc.)
- Configurable threshold (default: medium)
- Error code: `UOPS_SHELL_RISK`

### 4. Path Sandbox
Explicit allow/deny path lists for file operations (inspired by metarhia/sandboxed-fs):
- Explicit deny list checked first
- Allow list restricts to workspaceRoot when non-empty
- Error code: `UOPS_PATH_SANDBOX`

### 5. Audit Logging
Comprehensive JSON Lines audit trail (inspired by provos/ironcurtain, kanson1996/agent-audit-trail):
- Event types: intercept, allow, deny, risk_check, approval_request, approval_granted, authorization_granted, policy_granted, cache_hit, cache_store, dry_run
- Redaction of sensitive content (secrets, tokens, keys)
- Configurable log path
- Error codes included in log entries

### 6. Tamper-Evident Audit Log
Hash-chained audit entries (inspired by kanson1996/agent-audit-trail):
- SHA-256/384/512 chaining (each entry includes prevHash)
- First entry has `prevHash: null`
- Verification detects any modification
- Chain integrity validation tool

### 7. Rate Limiting
Sliding window rate limiter (inspired by express-rate-limit):
- Per-agent, per-tool buckets
- Configurable max requests, window, burst allowance
- Error code: `UOPS_RATE_LIMIT`

### 8. Approval Workflow
Human-in-the-loop approval for high-risk commands:
- Configurable risk levels requiring approval (default: critical, high)
- Timeout with auto-deny
- Approver allow-list
- Error code: `UOPS_APPROVAL_REQUIRED`

### 9. Config Validation
Schema-based validation with live getter support (inspired by node-convict, envguard):
- JSON Schema draft 7
- Validates only explicitly provided fields
- Enum, range, type validation
- Rejects unexpected root properties
- Errors for invalid mode, riskThreshold, rateLimit, hashAlgorithm

### 10. Dry-Run / Simulation Mode
Preview what would happen without executing (inspired by Prompt-0/cli-snip):
- Simulates shell command translation
- Log levels: none, summary, verbose
- Returns `UOPS_DRY_RUN` with simulation details
- Does not mutate state

### 11. Observability
Built-in metrics, run capture, and health checks (inspired by FailproofAI/failproofai, maximhq/bifrost):
- In-memory metrics (counters, histograms)
- Run capture to JSONL file
- Health checks for all components
- All components expose `shutdown()`
- Disabled by default to avoid test timeouts

### 12. Agent Authorization
JWT-based authorization for high-risk commands (inspired by alibaba/open-agent-auth):
- Verifies tokens for critical/high risk commands
- Extracts token from tool arguments or agent session
- Configurable algorithm (RS256, ES256, EdDSA, etc.)
- Trusted issuers list
- Error codes: `UOPS_AUTH_REQUIRED`, `UOPS_AUTH_INVALID`

### 13. Policy Engine Integration
External policy evaluation for complex authorization decisions (inspired by OPA, Cedar, Cerbos):
- **OPA**: HTTP-based Rego policy evaluation
- **Cedar**: Cedar policy language support (planned)
- **Cerbos**: Cerbos PDP (Policy Decision Point) integration with /api/check endpoint
- **Custom**: Generic HTTP endpoint
- Local policy file loading (Rego/Cedar/Cerbos)
- Configurable timeout with fallback action (`allow`/`deny`)
- Runs after agent authorization, before approval workflow
- Error code: `UOPS_POLICY_DENIED`

### 14. SBOM Generation
Software Bill of Materials generation (inspired by anchore/syft):
- Formats: CycloneDX (default), SPDX, JSON
- Syft CLI integration with fallback to package.json parsing
- Configurable output path
- Optional dev dependency inclusion
- Startup scan and periodic scanning

### 15. Prompt Injection Detection
LLM prompt injection detection (inspired by protectai/llm-guard, protectai/rebuff):
- 30+ built-in patterns for instruction override, role manipulation, data exfiltration, jailbreaks
- Shannon entropy detection for encoded payloads
- Special character ratio analysis for delimiter attacks
- Custom regex pattern support
- Configurable threshold (default 0.7)
- Block or log-only modes
- Error code: `UOPS_PROMPT_INJECTION`

### 16. Context Compression
Tool output compression to reduce token usage (inspired by headroomlabs-ai/headroom):
- Algorithms: deduplicate, truncate, summarize, gzip
- Configurable target compression ratio
- Structure preservation option
- Statistics tracking

### 17. Tool Result Cache
LRU caching for tool results to avoid redundant operations (inspired by isaacs/node-lru-cache):
- **LRU Eviction**: Automatic least-recently-used eviction when max size reached
- **TTL Support**: Configurable time-to-live for cache entries
- **Selective Caching**: Only cache specified tools (default: read, glob, grep)
- **Key Generation**: Configurable key strategies (default, args-only, full)
- **Statistics**: Hit rate, miss count, eviction count tracking
- **Error Code**: `UOPS_CACHE_HIT`

### 18. Telemetry & Distributed Tracing
OpenTelemetry integration for distributed tracing of tool calls (inspired by open-telemetry/opentelemetry-js, langfuse/langfuse):
- **OTLP Export**: Export traces via OTLP HTTP to any OpenTelemetry collector
- **Automatic Instrumentation**: Trace all tool calls through the gate
- **W3C Propagation**: tracecontext, baggage, and B3 propagators
- **Configurable Sampling**: Rate-limited trace sampling (0-1)
- **Batch Export**: Configurable batch export intervals
- **Service Identification**: Custom service name for trace identification

### 19. Tool Pipeline Engine
Composable tool execution pipelines with dependency management (inspired by temporalio/temporal, dagster-io/dagster, langchain-ai/langgraph):
- **Declarative Pipelines**: Define multi-step workflows as JSON/YAML
- **Data Passing**: Variable interpolation `${stepName.outputField}` between steps
- **Conditional Execution**: Skip steps based on previous results
- **Parallelism Control**: Configurable max concurrency with semaphore
- **Retry Logic**: Exponential backoff with configurable retryable errors
- **Timeouts**: Per-step and default timeouts
- **Checkpointing**: Save/restore pipeline state for recovery
- **Error Handling**: Continue on error option per step
- **Dynamic Registration**: Register pipelines at runtime

### 20. Agent Memory / Session Persistence
Persistent memory across agent sessions for long-running workflows (inspired by TencentDB-Agent-Memory, OpenHands, Continue):
- **Session Management**: Create, track, and resume agent sessions with metadata
- **Memory Entries**: Store facts, decisions, observations, errors, preferences, procedures
- **Tool Call History**: Automatic recording of tool executions with timing
- **Decision Log**: Track decisions with rationale and context
- **Context Variables**: Session-scoped key-value storage
- **Cross-Session Memory**: Share memories across sessions (configurable)
- **Search & Retrieval**: Full-text search within and across sessions
- **Auto-Save & Persistence**: Periodic disk persistence with optional gzip compression
- **TTL & Cleanup**: Configurable session TTL with automatic expired session cleanup
- **Max Sessions Limit**: Enforce maximum stored sessions with LRU eviction
- **Statistics**: Track total sessions, memories, tool calls, decisions

### 21. Secrets Manager Integration
Secure runtime secret fetching from multiple backends (inspired by Infisical, onecli, HashiCorp Vault):
- **Multi-Backend Support**: Environment variables, local files (JSON/YAML/.env), Infisical, HashiCorp Vault, in-memory
- **Configurable Default Backend**: Set primary backend with per-secret override
- **Caching**: TTL-based caching with configurable expiration
- **Audit Logging**: Track all secret access attempts (success/failure)
- **Approval Workflow**: Require approval for secret access at configurable risk levels
- **Statistics**: Track cache hits/misses, fetches, errors
- **Graceful Fallback**: Falls back to environment variables when backends unavailable
- **Error Handling**: Detailed error messages per backend

### 22. Token Budget & Cost Control
Token budget management and cost control for AI agent operations (inspired by rtk-ai/rtk, Microsoft/TokenEconomizer, TokenWise):
- **Session Budgets**: Configurable per-session and default token budgets
- **Per-Tool Budgets**: Optional token limits per specific tool
- **Cost Tracking**: Real-time cost estimation based on model pricing (input/output tokens)
- **Multi-Level Enforcement**: warn | throttle | block | log modes
- **Threshold Alerts**: Configurable warn (80%) and throttle (90%) thresholds
- **Statistics**: Track total tokens, cost, warnings, throttled, and blocked operations
- **Alerting**: Webhook and email notifications for budget events
- **Currency Support**: Configurable currency for cost reporting

## Configuration

All features are configured via the DSH bundle config (see `cordis.patch.yml`). Key configuration sections:

```yaml
config:
  # Core
  enabled: true
  mode: strict
  tools: [read, write, edit, apply_patch, glob, grep]
  shellGuard: true
  autoLoad: true
  preloadTools: [uops_fs, uops_exec, uops_sh, uops_bash, uops_job, uops_result]
  uopsRoot: /home/administrator/workspace/uops
  workspaceRoot: /home/administrator/workspace

  # Risk Analysis
  riskAnalysis:
    enabled: true
    threshold: medium
    includeInDenial: true

  # Path Sandbox
  pathSandbox:
    enabled: true
    allowedPaths: []
    deniedPaths: []

  # Audit Log
  auditLog:
    enabled: true
    path: /home/administrator/workspace/uops-gate/audit.log
    tamperEvident: false
    hashAlgorithm: sha256

  # Rate Limiting
  rateLimit:
    enabled: true
    maxRequests: 100
    windowMs: 60000
    burstAllowance: 10

  # Approval Workflow
  approval:
    enabled: false
    requireFor: [critical, high]
    timeoutMs: 30000
    approvers: []

  # Dry-Run
  dryRun:
    enabled: false
    logLevel: summary
    simulateShell: true

  # Observability
  observability:
    enabled: false
    metricsEnabled: true
    runCaptureEnabled: false
    runCapturePath: /home/administrator/workspace/uops-gate/runs.jsonl
    healthCheckEnabled: false
    healthCheckIntervalMs: 30000
    retentionMs: 604800000

  # Agent Authorization
  agentAuthorization:
    enabled: false
    requireFor: [critical, high]
    publicKeyPath: /path/to/public.key
    privateKeyPath: /path/to/private.key
    algorithm: RS256
    trustedIssuers: []
    tokenTtlMs: 300000

  # Policy Engine
  policyEngine:
    enabled: false
    type: opa             # opa | cedar | custom | cerbos
    endpoint: http://localhost:8181/v1/data/example/authz
    policyPath: ./policies
    timeoutMs: 5000
    requireFor: [critical, high]
    fallbackAction: deny
    # Cerbos-specific settings (when type: cerbos)
    cerbosEndpoint: http://localhost:3592
    cerbosPolicyPath: ./policies/cerbos
    cerbosSchemaPath: ./policies/cerbos/schema
    cerbosAuxData: {}

  # SBOM Generation
  sbom:
    enabled: false
    format: cyclonedx
    outputPath: ./sbom.json
    includeDevDependencies: false
    scanOnStartup: false
    scanIntervalMs: 3600000

  # Prompt Injection Detection
  promptInjection:
    enabled: false
    threshold: 0.7
    patterns: []
    blockOnDetection: true
    logDetections: true

  # Context Compression
  contextCompression:
    enabled: false
    compressionRatio: 0.5
    algorithms: [deduplicate, truncate]
    maxOutputTokens: 4000
    preserveStructure: true

  # Resilience Patterns
  resilience:
    enabled: false
    circuitBreaker:
      enabled: false
      failureThreshold: 5
      successThreshold: 2
      timeoutMs: 30000
      halfOpenRequests: 3
    retry:
      enabled: false
      maxAttempts: 3
      baseDelayMs: 100
      maxDelayMs: 5000
      backoffMultiplier: 2
      retryableErrors: [ECONNREFUSED, ETIMEDOUT, ENOTFOUND, EAI_AGAIN, timeout, network]
    timeout:
      enabled: false
      defaultMs: 30000
      perTool: {}
    bulkhead:
      enabled: false
      maxConcurrent: 10
      maxQueue: 100
    fallback:
      enabled: false
      defaultValue: null
      onFailure: throw

  # Tool Result Cache
  toolCache:
    enabled: false
    maxSize: 1000
    ttlMs: 60000
    cacheableTools: [read, glob, grep]
    keyGenerator: default

  # Telemetry & Distributed Tracing
  telemetry:
    enabled: false
    serviceName: uops-gate
    endpoint: http://localhost:4318/v1/traces
    headers: {}
    samplingRate: 1.0
    exportIntervalMs: 5000
    propagators: [tracecontext, baggage]

  # Tool Pipeline Engine
  toolPipeline:
    enabled: false
    maxConcurrency: 5
    defaultTimeoutMs: 60000
    pipelines: {}
    checkpointStorage: ./.uops-pipelines
    retryPolicy:
      maxAttempts: 3
      backoffMs: 1000
      retryableErrors: [timeout, network, ECONNREFUSED, ETIMEDOUT]

  # Agent Memory / Session Persistence
  agentMemory:
    enabled: false
    storagePath: ./.uops-agent-memory
    maxSessions: 100
    sessionTtlMs: 604800000
    autoSaveIntervalMs: 5000
    enableCrossSessionMemory: true
    compressionEnabled: true

  # Secrets Manager Integration
  secretsManager:
    enabled: false
    defaultBackend: env
    backends:
      env: {}
      file:
        path: ./.uops-secrets.json
        format: json
      infisical:
        clientId: ""
        clientSecret: ""
        siteUrl: https://app.infisical.com
        projectId: ""
        environment: dev
      vault:
        address: http://localhost:8200
        token: ""
        namespace: ""
        mountPath: secret
      memory:
        secrets: {}
    cacheTtlMs: 60000
    auditAccess: true
    requireApprovalFor: []

  # Token Budget & Cost Control
  tokenBudget:
    enabled: false
    defaultBudget: 100000
    perSessionBudget: 100000
    perToolBudget: {}
    costPerToken: 0.00001
    currency: USD
    enforcement: warn
    warnThreshold: 0.8
    throttleThreshold: 0.9
    modelPricing:
      input: 0.15
      output: 0.60
    alertWebhook: ""
    alertEmail: ""
```

## Error Codes

| Code | Description |
|------|-------------|
| `UOPS_SHELL_REQUIRED` | Shell command must be re-run via uops_exec |
| `UOPS_SHELL_RISK` | Command blocked by risk analysis |
| `UOPS_RATE_LIMIT` | Rate limit exceeded |
| `UOPS_APPROVAL_REQUIRED` | Command requires approval |
| `UOPS_DRY_RUN` | Dry-run simulation result |
| `UOPS_AUTH_REQUIRED` | Agent authorization required |
| `UOPS_AUTH_INVALID` | Invalid or expired agent token |
| `UOPS_POLICY_DENIED` | Policy engine denied the operation |
| `UOPS_PROMPT_INJECTION` | Prompt injection detected in command |
| `UOPS_CIRCUIT_OPEN` | Circuit breaker open, request rejected |
| `UOPS_BULKHEAD_FULL` | Bulkhead queue full, request rejected |
| `UOPS_CACHE_HIT` | Tool result served from cache |

## Inspiration & References

| Feature | Upstream Project | Stars | License |
|---------|------------------|-------|---------|
| Risk Analysis | cmdxray/sh-analysis, vet-run/vet | 1,211 | MIT |
| Secret Detection | trufflesecurity/trufflehog | 12,000+ | AGPL-3.0 |
| Path Sandbox | metarhia/sandboxed-fs | 50 | MIT |
| Audit Logging | provos/ironcurtain | 704 | Apache-2.0 |
| Tamper-Evident Log | kanson1996/agent-audit-trail | 5 | MIT |
| Rate Limiting | express-rate-limit | 3,323 | MIT |
| Config Validation | node-convict, envguard | 2,370 / 4 | BSD-3 / MIT |
| Dry-Run | Prompt-0/cli-snip | - | MIT |
| Observability | FailproofAI/failproofai, maximhq/bifrost | 10,546 / 10,804 | Apache-2.0 / Apache-2.0 |
| Agent Auth | alibaba/open-agent-auth | 96 | Apache-2.0 |
| Policy Engine | open-policy-agent/opa, cedar-policy/cedar, cerbos/cerbos | 12,676 / - / 4,702 | Apache-2.0 / Apache-2.0 / Apache-2.0 |
| SBOM | anchore/syft | 10,167 | Apache-2.0 |
| Prompt Injection | protectai/llm-guard, protectai/rebuff | 3,237 / 1,536 | MIT / Apache-2.0 |
| Context Compression | headroomlabs-ai/headroom | 82,946 | Apache-2.0 |
| Resilience Patterns | connor4312/cockatiel, nodeshift/opossum | 1,851 / 1,696 | MIT / Apache-2.0 |
| Tool Result Cache | isaacs/node-lru-cache | 5,928 | MIT |
| Telemetry & Tracing | open-telemetry/opentelemetry-js, langfuse/langfuse | 3,581 / 39,294 | Apache-2.0 |
| Tool Pipeline | temporalio/temporal, dagster-io/dagster, langchain-ai/langgraph | 25,380 / 16,604 / 47,124 | MIT / Apache-2.0 / MIT |
| Agent Memory | TencentCloud/TencentDB-Agent-Memory, OpenHands, Continue | 31,787 / 96,854 / 36,768 | Apache-2.0 / MIT / MIT |
| Secrets Manager | Infisical, onecli/onecli, HashiCorp Vault | 34,648 / 3,767 / 26,000+ | MIT / MIT / MPL-2.0 |
| Token Budget | rtk-ai/rtk, Microsoft/TokenEconomizer, TokenWise | 92,238 / 9,842 / 2,312 | MIT / MIT / MIT |

## Testing

```bash
# Run uops-gate tests
cd /home/administrator/workspace/uops-gate && node --test

# Run uops core tests
cd /home/administrator/workspace/uops && node --test
```

## Troubleshooting

### Every native tool fails with `cannot get property "config" without inject`

The plugin declares `inject = ['tools']` only. Reading an undeclared Cordis
service (`ctx.config`) from the `tools/pre-execute` hook throws, and that
exception disables the entire native tool surface (MCP tools still work,
because the hook returns early for `mcp__uops__*`).

Rule: read config through `ctx.fiber.effectiveConfig` (a reserved property, not
a service) and wrap optional service reads in `try/catch`. Full root-cause
write-up: [docs/postmortem-0001-config-inject.md](docs/postmortem-0001-config-inject.md).

## License

MIT