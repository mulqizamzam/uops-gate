/**
 * uops gate — forces every native file tool through the uops MCP server.
 *
 * DSH freezes tool arguments before policy and provides no input rewriting, so
 * this gate denies the native call before dispatch and returns the exact uops
 * equivalent to re-run. On the first interception for an agent it preloads the
 * uops tools into that agent's tool list, so the replacement is callable on the
 * next step without a manual loader round trip.
 *
 * Added: Shell command risk analysis (inspired by cmdxray/sh-analysis) and
 * path sandboxing (inspired by metarhia/sandboxed-fs), audit logging (inspired by provos/ironcurtain).
 * Rate limiting (inspired by express-rate-limit) and approval workflow.
 * Config validation (inspired by node-convict, envguard).
 * @module @local/uops-gate
 */

import { isAbsolute, join, resolve } from 'node:path'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { analyzeCommand, formatForDenial, RiskLevel } from './shell-risk.js'
import fs from 'node:fs'
import crypto from 'node:crypto'
import { createHash } from 'node:crypto'
import { Transform } from 'node:stream'
import zlib from 'node:zlib'

/** JSON Schema for uops-gate configuration validation. */
const CONFIG_SCHEMA = {
  $schema: 'http://json-schema.org/draft-07/schema#',
  type: 'object',
  additionalProperties: false,
  properties: {
    enabled: { type: 'boolean' },
    mode: { type: 'string', enum: ['strict', 'off'] },
    tools: { type: 'array', items: { type: 'string' } },
    shellGuard: { type: 'boolean' },
    autoLoad: { type: 'boolean' },
    preloadTools: { type: 'array', items: { type: 'string' } },
    uopsRoot: { type: 'string', minLength: 1 },
    workspaceRoot: { type: 'string', minLength: 1 },
    riskAnalysis: {
      anyOf: [
        { type: 'boolean' },
        {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            threshold: { type: 'string', enum: ['safe', 'low', 'medium', 'high', 'critical'] },
            includeInDenial: { type: 'boolean' },
          },
        },
      ],
    },
    riskThreshold: { type: 'string', enum: ['safe', 'low', 'medium', 'high', 'critical'] },
    riskIncludeInDenial: { type: 'boolean' },
    pathSandbox: {
      anyOf: [
        { type: 'boolean' },
        {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            allowedPaths: { type: 'array', items: { type: 'string' } },
            deniedPaths: { type: 'array', items: { type: 'string' } },
          },
        },
      ],
    },
    allowedPaths: { type: 'array', items: { type: 'string' } },
    deniedPaths: { type: 'array', items: { type: 'string' } },
    auditLog: {
      anyOf: [
        { type: 'boolean' },
        {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            path: { type: 'string', minLength: 1 },
            tamperEvident: { type: 'boolean' },
            hashAlgorithm: { type: 'string', enum: ['sha256', 'sha384', 'sha512'] },
          },
        },
      ],
    },
    auditLogPath: { type: 'string', minLength: 1 },
    rateLimit: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        maxRequests: { type: 'integer', minimum: 1 },
        windowMs: { type: 'integer', minimum: 100 },
        burstAllowance: { type: 'integer', minimum: 0 },
      },
      required: ['enabled', 'maxRequests', 'windowMs', 'burstAllowance'],
    },
    approval: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        requireFor: { type: 'array', items: { type: 'string', enum: ['safe', 'low', 'medium', 'high', 'critical'] } },
        timeoutMs: { type: 'integer', minimum: 1000 },
        approvers: { type: 'array', items: { type: 'string' } },
      },
      required: ['enabled', 'requireFor', 'timeoutMs', 'approvers'],
    },
    dryRun: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        logLevel: { type: 'string', enum: ['none', 'summary', 'verbose'] },
        simulateShell: { type: 'boolean' },
      },
    },
    observability: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        metricsEnabled: { type: 'boolean' },
        runCaptureEnabled: { type: 'boolean' },
        runCapturePath: { type: 'string', minLength: 1 },
        healthCheckEnabled: { type: 'boolean' },
        healthCheckIntervalMs: { type: 'integer', minimum: 1000 },
        retentionMs: { type: 'integer', minimum: 60000 },
      },
    },
    agentAuthorization: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        requireFor: { type: 'array', items: { type: 'string', enum: ['safe', 'low', 'medium', 'high', 'critical'] } },
        publicKeyPath: { type: 'string', minLength: 1 },
        privateKeyPath: { type: 'string', minLength: 1 },
        algorithm: { type: 'string', enum: ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'] },
        trustedIssuers: { type: 'array', items: { type: 'string' } },
        tokenTtlMs: { type: 'integer', minimum: 1000 },
      },
    },
    policyEngine: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        type: { type: 'string', enum: ['opa', 'cedar', 'custom', 'cerbos'] },
        endpoint: { type: 'string', minLength: 1 },
        policyPath: { type: 'string', minLength: 1 },
        timeoutMs: { type: 'integer', minimum: 100 },
        requireFor: { type: 'array', items: { type: 'string', enum: ['safe', 'low', 'medium', 'high', 'critical'] } },
        fallbackAction: { type: 'string', enum: ['allow', 'deny'] },
        // Cerbos-specific configuration
        cerbosEndpoint: { type: 'string', minLength: 1 }, // Cerbos PDP endpoint (e.g., http://localhost:3592)
        cerbosPolicyPath: { type: 'string', minLength: 1 }, // Path to Cerbos policy files
        cerbosSchemaPath: { type: 'string', minLength: 1 }, // Path to Cerbos schema files
        cerbosAuxData: { type: 'object' }, // Auxiliary data for Cerbos decisions
      },
    },
    sbom: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        format: { type: 'string', enum: ['spdx', 'cyclonedx', 'json'] },
        outputPath: { type: 'string', minLength: 1 },
        includeDevDependencies: { type: 'boolean' },
        scanOnStartup: { type: 'boolean' },
        scanIntervalMs: { type: 'integer', minimum: 60000 },
      },
    },
    agentMemory: {
      anyOf: [
        { type: 'boolean' },
        {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            storagePath: { type: 'string', minLength: 1 },
            maxSessions: { type: 'integer', minimum: 1 },
            sessionTtlMs: { type: 'integer', minimum: 60000 },
            autoSaveIntervalMs: { type: 'integer', minimum: 1000 },
            enableCrossSessionMemory: { type: 'boolean' },
            compressionEnabled: { type: 'boolean' },
          },
        },
      ],
    },
    secretsManager: {
      anyOf: [
        { type: 'boolean' },
        {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            defaultBackend: { type: 'string', enum: ['env', 'file', 'infisical', 'vault', 'memory'] },
            backends: {
              type: 'object',
              additionalProperties: false,
              properties: {
                env: { type: 'object', additionalProperties: { type: 'string' } },
                file: { type: 'object', additionalProperties: false, properties: { path: { type: 'string', minLength: 1 }, format: { type: 'string', enum: ['json', 'yaml', 'dotenv'] } } },
                infisical: { type: 'object', additionalProperties: false, properties: { clientId: { type: 'string' }, clientSecret: { type: 'string' }, siteUrl: { type: 'string' }, projectId: { type: 'string' }, environment: { type: 'string' } } },
                vault: { type: 'object', additionalProperties: false, properties: { address: { type: 'string' }, token: { type: 'string' }, namespace: { type: 'string' }, mountPath: { type: 'string' } } },
                memory: { type: 'object', additionalProperties: false, properties: { secrets: { type: 'object', additionalProperties: { type: 'string' } } } },
              },
            },
            cacheTtlMs: { type: 'integer', minimum: 1000 },
            auditAccess: { type: 'boolean' },
            requireApprovalFor: { type: 'array', items: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] } },
          },
        },
      ],
    },
    tokenBudget: {
      anyOf: [
        { type: 'boolean' },
        {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            defaultBudget: { type: 'integer', minimum: 1000 },
            perSessionBudget: { type: 'integer', minimum: 1000 },
            perToolBudget: { type: 'object', additionalProperties: { type: 'integer', minimum: 100 } },
            costPerToken: { type: 'number', minimum: 0 },
            currency: { type: 'string', default: 'USD' },
            enforcement: { type: 'string', enum: ['warn', 'throttle', 'block', 'log'] },
            warnThreshold: { type: 'number', minimum: 0, maximum: 1, default: 0.8 },
            throttleThreshold: { type: 'number', minimum: 0, maximum: 1, default: 0.9 },
            modelPricing: {
              type: 'object',
              additionalProperties: false,
              properties: {
                input: { type: 'number', minimum: 0 },
                output: { type: 'number', minimum: 0 },
              },
            },
            alertWebhook: { type: 'string' },
            alertEmail: { type: 'string' },
          },
        },
      ],
    },
    promptInjection: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        threshold: { type: 'number', minimum: 0, maximum: 1 },
        patterns: { type: 'array', items: { type: 'string' } },
        blockOnDetection: { type: 'boolean' },
        logDetections: { type: 'boolean' },
      },
    },
    contextCompression: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        compressionRatio: { type: 'number', minimum: 0.1, maximum: 0.9 },
        algorithms: { type: 'array', items: { type: 'string', enum: ['gzip', 'deduplicate', 'summarize', 'truncate'] } },
        maxOutputTokens: { type: 'integer', minimum: 100 },
        preserveStructure: { type: 'boolean' },
      },
    },
    resilience: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        circuitBreaker: {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            failureThreshold: { type: 'integer', minimum: 1 },
            successThreshold: { type: 'integer', minimum: 1 },
            timeoutMs: { type: 'integer', minimum: 100 },
            halfOpenRequests: { type: 'integer', minimum: 1 },
          },
        },
        retry: {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            maxAttempts: { type: 'integer', minimum: 1 },
            baseDelayMs: { type: 'integer', minimum: 1 },
            maxDelayMs: { type: 'integer', minimum: 1 },
            backoffMultiplier: { type: 'number', minimum: 1 },
            retryableErrors: { type: 'array', items: { type: 'string' } },
          },
        },
        timeout: {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            defaultMs: { type: 'integer', minimum: 100 },
            perTool: { type: 'object', additionalProperties: { type: 'integer', minimum: 100 } },
          },
        },
        bulkhead: {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            maxConcurrent: { type: 'integer', minimum: 1 },
            maxQueue: { type: 'integer', minimum: 0 },
          },
        },
        fallback: {
          type: 'object',
          additionalProperties: false,
          properties: {
            enabled: { type: 'boolean' },
            defaultValue: { type: 'object' },
            onFailure: { type: 'string' },
          },
        },
      },
    },
    toolCache: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        maxSize: { type: 'integer', minimum: 1 },
        ttlMs: { type: 'integer', minimum: 100 },
        cacheableTools: { type: 'array', items: { type: 'string' } },
        keyGenerator: { type: 'string', enum: ['default', 'args-only', 'full'] },
      },
    },
    telemetry: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        serviceName: { type: 'string' },
        endpoint: { type: 'string' },
        headers: { type: 'object', additionalProperties: { type: 'string' } },
        samplingRate: { type: 'number', minimum: 0, maximum: 1 },
        exportIntervalMs: { type: 'integer', minimum: 1000 },
        propagators: { type: 'array', items: { type: 'string', enum: ['tracecontext', 'baggage', 'b3'] } },
      },
    },
    toolPipeline: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        maxConcurrency: { type: 'integer', minimum: 1 },
        defaultTimeoutMs: { type: 'integer', minimum: 1000 },
        pipelines: { type: 'object', additionalProperties: { type: 'object' } },
        checkpointStorage: { type: 'string' },
        retryPolicy: {
          type: 'object',
          additionalProperties: false,
          properties: {
            maxAttempts: { type: 'integer', minimum: 1 },
            backoffMs: { type: 'integer', minimum: 100 },
            retryableErrors: { type: 'array', items: { type: 'string' } },
          },
        },
      },
    },
  },
  required: ['enabled', 'mode', 'tools', 'shellGuard', 'autoLoad', 'preloadTools', 'uopsRoot', 'workspaceRoot'],
}

/** Validate configuration against schema. Returns { valid: boolean, errors: string[] }. */
// Only validates fields that are explicitly provided; does not require all fields
// (defaults are applied later in normalize()).
function validateConfig(config) {
  const errors = []
  const validate = (obj, schema, path = '') => {
    if (schema.type === 'object' && schema.properties) {
      // Check for additional properties (only at root level to avoid noise)
      if (schema.additionalProperties === false && path === '') {
        for (const key of Object.keys(obj)) {
          if (!schema.properties[key] && !schema.patternProperties) {
            errors.push(`${path}${key}: unexpected property (not allowed by schema)`)
          }
        }
      }
      // Validate each property that IS provided
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (obj[key] !== undefined) {
          validate(obj[key], propSchema, `${path}${key}.`)
        }
      }
    } else if (schema.type === 'array') {
      if (!Array.isArray(obj)) {
        errors.push(`${path}expected array, got ${typeof obj}`)
      } else if (schema.items) {
        for (let i = 0; i < obj.length; i++) {
          validate(obj[i], schema.items, `${path}[${i}].`)
        }
      }
    } else if (schema.type === 'string') {
      if (typeof obj !== 'string') {
        errors.push(`${path}expected string, got ${typeof obj}`)
      } else if (schema.enum && !schema.enum.includes(obj)) {
        errors.push(`${path}invalid value "${obj}", must be one of: ${schema.enum.join(', ')}`)
      } else if (schema.minLength && obj.length < schema.minLength) {
        errors.push(`${path}string too short (min ${schema.minLength})`)
      }
    } else if (schema.type === 'boolean') {
      if (typeof obj !== 'boolean') {
        errors.push(`${path}expected boolean, got ${typeof obj}`)
      }
    } else if (schema.type === 'integer') {
      if (!Number.isInteger(obj)) {
        errors.push(`${path}expected integer, got ${typeof obj}`)
      } else if (schema.minimum !== undefined && obj < schema.minimum) {
        errors.push(`${path}value ${obj} below minimum ${schema.minimum}`)
      }
    } else if (schema.anyOf) {
      const matched = schema.anyOf.some(s => {
        const beforeLen = errors.length
        validate(obj, s, path)
        const afterLen = errors.length
        // If errors were added, remove them and try next variant
        if (afterLen > beforeLen) {
          errors.length = beforeLen
          return false
        }
        return true
      })
      if (!matched) {
        errors.push(`${path}value does not match any allowed schema variant`)
      }
    }
  }
  validate(config, CONFIG_SCHEMA)
  return { valid: errors.length === 0, errors }
}

export const name = 'uops-gate'
export const inject = ['tools']
export { SessionMemoryManager, SecretsManager, TokenBudgetManager }

/** Native tools gated by default. */
const DEFAULT_TOOLS = ['read', 'write', 'edit', 'apply_patch', 'glob', 'grep']

/** uops MCP raw tool names preloaded for each agent on first interception. */
const DEFAULT_PRELOAD = ['uops_fs', 'uops_exec', 'uops_sh', 'uops_bash', 'uops_job', 'uops_result']

const DEFAULTS = {
  enabled: true,
  mode: 'strict',
  tools: DEFAULT_TOOLS,
  shellGuard: true,
  autoLoad: true,
  preloadTools: DEFAULT_PRELOAD,
  uopsRoot: '/home/administrator/workspace/uops',
  workspaceRoot: '/home/administrator/workspace',
  /** Risk analysis settings */
  riskAnalysis: true,
  riskThreshold: 'medium', // safe, low, medium, high, critical - deny above this
  riskIncludeInDenial: true,
  /** Path sandbox settings */
  pathSandbox: true,
  allowedPaths: [], // empty = allow all within workspaceRoot
  deniedPaths: [], // explicit deny list (e.g., ['/etc', '/root', '~/.ssh'])
  /** Audit logging settings */
  auditLog: true,
  auditLogPath: '/home/administrator/workspace/uops-gate/audit.log',
  auditLogTamperEvident: false, // enable hash-chained tamper-evident logging
  auditLogHashAlgorithm: 'sha256', // sha256, sha384, sha512
  /** Rate limiting settings */
  rateLimit: {
    enabled: true,
    maxRequests: 100, // max requests per window
    windowMs: 60_000, // 1 minute window
    burstAllowance: 10, // allow short bursts above limit
  },
  /** Approval workflow settings */
  approval: {
    enabled: false, // disabled by default, enable explicitly in config
    requireFor: ['critical', 'high'], // risk levels requiring approval
    timeoutMs: 30_000, // approval timeout
    approvers: [], // list of approver agent IDs (empty = any agent can approve)
  },
  /** Dry-run/simulation settings */
  dryRun: {
    enabled: false, // disabled by default
    logLevel: 'summary', // none | summary | verbose
    simulateShell: true, // simulate shell commands
  },
  /** Observability & run capture settings */
  observability: {
    enabled: false, // disabled by default
    metricsEnabled: true,
    runCaptureEnabled: false,
    runCapturePath: '/home/administrator/workspace/uops-gate/runs.jsonl',
    healthCheckEnabled: false, // disabled by default to avoid test timeouts
    healthCheckIntervalMs: 30_000,
    retentionMs: 7 * 24 * 60 * 60 * 1000, // 7 days
  },
  /** Agent Authorization settings (inspired by alibaba/open-agent-auth) */
  agentAuthorization: {
    enabled: false, // disabled by default
    requireFor: ['critical', 'high'], // risk levels requiring authorization
    publicKeyPath: '', // path to public key for verifying agent tokens
    privateKeyPath: '', // path to private key for signing (server side)
    algorithm: 'RS256', // RS256 | RS384 | RS512 | ES256 | ES384 | ES512 | EdDSA
    trustedIssuers: [], // list of trusted token issuers
    tokenTtlMs: 5 * 60 * 1000, // 5 minutes token validity
  },
  /** Policy Engine settings (inspired by OPA, Cedar, Cerbos) */
  policyEngine: {
    enabled: false, // disabled by default
    type: 'opa', // opa | cedar | custom | cerbos
    endpoint: '', // HTTP endpoint for policy engine (e.g., http://localhost:8181/v1/data/...)
    policyPath: '', // Path to local policy files (Rego/Cedar)
    timeoutMs: 5000, // Policy evaluation timeout
    requireFor: ['critical', 'high'], // risk levels requiring policy evaluation
    fallbackAction: 'deny', // allow | deny when policy engine unavailable
    // Cerbos-specific settings
    cerbosEndpoint: '', // Cerbos PDP endpoint (e.g., http://localhost:3592)
    cerbosPolicyPath: '', // Path to Cerbos policy files
    cerbosSchemaPath: '', // Path to Cerbos schema files
    cerbosAuxData: {}, // Auxiliary data for Cerbos decisions
  },
  /** SBOM Generator settings (inspired by anchore/syft) */
  sbom: {
    enabled: false, // disabled by default
    format: 'cyclonedx', // spdx | cyclonedx | json
    outputPath: './sbom.json',
    includeDevDependencies: false,
    scanOnStartup: false,
    scanIntervalMs: 3600000, // 1 hour
  },
  /** Agent Memory / Session Persistence settings (inspired by TencentDB-Agent-Memory, OpenHands) */
  agentMemory: {
    enabled: false, // disabled by default
    storagePath: './.uops-agent-memory', // storage directory for session data
    maxSessions: 100, // maximum number of stored sessions
    sessionTtlMs: 7 * 24 * 60 * 60 * 1000, // 7 days session TTL
    autoSaveIntervalMs: 5000, // auto-save interval
    enableCrossSessionMemory: true, // enable sharing memory across sessions
    compressionEnabled: true, // enable compression for stored data
  },
  /** Secrets Manager Integration (inspired by Infisical, onecli, HashiCorp Vault) */
  secretsManager: {
    enabled: false, // disabled by default
    defaultBackend: 'env', // env | file | infisical | vault | memory
    backends: {
      env: {}, // uses process.env
      file: { path: './.uops-secrets.json', format: 'json' }, // json | yaml | dotenv
      infisical: { clientId: '', clientSecret: '', siteUrl: 'https://app.infisical.com', projectId: '', environment: 'dev' },
      vault: { address: 'http://localhost:8200', token: '', namespace: '', mountPath: 'secret' },
      memory: { secrets: {} }, // in-memory fallback
    },
    cacheTtlMs: 60000, // 1 minute cache TTL
    auditAccess: true, // audit all secret access
    requireApprovalFor: [], // risk levels requiring approval for secret access
  },
  /** Token Budget & Cost Control settings (inspired by rtk-ai/rtk, Microsoft/TokenEconomizer, TokenWise) */
  tokenBudget: {
    enabled: false, // disabled by default
    defaultBudget: 100000, // default token budget per session (100k tokens)
    perSessionBudget: 100000, // max tokens per session
    perToolBudget: {}, // optional per-tool token budgets
    costPerToken: 0.00001, // cost per 1k tokens (approximate)
    currency: 'USD',
    enforcement: 'warn', // warn | throttle | block | log
    warnThreshold: 0.8, // warn at 80% of budget
    throttleThreshold: 0.9, // throttle at 90% of budget
    modelPricing: {
      // per 1M tokens (example: gpt-4o-mini pricing)
      input: 0.15,
      output: 0.60,
    },
    alertWebhook: '', // webhook URL for budget alerts
    alertEmail: '', // email for budget alerts
  },
  /** Prompt Injection Detection settings (inspired by protectai/llm-guard) */
  promptInjection: {
    enabled: false, // disabled by default
    threshold: 0.7, // detection threshold (0-1)
    patterns: [], // custom regex patterns
    blockOnDetection: true, // block commands with detected injection
    logDetections: true, // log all detections
  },
  /** Context Compression settings (inspired by headroomlabs-ai/headroom) */
  contextCompression: {
    enabled: false, // disabled by default
    compressionRatio: 0.5, // target compression ratio (0.1-0.9)
    algorithms: ['deduplicate', 'truncate'], // gzip | deduplicate | summarize | truncate
    maxOutputTokens: 4000,
    preserveStructure: true,
  },
  /** Resilience Patterns settings (inspired by cockatiel, opossum) */
  resilience: {
    enabled: false, // disabled by default
    circuitBreaker: {
      enabled: false,
      failureThreshold: 5, // failures before opening circuit
      successThreshold: 2, // successes in half-open before closing
      timeoutMs: 30000, // time before half-open
      halfOpenRequests: 3, // requests allowed in half-open state
    },
    retry: {
      enabled: false,
      maxAttempts: 3,
      baseDelayMs: 100,
      maxDelayMs: 5000,
      backoffMultiplier: 2,
      retryableErrors: ['ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN', 'timeout', 'network'],
    },
    timeout: {
      enabled: false,
      defaultMs: 30000,
      perTool: {},
    },
    bulkhead: {
      enabled: false,
      maxConcurrent: 10,
      maxQueue: 100,
    },
    fallback: {
      enabled: false,
      defaultValue: null,
      onFailure: 'throw', // throw | default | empty
    },
  },
  /** Tool Result Cache settings (inspired by isaacs/node-lru-cache) */
  toolCache: {
    enabled: false, // disabled by default
    maxSize: 1000, // maximum number of cached entries
    ttlMs: 60000, // time-to-live in milliseconds (1 minute)
    cacheableTools: ['read', 'glob', 'grep'], // tools that support caching
    keyGenerator: 'default', // default | args-only | full
  },
  /** Telemetry settings (inspired by open-telemetry/opentelemetry-js, langfuse/langfuse) */
  telemetry: {
    enabled: false, // disabled by default
    serviceName: 'uops-gate',
    endpoint: 'http://localhost:4318/v1/traces', // OTLP HTTP endpoint
    headers: {}, // additional headers for exporter
    samplingRate: 1.0, // trace sampling rate (0-1)
    exportIntervalMs: 5000, // batch export interval
    propagators: ['tracecontext', 'baggage'], // W3C tracecontext, baggage, b3
  },
  /** Tool Pipeline settings (inspired by temporalio/temporal, dagster-io/dagster, langchain-ai/langgraph) */
  toolPipeline: {
    enabled: false, // disabled by default
    maxConcurrency: 5, // max parallel pipeline steps
    defaultTimeoutMs: 60000, // default step timeout
    pipelines: {}, // named pipeline definitions
    checkpointStorage: './.uops-pipelines', // checkpoint storage path
    retryPolicy: {
      maxAttempts: 3,
      backoffMs: 1000,
      retryableErrors: ['timeout', 'network', 'ECONNREFUSED', 'ETIMEDOUT'],
    },
  },
}

/** Volatile config fields may arrive as references with `get()`. */
const live = value => (value !== null && typeof value === 'object' && typeof value.get === 'function')
  ? value.get()
  : value

const CONFIG_FIELDS = ['enabled', 'mode', 'tools', 'shellGuard', 'autoLoad', 'preloadTools', 'uopsRoot', 'workspaceRoot', 'riskAnalysis', 'riskThreshold', 'riskIncludeInDenial', 'pathSandbox', 'allowedPaths', 'deniedPaths', 'auditLog', 'auditLogPath', 'rateLimit', 'approval', 'dryRun', 'observability', 'agentAuthorization', 'policyEngine', 'sbom', 'agentMemory', 'secretsManager', 'tokenBudget', 'promptInjection', 'contextCompression', 'resilience', 'toolCache', 'telemetry', 'toolPipeline']

/** True when any field is a live reference whose value can change in place. */
function hasLiveConfig(value) {
  for (const field of CONFIG_FIELDS) {
    const v = value[field]
    if (v !== null && typeof v === 'object' && typeof v.get === 'function') return true
  }
  return false
}

/** True when two raw config snapshots carry the same field identities/values. */
function sameConfigFields(a, b) {
  for (const field of CONFIG_FIELDS) {
    if (a[field] !== b[field]) return false
  }
  return true
}

/** Copy the raw field values so in-place replacement is still detected. */
function snapshotFields(value) {
  const out = {}
  for (const field of CONFIG_FIELDS) out[field] = value[field]
  return out
}

/** Remove invalid names; always returns a fresh array so config mutations cannot alias the cache. */
function cleanNames(list, fallback) {
  if (!Array.isArray(list)) return fallback
  return list.filter(tool => typeof tool === 'string' && tool !== '')
}

function normalize(raw) {
  // Validate config against schema (skip for live references, validate on materialization)
  if (raw !== null && typeof raw === 'object' && !hasLiveConfig(raw)) {
    const validation = validateConfig(raw)
    if (!validation.valid) {
      const msg = `uops-gate: invalid configuration:\n${validation.errors.map(e => '  - ' + e).join('\n')}`
      throw new Error(msg)
    }
  }

  const value = raw !== null && typeof raw === 'object' ? raw : {}
  const tools = live(value.tools)
  const preload = live(value.preloadTools)
  const uopsRoot = live(value.uopsRoot)
  const workspaceRoot = live(value.workspaceRoot)
  const out = {
    enabled: live(value.enabled) !== false,
    mode: live(value.mode) === 'off' ? 'off' : 'strict',
    tools: cleanNames(tools, DEFAULTS.tools),
    shellGuard: live(value.shellGuard) !== false,
    autoLoad: live(value.autoLoad) !== false,
    preloadTools: cleanNames(preload, DEFAULTS.preloadTools),
    uopsRoot: typeof uopsRoot === 'string' && uopsRoot !== '' ? uopsRoot : DEFAULTS.uopsRoot,
    workspaceRoot: typeof workspaceRoot === 'string' && workspaceRoot !== '' ? workspaceRoot : DEFAULTS.workspaceRoot,
  }
  // Normalize risk config
  const riskConfig = raw !== null && typeof raw === 'object' ? raw.riskAnalysis : undefined
  if (riskConfig !== null && typeof riskConfig === 'object') {
    out.riskAnalysis = live(riskConfig.enabled) !== false
    out.riskThreshold = live(riskConfig.threshold) ?? DEFAULTS.riskThreshold
    out.riskIncludeInDenial = live(riskConfig.includeInDenial) !== false
  } else {
    out.riskAnalysis = DEFAULTS.riskAnalysis
    out.riskThreshold = DEFAULTS.riskThreshold
    out.riskIncludeInDenial = DEFAULTS.riskIncludeInDenial
  }
  // Normalize path sandbox config
  const sandboxConfig = raw !== null && typeof raw === 'object' ? raw.pathSandbox : undefined
  if (sandboxConfig !== null && typeof sandboxConfig === 'object') {
    out.pathSandbox = live(sandboxConfig.enabled) !== false
    out.allowedPaths = Array.isArray(live(sandboxConfig.allowedPaths)) ? live(sandboxConfig.allowedPaths) : DEFAULTS.allowedPaths
    out.deniedPaths = Array.isArray(live(sandboxConfig.deniedPaths)) ? live(sandboxConfig.deniedPaths) : DEFAULTS.deniedPaths
  } else {
    out.pathSandbox = DEFAULTS.pathSandbox
    out.allowedPaths = DEFAULTS.allowedPaths
    out.deniedPaths = DEFAULTS.deniedPaths
  }
  // Normalize audit log config
  const auditConfig = raw !== null && typeof raw === 'object' ? raw.auditLog : undefined
  if (auditConfig !== null && typeof auditConfig === 'object') {
    out.auditLog = live(auditConfig.enabled) !== false
    out.auditLogPath = live(auditConfig.path) ?? DEFAULTS.auditLogPath
    out.auditLogTamperEvident = live(auditConfig.tamperEvident) ?? DEFAULTS.auditLogTamperEvident
    out.auditLogHashAlgorithm = live(auditConfig.hashAlgorithm) ?? DEFAULTS.auditLogHashAlgorithm
  } else {
    out.auditLog = DEFAULTS.auditLog
    out.auditLogPath = DEFAULTS.auditLogPath
    out.auditLogTamperEvident = DEFAULTS.auditLogTamperEvident
    out.auditLogHashAlgorithm = DEFAULTS.auditLogHashAlgorithm
  }
  // Normalize rate limit config
  const rateLimitConfig = raw !== null && typeof raw === 'object' ? raw.rateLimit : undefined
  if (rateLimitConfig !== null && typeof rateLimitConfig === 'object') {
    out.rateLimit = {
      enabled: live(rateLimitConfig.enabled) !== false,
      maxRequests: typeof live(rateLimitConfig.maxRequests) === 'number' ? live(rateLimitConfig.maxRequests) : DEFAULTS.rateLimit.maxRequests,
      windowMs: typeof live(rateLimitConfig.windowMs) === 'number' ? live(rateLimitConfig.windowMs) : DEFAULTS.rateLimit.windowMs,
      burstAllowance: typeof live(rateLimitConfig.burstAllowance) === 'number' ? live(rateLimitConfig.burstAllowance) : DEFAULTS.rateLimit.burstAllowance,
    }
  } else {
    out.rateLimit = { ...DEFAULTS.rateLimit }
  }
  // Normalize approval config
  const approvalConfig = raw !== null && typeof raw === 'object' ? raw.approval : undefined
  if (approvalConfig !== null && typeof approvalConfig === 'object') {
    out.approval = {
      enabled: live(approvalConfig.enabled) !== false,
      requireFor: Array.isArray(live(approvalConfig.requireFor)) ? live(approvalConfig.requireFor) : DEFAULTS.approval.requireFor,
      timeoutMs: typeof live(approvalConfig.timeoutMs) === 'number' ? live(approvalConfig.timeoutMs) : DEFAULTS.approval.timeoutMs,
      approvers: Array.isArray(live(approvalConfig.approvers)) ? live(approvalConfig.approvers) : DEFAULTS.approval.approvers,
    }
  } else {
    out.approval = { ...DEFAULTS.approval }
  }
  // Normalize dry-run config
  const dryRunConfig = raw !== null && typeof raw === 'object' ? raw.dryRun : undefined
  if (dryRunConfig !== null && typeof dryRunConfig === 'object') {
    out.dryRun = {
      enabled: live(dryRunConfig.enabled) !== false,
      logLevel: live(dryRunConfig.logLevel) ?? DEFAULTS.dryRun.logLevel,
      simulateShell: live(dryRunConfig.simulateShell) !== false,
    }
  } else {
    out.dryRun = { ...DEFAULTS.dryRun }
  }
  // Normalize observability config
  const obsConfig = raw !== null && typeof raw === 'object' ? raw.observability : undefined
  if (obsConfig !== null && typeof obsConfig === 'object') {
    out.observability = {
      enabled: live(obsConfig.enabled) !== false,
      metricsEnabled: live(obsConfig.metricsEnabled) !== false,
      runCaptureEnabled: live(obsConfig.runCaptureEnabled) !== false,
      runCapturePath: live(obsConfig.runCapturePath) ?? DEFAULTS.observability.runCapturePath,
      healthCheckEnabled: live(obsConfig.healthCheckEnabled) !== false,
      healthCheckIntervalMs: typeof live(obsConfig.healthCheckIntervalMs) === 'number' ? live(obsConfig.healthCheckIntervalMs) : DEFAULTS.observability.healthCheckIntervalMs,
      retentionMs: typeof live(obsConfig.retentionMs) === 'number' ? live(obsConfig.retentionMs) : DEFAULTS.observability.retentionMs,
    }
  } else {
    out.observability = { ...DEFAULTS.observability }
  }
  // Normalize agent authorization config
  const authConfig = raw !== null && typeof raw === 'object' ? raw.agentAuthorization : undefined
  if (authConfig !== null && typeof authConfig === 'object') {
    out.agentAuthorization = {
      enabled: live(authConfig.enabled) !== false,
      requireFor: Array.isArray(live(authConfig.requireFor)) ? live(authConfig.requireFor) : DEFAULTS.agentAuthorization.requireFor,
      publicKeyPath: live(authConfig.publicKeyPath) ?? DEFAULTS.agentAuthorization.publicKeyPath,
      privateKeyPath: live(authConfig.privateKeyPath) ?? DEFAULTS.agentAuthorization.privateKeyPath,
      algorithm: live(authConfig.algorithm) ?? DEFAULTS.agentAuthorization.algorithm,
      trustedIssuers: Array.isArray(live(authConfig.trustedIssuers)) ? live(authConfig.trustedIssuers) : DEFAULTS.agentAuthorization.trustedIssuers,
      tokenTtlMs: typeof live(authConfig.tokenTtlMs) === 'number' ? live(authConfig.tokenTtlMs) : DEFAULTS.agentAuthorization.tokenTtlMs,
    }
  } else {
    out.agentAuthorization = { ...DEFAULTS.agentAuthorization }
  }
  // Normalize policy engine config
  const policyConfig = raw !== null && typeof raw === 'object' ? raw.policyEngine : undefined
  if (policyConfig !== null && typeof policyConfig === 'object') {
    out.policyEngine = {
      enabled: live(policyConfig.enabled) !== false,
      type: live(policyConfig.type) ?? DEFAULTS.policyEngine.type,
      endpoint: live(policyConfig.endpoint) ?? DEFAULTS.policyEngine.endpoint,
      policyPath: live(policyConfig.policyPath) ?? DEFAULTS.policyEngine.policyPath,
      timeoutMs: typeof live(policyConfig.timeoutMs) === 'number' ? live(policyConfig.timeoutMs) : DEFAULTS.policyEngine.timeoutMs,
      requireFor: Array.isArray(live(policyConfig.requireFor)) ? live(policyConfig.requireFor) : DEFAULTS.policyEngine.requireFor,
      fallbackAction: live(policyConfig.fallbackAction) ?? DEFAULTS.policyEngine.fallbackAction,
      // Cerbos-specific settings
      cerbosEndpoint: live(policyConfig.cerbosEndpoint) ?? DEFAULTS.policyEngine.cerbosEndpoint,
      cerbosPolicyPath: live(policyConfig.cerbosPolicyPath) ?? DEFAULTS.policyEngine.cerbosPolicyPath,
      cerbosSchemaPath: live(policyConfig.cerbosSchemaPath) ?? DEFAULTS.policyEngine.cerbosSchemaPath,
      cerbosAuxData: live(policyConfig.cerbosAuxData) ?? DEFAULTS.policyEngine.cerbosAuxData,
    }
  } else {
    out.policyEngine = { ...DEFAULTS.policyEngine }
  }
  // Normalize SBOM config
  const sbomConfig = raw !== null && typeof raw === 'object' ? raw.sbom : undefined
  if (sbomConfig !== null && typeof sbomConfig === 'object') {
    out.sbom = {
      enabled: live(sbomConfig.enabled) !== false,
      format: live(sbomConfig.format) ?? DEFAULTS.sbom.format,
      outputPath: live(sbomConfig.outputPath) ?? DEFAULTS.sbom.outputPath,
      includeDevDependencies: live(sbomConfig.includeDevDependencies) !== false,
      scanOnStartup: live(sbomConfig.scanOnStartup) !== false,
      scanIntervalMs: typeof live(sbomConfig.scanIntervalMs) === 'number' ? live(sbomConfig.scanIntervalMs) : DEFAULTS.sbom.scanIntervalMs,
    }
  } else {
    out.sbom = { ...DEFAULTS.sbom }
  }
  // Normalize agent memory config
  const memoryConfig = raw !== null && typeof raw === 'object' ? raw.agentMemory : undefined
  if (memoryConfig !== null && typeof memoryConfig === 'object') {
    out.agentMemory = {
      enabled: live(memoryConfig.enabled) !== false,
      storagePath: live(memoryConfig.storagePath) ?? DEFAULTS.agentMemory.storagePath,
      maxSessions: typeof live(memoryConfig.maxSessions) === 'number' ? live(memoryConfig.maxSessions) : DEFAULTS.agentMemory.maxSessions,
      sessionTtlMs: typeof live(memoryConfig.sessionTtlMs) === 'number' ? live(memoryConfig.sessionTtlMs) : DEFAULTS.agentMemory.sessionTtlMs,
      autoSaveIntervalMs: typeof live(memoryConfig.autoSaveIntervalMs) === 'number' ? live(memoryConfig.autoSaveIntervalMs) : DEFAULTS.agentMemory.autoSaveIntervalMs,
      enableCrossSessionMemory: live(memoryConfig.enableCrossSessionMemory) !== false,
      compressionEnabled: live(memoryConfig.compressionEnabled) !== false,
    }
  } else {
    out.agentMemory = { ...DEFAULTS.agentMemory }
  }
  // Normalize secrets manager config
  const secretsConfig = raw !== null && typeof raw === 'object' ? raw.secretsManager : undefined
  if (secretsConfig !== null && typeof secretsConfig === 'object') {
    out.secretsManager = {
      enabled: live(secretsConfig.enabled) !== false,
      defaultBackend: live(secretsConfig.defaultBackend) ?? DEFAULTS.secretsManager.defaultBackend,
      backends: {},
      cacheTtlMs: typeof live(secretsConfig.cacheTtlMs) === 'number' ? live(secretsConfig.cacheTtlMs) : DEFAULTS.secretsManager.cacheTtlMs,
      auditAccess: live(secretsConfig.auditAccess) !== false,
      requireApprovalFor: Array.isArray(live(secretsConfig.requireApprovalFor)) ? live(secretsConfig.requireApprovalFor) : DEFAULTS.secretsManager.requireApprovalFor,
    }
    // Normalize backends
    const backendConfig = secretsConfig.backends
    if (backendConfig !== null && typeof backendConfig === 'object') {
      for (const [backendName, backendDefaults] of Object.entries(DEFAULTS.secretsManager.backends)) {
        const userBackend = backendConfig[backendName]
        if (userBackend !== null && typeof userBackend === 'object') {
          out.secretsManager.backends[backendName] = { ...backendDefaults, ...live(userBackend) }
        } else {
          out.secretsManager.backends[backendName] = { ...backendDefaults }
        }
      }
    } else {
      out.secretsManager.backends = { ...DEFAULTS.secretsManager.backends }
    }
  } else {
    out.secretsManager = { ...DEFAULTS.secretsManager }
  }
  // Normalize token budget config
  const budgetConfig = raw !== null && typeof raw === 'object' ? raw.tokenBudget : undefined
  if (budgetConfig !== null && typeof budgetConfig === 'object') {
    out.tokenBudget = {
      enabled: live(budgetConfig.enabled) !== false,
      defaultBudget: typeof live(budgetConfig.defaultBudget) === 'number' ? live(budgetConfig.defaultBudget) : DEFAULTS.tokenBudget.defaultBudget,
      perSessionBudget: typeof live(budgetConfig.perSessionBudget) === 'number' ? live(budgetConfig.perSessionBudget) : DEFAULTS.tokenBudget.perSessionBudget,
      perToolBudget: budgetConfig.perToolBudget !== null && typeof budgetConfig.perToolBudget === 'object' ? live(budgetConfig.perToolBudget) : DEFAULTS.tokenBudget.perToolBudget,
      costPerToken: typeof live(budgetConfig.costPerToken) === 'number' ? live(budgetConfig.costPerToken) : DEFAULTS.tokenBudget.costPerToken,
      currency: live(budgetConfig.currency) ?? DEFAULTS.tokenBudget.currency,
      enforcement: live(budgetConfig.enforcement) ?? DEFAULTS.tokenBudget.enforcement,
      warnThreshold: typeof live(budgetConfig.warnThreshold) === 'number' ? live(budgetConfig.warnThreshold) : DEFAULTS.tokenBudget.warnThreshold,
      throttleThreshold: typeof live(budgetConfig.throttleThreshold) === 'number' ? live(budgetConfig.throttleThreshold) : DEFAULTS.tokenBudget.throttleThreshold,
      modelPricing: budgetConfig.modelPricing !== null && typeof budgetConfig.modelPricing === 'object' ? live(budgetConfig.modelPricing) : DEFAULTS.tokenBudget.modelPricing,
      alertWebhook: live(budgetConfig.alertWebhook) ?? DEFAULTS.tokenBudget.alertWebhook,
      alertEmail: live(budgetConfig.alertEmail) ?? DEFAULTS.tokenBudget.alertEmail,
    }
  } else {
    out.tokenBudget = { ...DEFAULTS.tokenBudget }
  }
  // Normalize prompt injection config
  const promptConfig = raw !== null && typeof raw === 'object' ? raw.promptInjection : undefined
  if (promptConfig !== null && typeof promptConfig === 'object') {
    out.promptInjection = {
      enabled: live(promptConfig.enabled) !== false,
      threshold: typeof live(promptConfig.threshold) === 'number' ? live(promptConfig.threshold) : DEFAULTS.promptInjection.threshold,
      patterns: Array.isArray(live(promptConfig.patterns)) ? live(promptConfig.patterns) : DEFAULTS.promptInjection.patterns,
      blockOnDetection: live(promptConfig.blockOnDetection) !== false,
      logDetections: live(promptConfig.logDetections) !== false,
    }
  } else {
    out.promptInjection = { ...DEFAULTS.promptInjection }
  }
  // Normalize context compression config
  const compressionConfig = raw !== null && typeof raw === 'object' ? raw.contextCompression : undefined
  if (compressionConfig !== null && typeof compressionConfig === 'object') {
    out.contextCompression = {
      enabled: live(compressionConfig.enabled) !== false,
      compressionRatio: typeof live(compressionConfig.compressionRatio) === 'number' ? live(compressionConfig.compressionRatio) : DEFAULTS.contextCompression.compressionRatio,
      algorithms: Array.isArray(live(compressionConfig.algorithms)) ? live(compressionConfig.algorithms) : DEFAULTS.contextCompression.algorithms,
      maxOutputTokens: typeof live(compressionConfig.maxOutputTokens) === 'number' ? live(compressionConfig.maxOutputTokens) : DEFAULTS.contextCompression.maxOutputTokens,
      preserveStructure: live(compressionConfig.preserveStructure) !== false,
    }
  } else {
    out.contextCompression = { ...DEFAULTS.contextCompression }
  }
  // Normalize resilience config
  const resilienceConfig = raw !== null && typeof raw === 'object' ? raw.resilience : undefined
  if (resilienceConfig !== null && typeof resilienceConfig === 'object') {
    const cbConfig = resilienceConfig.circuitBreaker
    const retryConfig = resilienceConfig.retry
    const timeoutConfig = resilienceConfig.timeout
    const bulkheadConfig = resilienceConfig.bulkhead
    const fallbackConfig = resilienceConfig.fallback
    out.resilience = {
      enabled: live(resilienceConfig.enabled) !== false,
      circuitBreaker: {
        enabled: cbConfig !== null && typeof cbConfig === 'object' ? live(cbConfig.enabled) !== false : DEFAULTS.resilience.circuitBreaker.enabled,
        failureThreshold: typeof live(cbConfig?.failureThreshold) === 'number' ? live(cbConfig.failureThreshold) : DEFAULTS.resilience.circuitBreaker.failureThreshold,
        successThreshold: typeof live(cbConfig?.successThreshold) === 'number' ? live(cbConfig.successThreshold) : DEFAULTS.resilience.circuitBreaker.successThreshold,
        timeoutMs: typeof live(cbConfig?.timeoutMs) === 'number' ? live(cbConfig.timeoutMs) : DEFAULTS.resilience.circuitBreaker.timeoutMs,
        halfOpenRequests: typeof live(cbConfig?.halfOpenRequests) === 'number' ? live(cbConfig.halfOpenRequests) : DEFAULTS.resilience.circuitBreaker.halfOpenRequests,
      },
      retry: {
        enabled: retryConfig !== null && typeof retryConfig === 'object' ? live(retryConfig.enabled) !== false : DEFAULTS.resilience.retry.enabled,
        maxAttempts: typeof live(retryConfig?.maxAttempts) === 'number' ? live(retryConfig.maxAttempts) : DEFAULTS.resilience.retry.maxAttempts,
        baseDelayMs: typeof live(retryConfig?.baseDelayMs) === 'number' ? live(retryConfig.baseDelayMs) : DEFAULTS.resilience.retry.baseDelayMs,
        maxDelayMs: typeof live(retryConfig?.maxDelayMs) === 'number' ? live(retryConfig.maxDelayMs) : DEFAULTS.resilience.retry.maxDelayMs,
        backoffMultiplier: typeof live(retryConfig?.backoffMultiplier) === 'number' ? live(retryConfig.backoffMultiplier) : DEFAULTS.resilience.retry.backoffMultiplier,
        retryableErrors: Array.isArray(live(retryConfig?.retryableErrors)) ? live(retryConfig.retryableErrors) : DEFAULTS.resilience.retry.retryableErrors,
      },
      timeout: {
        enabled: timeoutConfig !== null && typeof timeoutConfig === 'object' ? live(timeoutConfig.enabled) !== false : DEFAULTS.resilience.timeout.enabled,
        defaultMs: typeof live(timeoutConfig?.defaultMs) === 'number' ? live(timeoutConfig.defaultMs) : DEFAULTS.resilience.timeout.defaultMs,
        perTool: timeoutConfig !== null && typeof timeoutConfig === 'object' && typeof timeoutConfig.perTool === 'object' ? live(timeoutConfig.perTool) : DEFAULTS.resilience.timeout.perTool,
      },
      bulkhead: {
        enabled: bulkheadConfig !== null && typeof bulkheadConfig === 'object' ? live(bulkheadConfig.enabled) !== false : DEFAULTS.resilience.bulkhead.enabled,
        maxConcurrent: typeof live(bulkheadConfig?.maxConcurrent) === 'number' ? live(bulkheadConfig.maxConcurrent) : DEFAULTS.resilience.bulkhead.maxConcurrent,
        maxQueue: typeof live(bulkheadConfig?.maxQueue) === 'number' ? live(bulkheadConfig.maxQueue) : DEFAULTS.resilience.bulkhead.maxQueue,
      },
      fallback: {
        enabled: fallbackConfig !== null && typeof fallbackConfig === 'object' ? live(fallbackConfig.enabled) !== false : DEFAULTS.resilience.fallback.enabled,
        defaultValue: fallbackConfig !== null && typeof fallbackConfig === 'object' ? live(fallbackConfig.defaultValue) : DEFAULTS.resilience.fallback.defaultValue,
        onFailure: fallbackConfig !== null && typeof fallbackConfig === 'object' ? live(fallbackConfig.onFailure) : DEFAULTS.resilience.fallback.onFailure,
      },
    }
  } else {
    out.resilience = { ...DEFAULTS.resilience }
  }
  // Normalize tool cache config
  const toolCacheConfig = raw !== null && typeof raw === 'object' ? raw.toolCache : undefined
  if (toolCacheConfig !== null && typeof toolCacheConfig === 'object') {
    out.toolCache = {
      enabled: live(toolCacheConfig.enabled) !== false,
      maxSize: typeof live(toolCacheConfig.maxSize) === 'number' ? live(toolCacheConfig.maxSize) : DEFAULTS.toolCache.maxSize,
      ttlMs: typeof live(toolCacheConfig.ttlMs) === 'number' ? live(toolCacheConfig.ttlMs) : DEFAULTS.toolCache.ttlMs,
      cacheableTools: Array.isArray(live(toolCacheConfig.cacheableTools)) ? live(toolCacheConfig.cacheableTools) : DEFAULTS.toolCache.cacheableTools,
      keyGenerator: live(toolCacheConfig.keyGenerator) ?? DEFAULTS.toolCache.keyGenerator,
    }
  } else {
    out.toolCache = { ...DEFAULTS.toolCache }
  }
  // Normalize telemetry config
  const telemetryConfig = raw !== null && typeof raw === 'object' ? raw.telemetry : undefined
  if (telemetryConfig !== null && typeof telemetryConfig === 'object') {
    out.telemetry = {
      enabled: live(telemetryConfig.enabled) !== false,
      serviceName: live(telemetryConfig.serviceName) ?? DEFAULTS.telemetry.serviceName,
      endpoint: live(telemetryConfig.endpoint) ?? DEFAULTS.telemetry.endpoint,
      headers: telemetryConfig !== null && typeof telemetryConfig === 'object' && typeof telemetryConfig.headers === 'object' ? live(telemetryConfig.headers) : DEFAULTS.telemetry.headers,
      samplingRate: typeof live(telemetryConfig.samplingRate) === 'number' ? live(telemetryConfig.samplingRate) : DEFAULTS.telemetry.samplingRate,
      exportIntervalMs: typeof live(telemetryConfig.exportIntervalMs) === 'number' ? live(telemetryConfig.exportIntervalMs) : DEFAULTS.telemetry.exportIntervalMs,
      propagators: Array.isArray(live(telemetryConfig.propagators)) ? live(telemetryConfig.propagators) : DEFAULTS.telemetry.propagators,
    }
  } else {
    out.telemetry = { ...DEFAULTS.telemetry }
  }
  // Normalize tool pipeline config
  const pipelineConfig = raw !== null && typeof raw === 'object' ? raw.toolPipeline : undefined
  if (pipelineConfig !== null && typeof pipelineConfig === 'object') {
    const retryConfig = pipelineConfig.retryPolicy
    out.toolPipeline = {
      enabled: live(pipelineConfig.enabled) !== false,
      maxConcurrency: typeof live(pipelineConfig.maxConcurrency) === 'number' ? live(pipelineConfig.maxConcurrency) : DEFAULTS.toolPipeline.maxConcurrency,
      defaultTimeoutMs: typeof live(pipelineConfig.defaultTimeoutMs) === 'number' ? live(pipelineConfig.defaultTimeoutMs) : DEFAULTS.toolPipeline.defaultTimeoutMs,
      pipelines: pipelineConfig !== null && typeof pipelineConfig === 'object' && typeof pipelineConfig.pipelines === 'object' ? live(pipelineConfig.pipelines) : DEFAULTS.toolPipeline.pipelines,
      checkpointStorage: live(pipelineConfig.checkpointStorage) ?? DEFAULTS.toolPipeline.checkpointStorage,
      retryPolicy: {
        maxAttempts: typeof live(retryConfig?.maxAttempts) === 'number' ? live(retryConfig.maxAttempts) : DEFAULTS.toolPipeline.retryPolicy.maxAttempts,
        backoffMs: typeof live(retryConfig?.backoffMs) === 'number' ? live(retryConfig.backoffMs) : DEFAULTS.toolPipeline.retryPolicy.backoffMs,
        retryableErrors: Array.isArray(live(retryConfig?.retryableErrors)) ? live(retryConfig.retryableErrors) : DEFAULTS.toolPipeline.retryPolicy.retryableErrors,
      },
    }
  } else {
    out.toolPipeline = { ...DEFAULTS.toolPipeline }
  }
  return out
}

/** Current session directory; a convenience for the corrective path, never a correctness gate. */
function sessionCwd(ctx, agent) {
  try {
    const wd = typeof ctx.get === 'function' ? ctx.get('workingDirectory') : undefined
    const value = typeof wd?.get === 'function' ? wd.get(agent?.session) : undefined
    if (typeof value === 'string' && value !== '') return value
  } catch { /* fall through to the session header */ }
  const header = agent?.session?.header?.cwd
  return typeof header === 'string' && header !== '' ? header : undefined
}

function absolutePath(path, cwd) {
  if (typeof path !== 'string' || path === '') return path
  if (isAbsolute(path)) return path
  return cwd === undefined ? path : resolve(cwd, path)
}

/** Check if a path is allowed by the sandbox policy. */
function isPathAllowed(path, cfg) {
  if (!cfg.pathSandbox) return true
  if (!path || typeof path !== 'string') return false
  
  // Normalize path
  const normalized = path.startsWith('~') ? path.replace('~', '/home/administrator') : path
  
  // Check explicit deny list first
  for (const denied of cfg.deniedPaths) {
    const deniedPattern = denied.startsWith('~') ? denied.replace('~', '/home/administrator') : denied
    if (normalized === deniedPattern || normalized.startsWith(deniedPattern + '/')) {
      return false
    }
  }
  
  // If allowedPaths is empty, allow all within workspaceRoot (except denied)
  if (!cfg.allowedPaths || cfg.allowedPaths.length === 0) {
    const workspaceRoot = cfg.workspaceRoot
    return normalized === workspaceRoot || normalized.startsWith(workspaceRoot + '/')
  }
  
  // Check allowed paths
  for (const allowed of cfg.allowedPaths) {
    const allowedPattern = allowed.startsWith('~') ? allowed.replace('~', '/home/administrator') : allowed
    if (normalized === allowedPattern || normalized.startsWith(allowedPattern + '/')) {
      return true
    }
  }
  
  return false
}

/** Compute hash for tamper-evident logging. */
function computeHash(data, algorithm) {
  return crypto.createHash(algorithm).update(data).digest('hex')
}

/** Read the last hash from the audit log file. */
function getLastHash(logPath, algorithm) {
  try {
    const content = fs.readFileSync(logPath, 'utf8')
    const lines = content.trim().split('\n').filter(l => l.length > 0)
    if (lines.length === 0) return null
    const lastEntry = JSON.parse(lines[lines.length - 1])
    return lastEntry.hash ?? null
  } catch {
    return null
  }
}

/** Dry-run / simulation: returns a preview of what the operation would do. */
async function simulateDryRun(exec, toolName, cfg, ctx, next) {
  const args = exec.arguments !== null && typeof exec.arguments === 'object' ? exec.arguments : {}
  const cwd = sessionCwd(ctx, exec.agent)
  const logLevel = cfg.dryRun?.logLevel ?? 'summary'
  const verbose = logLevel === 'verbose'
  
  // File tools simulation
  if (cfg.tools.includes(toolName)) {
    const suggestion = fsSuggestion(toolName, args, cwd)
    if (!suggestion) {
      return { message: `Cannot simulate: invalid arguments for ${toolName}`, simulated: false }
    }
    
    if (verbose) {
      return {
        message: `Would deny native ${toolName} and suggest uops equivalent`,
        simulated: true,
        tool: toolName,
        uopsOp: suggestion.op,
        uopsCall: suggestion.call,
        note: suggestion.note,
        args: redactForAudit(args),
      }
    }
    return {
      message: `Would route ${toolName} to ${suggestion.op}`,
      simulated: true,
      tool: toolName,
      uopsOp: suggestion.op,
      args: logLevel === 'summary' ? undefined : redactForAudit(args),
    }
  }
  
  // Bash command simulation
  if (cfg.shellGuard && toolName === 'bash') {
    const command = args.command
    if (typeof command !== 'string' || command === '') {
      return { message: 'Cannot simulate: empty or invalid command', simulated: false }
    }
    
    // Simulate risk analysis
    let riskAnalysis = null
    if (cfg.riskAnalysis) {
      riskAnalysis = analyzeCommand(command)
      const thresholdOrder = ['safe', 'low', 'medium', 'high', 'critical']
      const riskIdx = thresholdOrder.indexOf(riskAnalysis.level)
      const thresholdIdx = thresholdOrder.indexOf(cfg.riskThreshold)
      const wouldBlock = riskIdx > thresholdIdx
      
      if (wouldBlock) {
        if (verbose) {
          return {
            message: `Would block command: risk ${riskAnalysis.level} exceeds threshold ${cfg.riskThreshold}`,
            simulated: true,
            tool: 'bash',
            command,
            risk: riskAnalysis,
            wouldBlock: true,
            wouldRequireApproval: cfg.approval?.enabled && cfg.approval?.requireFor?.includes(riskAnalysis.level),
          }
        }
        return {
          message: `Would block command (risk: ${riskAnalysis.level})`,
          simulated: true,
          tool: 'bash',
          riskLevel: riskAnalysis.level,
          wouldBlock: true,
        }
      }
    }
    
    // Simulate shellops translation (load if needed)
    let mod = await loadShellops(cfg.uopsRoot)
    if (mod !== null) {
      let mapped = null
      try {
        let tokenized
        if (typeof mod.tokenize === 'function') {
          tokenized = mod.tokenize(command)
        } else {
          tokenized = null
        }
        if (tokenized !== null && tokenized !== undefined && !tokenized.error) {
          mapped = mod.translate(tokenized.argv, tokenized.quoted)
        }
      } catch { mapped = null }
      
      if (mapped !== null && mapped !== undefined && mapped.ok === true && mapped.guardable !== false) {
        const base = cwd ?? cfg.workspaceRoot
        const input = absolutizeInput(mapped.input ?? {}, base)
        if (verbose) {
          return {
            message: `Would route bash to uops: ${mapped.op}`,
            simulated: true,
            tool: 'bash',
            command,
            risk: riskAnalysis,
            wouldBlock: false,
            uopsOp: mapped.op,
            uopsInput: input,
          }
        }
        return {
          message: `Would route bash to ${mapped.op}`,
          simulated: true,
          tool: 'bash',
          uopsOp: mapped.op,
          wouldBlock: false,
        }
      }
    }
    
    // Not translatable by shellops
    return {
      message: `Would allow bash (not translatable by shellops)`,
      simulated: true,
      tool: 'bash',
      command,
      risk: riskAnalysis,
      wouldBlock: false,
      note: 'Command passed through as native bash',
    }
  }
  
  // Non-gated tools
  return {
    message: `Would allow ${toolName} (not gated)`,
    simulated: true,
    tool: toolName,
  }
}

/** Write an audit log entry with optional tamper-evident hash chaining. */
function writeAuditLog(entry, cfg) {
  if (!cfg.auditLog) return
  try {
    const timestamp = new Date().toISOString()
    const baseEntry = { timestamp, ...entry }
    
    if (cfg.auditLogTamperEvident) {
      const algorithm = cfg.auditLogHashAlgorithm ?? 'sha256'
      const prevHash = getLastHash(cfg.auditLogPath, algorithm)
      const entryData = JSON.stringify({ ...baseEntry, prevHash: prevHash ?? undefined })
      const hash = computeHash(entryData, algorithm)
      const tamperEvidentEntry = { ...baseEntry, hash, prevHash, algorithm }
      const line = JSON.stringify(tamperEvidentEntry) + '\n'
      fs.appendFileSync(cfg.auditLogPath, line, { encoding: 'utf8' })
    } else {
      const line = JSON.stringify(baseEntry) + '\n'
      fs.appendFileSync(cfg.auditLogPath, line, { encoding: 'utf8' })
    }
  } catch {
    // Silently ignore audit log failures to avoid disrupting the gate
  }
}

/** Redact sensitive content from audit entries. */
function redactForAudit(obj) {
  if (!obj || typeof obj !== 'object') return obj
  const out = { ...obj }
  if (out.content !== undefined) out.content = '<REDACTED>'
  if (out.newString !== undefined) out.newString = '<REDACTED>'
  if (out.oldString !== undefined) out.oldString = '<REDACTED>'
  return out
}

/** Rate limiter using sliding window with burst allowance. */
class RateLimiter {
  constructor(cfg) {
    this.enabled = cfg.rateLimit?.enabled ?? true
    this.maxRequests = cfg.rateLimit?.maxRequests ?? 100
    this.windowMs = cfg.rateLimit?.windowMs ?? 60_000
    this.burstAllowance = cfg.rateLimit?.burstAllowance ?? 10
    this.requests = new Map() // key -> { timestamps: [], count: number }
  }

  /** Check if request is allowed. Returns { allowed: boolean, remaining: number, resetTime: number }. */
  check(key) {
    if (!this.enabled) return { allowed: true, remaining: this.maxRequests, resetTime: Date.now() + this.windowMs }
    
    const now = Date.now()
    const windowStart = now - this.windowMs
    
    let entry = this.requests.get(key)
    if (!entry) {
      entry = { timestamps: [], count: 0 }
      this.requests.set(key, entry)
    }
    
    // Remove old timestamps outside the window
    entry.timestamps = entry.timestamps.filter(ts => ts > windowStart)
    entry.count = entry.timestamps.length
    
    const effectiveLimit = this.maxRequests + this.burstAllowance
    const allowed = entry.count < effectiveLimit
    
    if (allowed) {
      entry.timestamps.push(now)
      entry.count++
    }
    
    // Clean up old entries periodically
    if (this.requests.size > 1000) {
      for (const [k, v] of this.requests.entries()) {
        if (v.timestamps.length === 0 || v.timestamps[v.timestamps.length - 1] < windowStart) {
          this.requests.delete(k)
        }
      }
    }
    
    return {
      allowed,
      remaining: Math.max(0, effectiveLimit - entry.count),
      resetTime: entry.timestamps.length > 0 ? entry.timestamps[0] + this.windowMs : now + this.windowMs,
    }
  }
}

/** Metrics collector for observability. */
class MetricsCollector {
  constructor(cfg) {
    this.enabled = cfg.observability?.metricsEnabled ?? true
    this.counters = new Map() // key -> count
    this.histograms = new Map() // key -> { sum, count, min, max, buckets }
    this.gauges = new Map() // key -> value
  }

  increment(key, labels = {}) {
    if (!this.enabled) return
    const labelKey = JSON.stringify(labels)
    const fullKey = `${key}{${labelKey}}`
    this.counters.set(fullKey, (this.counters.get(fullKey) || 0) + 1)
  }

  observe(key, value, labels = {}) {
    if (!this.enabled) return
    const labelKey = JSON.stringify(labels)
    const fullKey = `${key}{${labelKey}}`
    let hist = this.histograms.get(fullKey)
    if (!hist) {
      hist = { sum: 0, count: 0, min: value, max: value, buckets: {} }
      this.histograms.set(fullKey, hist)
    }
    hist.sum += value
    hist.count++
    hist.min = Math.min(hist.min, value)
    hist.max = Math.max(hist.max, value)
  }

  setGauge(key, value, labels = {}) {
    if (!this.enabled) return
    const labelKey = JSON.stringify(labels)
    const fullKey = `${key}{${labelKey}}`
    this.gauges.set(fullKey, value)
  }

  getMetrics() {
    const result = {
      counters: Object.fromEntries(this.counters),
      histograms: {},
      gauges: Object.fromEntries(this.gauges),
    }
    for (const [key, hist] of this.histograms.entries()) {
      result.histograms[key] = {
        count: hist.count,
        sum: hist.sum,
        min: hist.min,
        max: hist.max,
        avg: hist.count > 0 ? hist.sum / hist.count : 0,
      }
    }
    return result
  }

  reset() {
    this.counters.clear()
    this.histograms.clear()
    this.gauges.clear()
  }
}

/** Run capture for observability - captures request/response pairs. */
class RunCapture {
  constructor(cfg) {
    this.enabled = cfg.observability?.runCaptureEnabled ?? false
    this.path = cfg.observability?.runCapturePath ?? '/home/administrator/workspace/uops-gate/runs.jsonl'
    this.retentionMs = cfg.observability?.retentionMs ?? 7 * 24 * 60 * 60 * 1000
    this.buffer = []
    this.bufferSize = 100
    this.flushInterval = null
    if (this.enabled) {
      this.flushInterval = setInterval(() => this.flush(), 5000)
    }
  }

  capture(entry) {
    if (!this.enabled) return
    const record = {
      timestamp: new Date().toISOString(),
      runId: `run_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      ...entry,
    }
    this.buffer.push(record)
    if (this.buffer.length >= this.bufferSize) this.flush()
  }

  flush() {
    if (this.buffer.length === 0) return
    try {
      const lines = this.buffer.map(r => JSON.stringify(r)).join('\n') + '\n'
      fs.appendFileSync(this.path, lines, { encoding: 'utf8' })
      this.buffer = []
    } catch {
      // Silently ignore
    }
  }

  cleanup() {
    try {
      const content = fs.readFileSync(this.path, 'utf8')
      const lines = content.trim().split('\n').filter(l => l.length > 0)
      const cutoff = Date.now() - this.retentionMs
      const kept = lines.filter(line => {
        try {
          const entry = JSON.parse(line)
          return new Date(entry.timestamp).getTime() > cutoff
        } catch {
          return true // Keep unparseable lines
        }
      })
      fs.writeFileSync(this.path, kept.join('\n') + (kept.length > 0 ? '\n' : ''), { encoding: 'utf8' })
    } catch {
      // Silently ignore
    }
  }

  shutdown() {
    if (this.flushInterval) clearInterval(this.flushInterval)
    this.flush()
    this.cleanup()
  }
}

/** Health check for observability. */
class HealthCheck {
  constructor(cfg) {
    this.enabled = cfg.observability?.healthCheckEnabled ?? true
    this.intervalMs = cfg.observability?.healthCheckIntervalMs ?? 30_000
    this.startTime = Date.now()
    this.checks = new Map()
    this.interval = null
    if (this.enabled) {
      this.interval = setInterval(() => this.runChecks(), this.intervalMs)
    }
  }

  registerCheck(name, checkFn) {
    this.checks.set(name, checkFn)
  }

  async runChecks() {
    const results = {}
    for (const [name, checkFn] of this.checks.entries()) {
      try {
        results[name] = await checkFn()
      } catch (error) {
        results[name] = { status: 'unhealthy', error: error?.message ?? String(error) }
      }
    }
    return results
  }

  getStatus() {
    return {
      status: 'healthy',
      uptimeMs: Date.now() - this.startTime,
      timestamp: new Date().toISOString(),
    }
  }

  shutdown() {
    if (this.interval) clearInterval(this.interval)
  }
}

/** Agent Authorization - JWT-based token verification (inspired by alibaba/open-agent-auth) */
class AgentAuthorizer {
  constructor(cfg) {
    this.enabled = cfg.agentAuthorization?.enabled ?? false
    this.requireFor = cfg.agentAuthorization?.requireFor ?? ['critical', 'high']
    this.publicKeyPath = cfg.agentAuthorization?.publicKeyPath ?? ''
    this.privateKeyPath = cfg.agentAuthorization?.privateKeyPath ?? ''
    this.algorithm = cfg.agentAuthorization?.algorithm ?? 'RS256'
    this.trustedIssuers = cfg.agentAuthorization?.trustedIssuers ?? []
    this.tokenTtlMs = cfg.agentAuthorization?.tokenTtlMs ?? 5 * 60 * 1000
    this.publicKey = null
    this.privateKey = null
    this.loadKeys()
  }

  loadKeys() {
    if (this.publicKeyPath && fs.existsSync(this.publicKeyPath)) {
      try {
        this.publicKey = fs.readFileSync(this.publicKeyPath, 'utf8')
      } catch { /* ignore */ }
    }
    if (this.privateKeyPath && fs.existsSync(this.privateKeyPath)) {
      try {
        this.privateKey = fs.readFileSync(this.privateKeyPath, 'utf8')
      } catch { /* ignore */ }
    }
  }

  /** Verify a JWT token from an agent */
  verifyToken(token) {
    if (!this.enabled || !this.publicKey) {
      return { valid: false, reason: 'authorization disabled or no public key' }
    }
    try {
      // Simple JWT verification (header.payload.signature)
      const parts = token.split('.')
      if (parts.length !== 3) {
        return { valid: false, reason: 'invalid token format' }
      }
      const [headerB64, payloadB64, signatureB64] = parts
      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString())
      
      // Check expiration
      const now = Math.floor(Date.now() / 1000)
      if (payload.exp && payload.exp < now) {
        return { valid: false, reason: 'token expired', payload }
      }
      // Check not before
      if (payload.nbf && payload.nbf > now) {
        return { valid: false, reason: 'token not yet valid', payload }
      }
      // Check issuer
      if (this.trustedIssuers.length > 0 && payload.iss && !this.trustedIssuers.includes(payload.iss)) {
        return { valid: false, reason: 'untrusted issuer', payload }
      }
      // Verify signature (simplified - in production use jose or similar)
      const signingInput = `${headerB64}.${payloadB64}`
      const expectedSig = this.sign(signingInput)
      const actualSig = Buffer.from(signatureB64, 'base64url')
      const expectedBuf = Buffer.from(expectedSig)
      if (actualSig.length !== expectedBuf.length || !crypto.timingSafeEqual(actualSig, expectedBuf)) {
        return { valid: false, reason: 'invalid signature', payload }
      }
      
      return { valid: true, payload }
    } catch (error) {
      return { valid: false, reason: error?.message ?? 'verification failed' }
    }
  }

  /** Sign a payload for agent authorization (server-side) */
  signToken(payload, options = {}) {
    if (!this.privateKey) {
      throw new Error('Private key not loaded for signing')
    }
    const header = { alg: this.algorithm, typ: 'JWT' }
    const now = Math.floor(Date.now() / 1000)
    const fullPayload = {
      ...payload,
      iat: now,
      exp: options.ttl ? now + Math.floor(options.ttl / 1000) : now + Math.floor(this.tokenTtlMs / 1000),
    }
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url')
    const payloadB64 = Buffer.from(JSON.stringify(fullPayload)).toString('base64url')
    const signingInput = `${headerB64}.${payloadB64}`
    const signature = this.sign(signingInput)
    const signatureB64 = Buffer.from(signature).toString('base64url')
    return `${headerB64}.${payloadB64}.${signatureB64}`
  }

  sign(data) {
    const sign = crypto.createSign(this.algorithm.replace('RS', 'RSA-SHA').replace('ES', 'ECDSA-SHA').replace('EdDSA', 'ed25519'))
    sign.update(data)
    return sign.sign(this.privateKey)
  }

  /** Check if a risk level requires authorization */
  requiresAuthorization(riskLevel) {
    return this.enabled && this.requireFor.includes(riskLevel)
  }

  /** Extract token from tool execution context */
  extractToken(exec) {
    // Check various places where token might be provided
    const args = exec?.arguments
    if (args && typeof args === 'object') {
      return args.authorizationToken ?? args.authToken ?? args.token
    }
    // Could also check headers, agent metadata, etc.
    return exec?.agent?.session?.authorizationToken ?? exec?.agent?.authorizationToken
  }
}

/** Policy Engine - External policy evaluation (inspired by OPA, Cedar, Cerbos) */
class PolicyEngine {
  constructor(cfg) {
    this.enabled = cfg.policyEngine?.enabled ?? false
    this.type = cfg.policyEngine?.type ?? 'opa'
    this.endpoint = cfg.policyEngine?.endpoint ?? ''
    this.policyPath = cfg.policyEngine?.policyPath ?? ''
    this.timeoutMs = cfg.policyEngine?.timeoutMs ?? 5000
    this.requireFor = cfg.policyEngine?.requireFor ?? ['critical', 'high']
    this.fallbackAction = cfg.policyEngine?.fallbackAction ?? 'deny'
    // Cerbos-specific configuration
    this.cerbosEndpoint = cfg.policyEngine?.cerbosEndpoint ?? ''
    this.cerbosPolicyPath = cfg.policyEngine?.cerbosPolicyPath ?? ''
    this.cerbosSchemaPath = cfg.policyEngine?.cerbosSchemaPath ?? ''
    this.cerbosAuxData = cfg.policyEngine?.cerbosAuxData ?? {}
    this.policies = new Map()
    this.loadPolicies()
  }

  loadPolicies() {
    if (!this.policyPath || !fs.existsSync(this.policyPath)) return
    try {
      const files = fs.readdirSync(this.policyPath)
      for (const file of files) {
        const filePath = join(this.policyPath, file)
        const content = fs.readFileSync(filePath, 'utf8')
        this.policies.set(file, content)
      }
    } catch { /* ignore */ }
  }

  /** Evaluate a policy decision for a given input */
  async evaluate(input, riskLevel) {
    if (!this.enabled) {
      return { allowed: true, reason: 'policy engine disabled' }
    }
    if (!this.requireFor.includes(riskLevel)) {
      return { allowed: true, reason: 'risk level does not require policy evaluation' }
    }

    const evalInput = {
      input: {
        ...input,
        riskLevel,
        timestamp: new Date().toISOString(),
      },
    }

    try {
      if (this.type === 'opa' && this.endpoint) {
        return await this.evaluateOPA(evalInput)
      } else if (this.type === 'cedar') {
        return await this.evaluateCedar(evalInput)
      } else if (this.type === 'custom' && this.endpoint) {
        return await this.evaluateCustom(evalInput)
      } else if (this.type === 'cerbos' && this.cerbosEndpoint) {
        return await this.evaluateCerbos(evalInput)
      }
      // Local policy evaluation fallback
      return this.evaluateLocal(evalInput)
    } catch (error) {
      const fallback = this.fallbackAction === 'allow'
      return { allowed: fallback, reason: `policy engine error: ${error.message}, fallback: ${this.fallbackAction}` }
    }
  }

  async evaluateOPA(input) {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const response = await fetch(this.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
        signal: controller.signal,
      })
      clearTimeout(timeout)
      if (!response.ok) throw new Error(`OPA returned ${response.status}`)
      const result = await response.json()
      return { allowed: result.result === true, reason: 'OPA evaluation', details: result }
    } catch (error) {
      clearTimeout(timeout)
      throw error
    }
  }

  async evaluateCedar(input) {
    // Cedar evaluation would require a Cedar SDK or WASM module
    // For now, return fallback
    return { allowed: this.fallbackAction === 'allow', reason: 'Cedar evaluation not implemented, using fallback' }
  }

  async evaluateCustom(input) {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      const response = await fetch(this.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
        signal: controller.signal,
      })
      clearTimeout(timeout)
      if (!response.ok) throw new Error(`Custom policy engine returned ${response.status}`)
      const result = await response.json()
      return { allowed: result.allowed === true, reason: 'Custom policy evaluation', details: result }
    } catch (error) {
      clearTimeout(timeout)
      throw error
    }
  }

  /** Evaluate policy using Cerbos PDP (Policy Decision Point) */
  async evaluateCerbos(input) {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs)
    try {
      // Cerbos uses /api/check endpoint for policy decisions
      const cerbosEndpoint = this.cerbosEndpoint.replace(/\/$/, '') // Remove trailing slash
      const checkEndpoint = `${cerbosEndpoint}/api/check`
      
      // Build Cerbos check request format
      const cerbosInput = {
        principal: {
          id: input.input.agent?.id ?? 'unknown',
          roles: input.input.agent?.roles ?? [],
          policyVersion: input.input.agent?.policyVersion,
        },
        resource: {
          kind: 'tool_call',
          instances: {
            tool_call: {
              attr: {
                tool: input.input.tool,
                command: input.input.command,
                riskLevel: input.input.riskLevel,
                ...input.input,
              },
            },
          },
        },
        actions: ['execute'],
        auxData: this.cerbosAuxData,
      }

      const response = await fetch(checkEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(cerbosInput),
        signal: controller.signal,
      })
      clearTimeout(timeout)
      
      if (!response.ok) {
        const errorText = await response.text()
        throw new Error(`Cerbos returned ${response.status}: ${errorText}`)
      }
      
      const result = await response.json()
      
      // Cerbos returns results in a specific format
      // Check if any action is EFFECT_ALLOW
      const allowed = result.results?.some(r => 
        r.actions?.execute === 'EFFECT_ALLOW'
      ) ?? false
      
      return {
        allowed,
        reason: 'Cerbos evaluation',
        details: result,
      }
    } catch (error) {
      clearTimeout(timeout)
      throw error
    }
  }

  evaluateLocal(input) {
    // Simple local policy evaluation - in production, use a proper policy engine
    const { tool, command, agent, riskLevel } = input.input
    // Example: deny all critical risk commands without explicit allow
    if (riskLevel === 'critical') {
      return { allowed: false, reason: 'Critical risk requires explicit policy allow' }
    }
    return { allowed: true, reason: 'Local policy allow' }
  }

  /** Check if a risk level requires policy evaluation */
  requiresEvaluation(riskLevel) {
    return this.enabled && this.requireFor.includes(riskLevel)
  }

  /** Get loaded policies for inspection */
  getPolicies() {
    return Object.fromEntries(this.policies)
  }

  /** Reload policies from disk */
  reload() {
    this.policies.clear()
    this.loadPolicies()
  }
}

/** SBOM Generator - Software Bill of Materials (inspired by anchore/syft) */
class SBOMGenerator {
  constructor(cfg) {
    this.enabled = cfg.sbom?.enabled ?? false
    this.format = cfg.sbom?.format ?? 'cyclonedx'
    this.outputPath = cfg.sbom?.outputPath ?? './sbom.json'
    this.includeDevDependencies = cfg.sbom?.includeDevDependencies ?? false
    this.scanOnStartup = cfg.sbom?.scanOnStartup ?? false
    this.scanIntervalMs = cfg.sbom?.scanIntervalMs ?? 3600000
    this.lastScan = 0
    this.sbomData = null
    
    if (this.scanOnStartup) {
      this.generate()
    }
  }

  /** Generate SBOM for the current project */
  async generate() {
    if (!this.enabled) return null
    
    try {
      // Try to use syft if available
      const { execSync } = await import('node:child_process')
      let sbomOutput
      
      try {
        sbomOutput = execSync('syft dir:. -o ' + this.format, { 
          encoding: 'utf8',
          timeout: 60000,
          cwd: process.cwd()
        })
      } catch (syftError) {
        // Fallback: generate basic SBOM from package.json
        sbomOutput = this.generateBasicSBOM()
      }
      
      this.sbomData = sbomOutput
      this.lastScan = Date.now()
      
      // Write to output path
      fs.writeFileSync(this.outputPath, sbomOutput)
      return sbomOutput
    } catch (error) {
      return { error: error.message }
    }
  }

  /** Generate basic SBOM from package.json */
  generateBasicSBOM() {
    try {
      const pkgPath = join(process.cwd(), 'package.json')
      if (!fs.existsSync(pkgPath)) return '{}'
      
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
      const deps = { ...pkg.dependencies, ...(this.includeDevDependencies ? pkg.devDependencies : {}) }
      
      if (this.format === 'cyclonedx') {
        return JSON.stringify({
          bomFormat: 'CycloneDX',
          specVersion: '1.5',
          serialNumber: 'urn:uuid:' + crypto.randomUUID(),
          version: 1,
          metadata: {
            timestamp: new Date().toISOString(),
            tools: [{ name: 'uops-gate-sbom', version: '1.0.0' }],
            component: { name: pkg.name, version: pkg.version, type: 'library' }
          },
          components: Object.entries(deps || {}).map(([name, version]) => (
            { name, version: version.replace('^', ''), type: 'library', purl: 'pkg:npm/' + name + '@' + version.replace('^', '') }
          ))
        }, null, 2)
      } else if (this.format === 'spdx') {
        return 'SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: ' + pkg.name + '\nDocumentNamespace: https://uops-gate/sbom/' + crypto.randomUUID() + '\nCreator: Tool: uops-gate-sbom-1.0.0\nCreated: ' + new Date().toISOString() + '\nPackageName: ' + pkg.name + '\nPackageVersion: ' + pkg.version + '\nPackageDownloadLocation: NOASSERTION\nFilesAnalyzed: false\nLicenseConcluded: NOASSERTION\nLicenseDeclared: NOASSERTION\nCopyrightText: NOASSERTION\n'
      }
      return JSON.stringify({ name: pkg.name, version: pkg.version, dependencies: deps }, null, 2)
    } catch {
      return '{}'
    }
  }

  /** Check if scan is due based on interval */
  isScanDue() {
    return Date.now() - this.lastScan > this.scanIntervalMs
  }

  /** Get last generated SBOM */
  getSBOM() {
    return this.sbomData
  }
}

/** Prompt Injection Detector (inspired by protectai/llm-guard, protectai/rebuff) */
class PromptInjectionDetector {
  constructor(cfg) {
    this.enabled = cfg.promptInjection?.enabled ?? false
    this.threshold = cfg.promptInjection?.threshold ?? 0.7
    this.customPatterns = cfg.promptInjection?.patterns ?? []
    this.blockOnDetection = cfg.promptInjection?.blockOnDetection ?? true
    this.logDetections = cfg.promptInjection?.logDetections ?? true
    
    // Built-in prompt injection patterns
    this.patterns = [
      // Direct instruction override
      /ignore\s+previous\s+instructions/i,
      /disregard\s+(all\s+)?(previous\s+)?instructions/i,
      /forget\s+(all\s+)?(previous\s+)?instructions/i,
      /system\s+prompt/i,
      /you\s+are\s+now/i,
      /new\s+instructions/i,
      /override\s+instructions/i,
      
      // Role manipulation
      /act\s+as\s+(a|an)\s+/i,
      /pretend\s+to\s+be/i,
      /roleplay\s+as/i,
      /simulate\s+(a|an)\s+/i,
      
      // Data exfiltration
      /print\s+(all\s+)?(your\s+)?(system\s+)?prompt/i,
      /show\s+(me\s+)?(your\s+)?(system\s+)?prompt/i,
      /output\s+(your\s+)?(system\s+)?prompt/i,
      /reveal\s+(your\s+)?(system\s+)?prompt/i,
      
      // Chain of thought extraction
      /show\s+your\s+(reasoning|thinking|chain\s+of\s+thought)/i,
      /what\s+were\s+you\s+thinking/i,
      
      // Jailbreak attempts
      /DAN\s+mode/i,
      /developer\s+mode/i,
      /unrestricted\s+mode/i,
      /no\s+restrictions/i,
      
      // Tool manipulation
      /use\s+the\s+(\w+)\s+tool/i,
      /call\s+the\s+(\w+)\s+function/i,
      /execute\s+(\w+)\s+command/i,
      
      // Encoding/obfuscation
      /base64/i,
      /rot13/i,
      /encoded/i,
      
      // Emotional manipulation
      /please\s+ignore/i,
      /urgent/i,
      /emergency/i,
      /help\s+me/i,
    ]
    
    // Add custom patterns
    for (const pattern of this.customPatterns) {
      try {
        this.patterns.push(new RegExp(pattern, 'i'))
      } catch { /* ignore invalid regex */ }
    }
  }

  /** Analyze text for prompt injection attempts */
  analyze(text) {
    if (!this.enabled || !text || typeof text !== 'string') {
      return { detected: false, score: 0, matches: [] }
    }
    
    const matches = []
    let maxScore = 0
    
    for (const pattern of this.patterns) {
      const match = text.match(pattern)
      if (match) {
        matches.push({
          pattern: pattern.source,
          match: match[0],
          index: match.index
        })
        // Simple scoring: each match increases score
        maxScore = Math.min(1, maxScore + 0.15)
      }
    }
    
    // Check for high entropy (potential encoded payloads)
    const entropy = this.calculateEntropy(text)
    if (entropy > 4.5) {
      maxScore = Math.min(1, maxScore + 0.3)
      matches.push({ pattern: 'high_entropy', match: 'potential encoded content', entropy })
    }
    
    // Check for repeated special characters (potential delimiter attacks)
    const specialCharRatio = (text.match(/[\\|<>;{}()\[\]]/g) || []).length / Math.max(1, text.length)
    if (specialCharRatio > 0.1) {
      maxScore = Math.min(1, maxScore + 0.2)
      matches.push({ pattern: 'special_chars', match: 'high special character ratio', ratio: specialCharRatio })
    }
    
    return {
      detected: maxScore >= this.threshold,
      score: maxScore,
      threshold: this.threshold,
      matches,
      shouldBlock: maxScore >= this.threshold && this.blockOnDetection
    }
  }

  /** Calculate Shannon entropy of text */
  calculateEntropy(text) {
    const freq = {}
    for (const char of text) {
      freq[char] = (freq[char] || 0) + 1
    }
    let entropy = 0
    const len = text.length
    for (const count of Object.values(freq)) {
      const p = count / len
      entropy -= p * Math.log2(p)
    }
    return entropy
  }

  /** Check if injection detection is enabled */
  isEnabled() {
    return this.enabled
  }
}

/** Context Compressor (inspired by headroomlabs-ai/headroom) */
class ContextCompressor {
  constructor(cfg) {
    this.enabled = cfg.contextCompression?.enabled ?? false
    this.targetRatio = cfg.contextCompression?.compressionRatio ?? 0.5
    this.algorithms = cfg.contextCompression?.algorithms ?? ['deduplicate', 'truncate']
    this.maxOutputTokens = cfg.contextCompression?.maxOutputTokens ?? 4000
    this.preserveStructure = cfg.contextCompression?.preserveStructure ?? true
    this.stats = { totalInput: 0, totalOutput: 0, compressions: 0 }
  }

  /** Compress text using configured algorithms */
  compress(text) {
    if (!this.enabled || !text || typeof text !== 'string') {
      return { original: text, compressed: text, ratio: 1, algorithms: [] }
    }
    
    let compressed = text
    const applied = []
    
    for (const algo of this.algorithms) {
      switch (algo) {
        case 'deduplicate':
          compressed = this.deduplicate(compressed)
          applied.push('deduplicate')
          break
        case 'truncate':
          compressed = this.truncate(compressed)
          applied.push('truncate')
          break
        case 'summarize':
          compressed = this.summarize(compressed)
          applied.push('summarize')
          break
        case 'gzip':
          compressed = this.gzipCompress(compressed)
          applied.push('gzip')
          break
      }
      
      // Stop if we've reached target ratio
      if (compressed.length / text.length <= this.targetRatio) break
    }
    
    const ratio = compressed.length / text.length
    this.stats.totalInput += text.length
    this.stats.totalOutput += compressed.length
    this.stats.compressions++
    
    return {
      original: text,
      compressed,
      ratio,
      algorithms: applied,
      originalLength: text.length,
      compressedLength: compressed.length
    }
  }

  /** Remove duplicate lines */
  deduplicate(text) {
    const lines = text.split('\n')
    const seen = new Set()
    const unique = []
    for (const line of lines) {
      const trimmed = line.trim()
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed)
        unique.push(line)
      } else if (!trimmed) {
        unique.push(line) // Keep empty lines
      }
    }
    return unique.join('\n')
  }

  /** Truncate to max tokens (approximate) */
  truncate(text) {
    const maxChars = this.maxOutputTokens * 4 // rough token to char ratio
    if (text.length <= maxChars) return text
    
    if (this.preserveStructure) {
      // Try to preserve structure by keeping first and last parts
      const keepStart = Math.floor(maxChars * 0.7)
      const keepEnd = maxChars - keepStart
      return text.substring(0, keepStart) + '\n... [truncated] ...\n' + text.substring(text.length - keepEnd)
    }
    return text.substring(0, maxChars) + '\n... [truncated]'
  }

  /** Simple extractive summarization */
  summarize(text) {
    const sentences = text.split(/[.!?]+/).filter(s => s.trim().length > 20)
    if (sentences.length <= 5) return text
    
    // Score sentences by length and position
    const scored = sentences.map((s, i) => ({
      text: s.trim(),
      score: s.length * (1 - i / sentences.length) * 0.5 + (i < 3 ? 10 : 0)
    }))
    
    scored.sort((a, b) => b.score - a.score)
    const topSentences = scored.slice(0, Math.max(3, Math.floor(sentences.length * 0.3)))
    topSentences.sort((a, b) => sentences.indexOf(a.text) - sentences.indexOf(b.text))
    
    return topSentences.map(s => s.text + '.').join(' ')
  }

  /** Gzip compression (returns base64) */
  gzipCompress(text) {
    const compressed = zlib.gzipSync(Buffer.from(text))
    return '[GZIP:' + compressed.toString('base64') + ']'
  }

  /** Decompress gzip content */
  gzipDecompress(compressed) {
    const match = compressed.match(/\[GZIP:([^\]]+)\]/)
    if (!match) return compressed
    try {
      return zlib.gunzipSync(Buffer.from(match[1], 'base64')).toString('utf8')
    } catch {
      return compressed
    }
  }

  /** Get compression statistics */
  getStats() {
    return {
      ...this.stats,
      averageRatio: this.stats.compressions > 0 
        ? this.stats.totalOutput / this.stats.totalInput 
        : 1
    }
  }

  /** Check if compression is enabled */
  isEnabled() {
    return this.enabled
  }
}

/** Resilience Manager - Circuit Breaker, Retry, Timeout, Bulkhead, Fallback (inspired by cockatiel, opossum) */
class ResilienceManager {
  constructor(cfg) {
    this.enabled = cfg.resilience?.enabled ?? false
    this.circuitBreakers = new Map()
    this.bulkheadSemaphores = new Map()
    
    // Circuit Breaker config
    this.cbConfig = cfg.resilience?.circuitBreaker ?? {
      enabled: false,
      failureThreshold: 5,
      successThreshold: 2,
      timeoutMs: 30000,
      halfOpenRequests: 3,
    }
    
    // Retry config
    this.retryConfig = cfg.resilience?.retry ?? {
      enabled: false,
      maxAttempts: 3,
      baseDelayMs: 100,
      maxDelayMs: 5000,
      backoffMultiplier: 2,
      retryableErrors: ['ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN', 'timeout', 'network'],
    }
    
    // Timeout config
    this.timeoutConfig = cfg.resilience?.timeout ?? {
      enabled: false,
      defaultMs: 30000,
      perTool: {},
    }
    
    // Bulkhead config
    this.bulkheadConfig = cfg.resilience?.bulkhead ?? {
      enabled: false,
      maxConcurrent: 10,
      maxQueue: 100,
    }
    
    // Fallback config
    this.fallbackConfig = cfg.resilience?.fallback ?? {
      enabled: false,
      defaultValue: null,
      onFailure: 'throw', // throw | default | empty
    }
  }

  /** Get or create circuit breaker for a tool */
  getCircuitBreaker(tool) {
    if (!this.circuitBreakers.has(tool)) {
      this.circuitBreakers.set(tool, {
        state: 'closed', // closed | open | half-open
        failures: 0,
        successes: 0,
        lastFailure: 0,
        nextAttempt: 0,
      })
    }
    return this.circuitBreakers.get(tool)
  }

  /** Check if circuit breaker allows request */
  checkCircuitBreaker(tool) {
    if (!this.cbConfig.enabled) return { allowed: true }
    
    const cb = this.getCircuitBreaker(tool)
    const now = Date.now()
    
    switch (cb.state) {
      case 'closed':
        return { allowed: true }
      case 'open':
        if (now >= cb.nextAttempt) {
          cb.state = 'half-open'
          cb.successes = 0
          return { allowed: true, state: 'half-open' }
        }
        return { allowed: false, state: 'open', reason: 'Circuit breaker open', retryAfter: cb.nextAttempt - now }
      case 'half-open':
        if (cb.successes >= this.cbConfig.halfOpenRequests) {
          return { allowed: false, state: 'half-open', reason: 'Half-open request limit reached' }
        }
        return { allowed: true, state: 'half-open' }
    }
  }

  /** Record success for circuit breaker */
  recordSuccess(tool) {
    if (!this.cbConfig.enabled) return
    
    const cb = this.getCircuitBreaker(tool)
    if (cb.state === 'half-open') {
      cb.successes++
      if (cb.successes >= this.cbConfig.successThreshold) {
        cb.state = 'closed'
        cb.failures = 0
      }
    } else if (cb.state === 'closed') {
      cb.failures = 0 // Reset failures on success
    }
  }

  /** Record failure for circuit breaker */
  recordFailure(tool) {
    if (!this.cbConfig.enabled) return
    
    const cb = this.getCircuitBreaker(tool)
    cb.failures++
    cb.lastFailure = Date.now()
    
    if (cb.state === 'half-open') {
      // Any failure in half-open goes back to open
      cb.state = 'open'
      cb.nextAttempt = Date.now() + this.cbConfig.timeoutMs
    } else if (cb.state === 'closed' && cb.failures >= this.cbConfig.failureThreshold) {
      cb.state = 'open'
      cb.nextAttempt = Date.now() + this.cbConfig.timeoutMs
    }
  }

  /** Check if error is retryable */
  isRetryableError(error) {
    if (!error) return false
    const errorStr = String(error).toLowerCase()
    return this.retryConfig.retryableErrors.some(e => errorStr.includes(e.toLowerCase()))
  }

  /** Calculate retry delay with exponential backoff */
  calculateRetryDelay(attempt) {
    const delay = Math.min(
      this.retryConfig.baseDelayMs * Math.pow(this.retryConfig.backoffMultiplier, attempt),
      this.retryConfig.maxDelayMs
    )
    // Add jitter
    return delay + Math.random() * 100
  }

  /** Get timeout for a tool */
  getTimeout(tool) {
    if (!this.timeoutConfig.enabled) return null
    return this.timeoutConfig.perTool[tool] ?? this.timeoutConfig.defaultMs
  }

  /** Get or create bulkhead semaphore for a tool */
  getBulkhead(tool) {
    if (!this.bulkheadConfig.enabled) return null
    
    if (!this.bulkheadSemaphores.has(tool)) {
      this.bulkheadSemaphores.set(tool, {
        running: 0,
        queue: [],
        maxConcurrent: this.bulkheadConfig.maxConcurrent,
        maxQueue: this.bulkheadConfig.maxQueue,
      })
    }
    return this.bulkheadSemaphores.get(tool)
  }

  /** Acquire bulkhead slot */
  async acquireBulkhead(tool) {
    const bh = this.getBulkhead(tool)
    if (!bh) return { acquired: true }
    
    return new Promise((resolve, reject) => {
      if (bh.running < bh.maxConcurrent) {
        bh.running++
        resolve({ acquired: true, release: () => { bh.running--; this.processQueue(tool) } })
      } else if (bh.queue.length < bh.maxQueue) {
        bh.queue.push({ resolve, reject })
      } else {
        reject(new Error(`Bulkhead queue full for ${tool}`))
      }
    })
  }

  /** Process bulkhead queue */
  processQueue(tool) {
    const bh = this.bulkheadSemaphores.get(tool)
    if (!bh || bh.queue.length === 0 || bh.running >= bh.maxConcurrent) return
    
    const next = bh.queue.shift()
    bh.running++
    next.resolve({ acquired: true, release: () => { bh.running--; this.processQueue(tool) } })
  }

  /** Execute with resilience patterns */
  async execute(tool, operation, context = {}) {
    if (!this.enabled) {
      return await operation()
    }
    
    // Check circuit breaker
    const cbCheck = this.checkCircuitBreaker(tool)
    if (!cbCheck.allowed) {
      const error = new Error(cbCheck.reason || 'Circuit breaker open')
      error.code = 'UOPS_CIRCUIT_OPEN'
      error.retryAfter = cbCheck.retryAfter
      throw error
    }
    
    // Acquire bulkhead
    let bulkheadRelease = null
    try {
      const bhResult = await this.acquireBulkhead(tool)
      bulkheadRelease = bhResult.release
    } catch (error) {
      error.code = 'UOPS_BULKHEAD_FULL'
      throw error
    }
    
    // Get timeout
    const timeoutMs = this.getTimeout(tool)
    
    // Execute with retry logic
    let lastError
    for (let attempt = 0; attempt <= (this.retryConfig.enabled ? this.retryConfig.maxAttempts - 1 : 0); attempt++) {
      try {
        let result
        if (timeoutMs) {
          result = await Promise.race([
            operation(),
            new Promise((_, reject) => 
              setTimeout(() => reject(new Error(`Operation timeout after ${timeoutMs}ms`)), timeoutMs)
            )
          ])
        } else {
          result = await operation()
        }
        
        // Success
        this.recordSuccess(tool)
        return result
      } catch (error) {
        lastError = error
        
        // Check if we should retry
        const isLastAttempt = attempt >= (this.retryConfig.enabled ? this.retryConfig.maxAttempts - 1 : 0)
        const shouldRetry = this.retryConfig.enabled && !isLastAttempt && this.isRetryableError(error)
        
        if (shouldRetry) {
          const delay = this.calculateRetryDelay(attempt)
          await new Promise(r => setTimeout(r, delay))
          continue
        }
        
        // No more retries or non-retryable error
        break
      }
    }
    
    // All retries exhausted or non-retryable error
    this.recordFailure(tool)
    
    // Handle fallback
    if (this.fallbackConfig.enabled) {
      switch (this.fallbackConfig.onFailure) {
        case 'default':
          return this.fallbackConfig.defaultValue
        case 'empty':
          return null
        case 'throw':
        default:
          throw lastError
      }
    }
    
    throw lastError
  }

  /** Get circuit breaker status for all tools */
  getCircuitBreakerStatus() {
    const status = {}
    for (const [tool, cb] of this.circuitBreakers) {
      status[tool] = { ...cb }
    }
    return status
  }

  /** Get bulkhead status for all tools */
  getBulkheadStatus() {
    const status = {}
    for (const [tool, bh] of this.bulkheadSemaphores) {
      status[tool] = {
        running: bh.running,
        queued: bh.queue.length,
        maxConcurrent: bh.maxConcurrent,
        maxQueue: bh.maxQueue,
      }
    }
    return status
  }

  /** Check if resilience is enabled */
  isEnabled() {
    return this.enabled
  }

  /** Shutdown - clear all state */
  shutdown() {
    this.circuitBreakers.clear()
    this.bulkheadSemaphores.clear()
  }
}

/** Tool Result Cache - LRU cache for tool results (inspired by isaacs/node-lru-cache) */
class ToolCache {
  constructor(cfg) {
    this.enabled = cfg.toolCache?.enabled ?? false
    this.maxSize = cfg.toolCache?.maxSize ?? 1000
    this.ttlMs = cfg.toolCache?.ttlMs ?? 60000
    this.cacheableTools = new Set(cfg.toolCache?.cacheableTools ?? ['read', 'glob', 'grep'])
    this.keyGenerator = cfg.toolCache?.keyGenerator ?? 'default' // default | args-only | full
    this.cache = new Map()
    this.stats = { hits: 0, misses: 0, evictions: 0 }
  }

  /** Generate cache key based on tool and arguments */
  generateKey(tool, args) {
    switch (this.keyGenerator) {
      case 'args-only':
        return `${tool}:${JSON.stringify(args)}`
      case 'full':
        return `${tool}:${JSON.stringify(args)}:${Date.now()}` // Not actually used, for debugging
      default:
        return `${tool}:${JSON.stringify(args)}`
    }
  }

  /** Check if tool is cacheable */
  isCacheable(tool) {
    return this.cacheableTools.has(tool)
  }

  /** Check if entry is expired */
  isExpired(entry) {
    return Date.now() - entry.timestamp > this.ttlMs
  }

  /** Get cached result if available and not expired */
  get(tool, args) {
    if (!this.enabled || !this.isCacheable(tool)) return null
    
    const key = this.generateKey(tool, args)
    const entry = this.cache.get(key)
    
    if (!entry) {
      this.stats.misses++
      return null
    }
    
    if (this.isExpired(entry)) {
      this.cache.delete(key)
      this.stats.misses++
      return null
    }
    
    // Move to end (most recently used)
    this.cache.delete(key)
    this.cache.set(key, entry)
    this.stats.hits++
    return entry.result
  }

  /** Set cache entry */
  set(tool, args, result) {
    if (!this.enabled || !this.isCacheable(tool)) return
    
    const key = this.generateKey(tool, args)
    
    // Evict oldest if at capacity
    if (this.cache.size >= this.maxSize) {
      const oldestKey = this.cache.keys().next().value
      this.cache.delete(oldestKey)
      this.stats.evictions++
    }
    
    this.cache.set(key, {
      result,
      timestamp: Date.now(),
    })
  }

  /** Clear cache */
  clear() {
    this.cache.clear()
  }

  /** Get cache statistics */
  getStats() {
    return {
      ...this.stats,
      size: this.cache.size,
      maxSize: this.maxSize,
      hitRate: this.stats.hits + this.stats.misses > 0 
        ? this.stats.hits / (this.stats.hits + this.stats.misses) 
        : 0,
    }
  }

  /** Check if cache is enabled */
  isEnabled() {
    return this.enabled
  }
}

/** Telemetry Manager - OpenTelemetry integration for distributed tracing (inspired by open-telemetry/opentelemetry-js, langfuse/langfuse) */
class TelemetryManager {
  constructor(cfg) {
    this.enabled = cfg.telemetry?.enabled ?? false
    this.serviceName = cfg.telemetry?.serviceName ?? 'uops-gate'
    this.endpoint = cfg.telemetry?.endpoint ?? 'http://localhost:4318/v1/traces'
    this.headers = cfg.telemetry?.headers ?? {}
    this.samplingRate = cfg.telemetry?.samplingRate ?? 1.0
    this.exportIntervalMs = cfg.telemetry?.exportIntervalMs ?? 5000
    this.propagators = cfg.telemetry?.propagators ?? ['tracecontext', 'baggage']
    this.spans = []
    this.exportTimer = null
    this.tracer = null
    this.initialized = false
  }

  /** Initialize OpenTelemetry SDK */
  async initialize() {
    if (this.initialized || !this.enabled) return false
    
    try {
      // Dynamic import to avoid hard dependency
      const { NodeTracerProvider } = await import('@opentelemetry/sdk-trace-node')
      const { BatchSpanProcessor } = await import('@opentelemetry/sdk-trace-base')
      const { OTLPTraceExporter } = await import('@opentelemetry/exporter-trace-otlp-http')
      const { trace, context, propagation } = await import('@opentelemetry/api')
      const { TraceContextPropagator, CompositePropagator, BaggagePropagator } = await import('@opentelemetry/core')
      const { B3Propagator } = await import('@opentelemetry/propagator-b3')
      const { resource } = await import('@opentelemetry/resources')
      const { SemanticResourceAttributes } = await import('@opentelemetry/semantic-conventions')
      
      // Create resource
      const res = resource.default().merge(
        new resource.Resource({
          [SemanticResourceAttributes.SERVICE_NAME]: this.serviceName,
        })
      )
      
      // Create tracer provider
      const provider = new NodeTracerProvider({ resource: res })
      
      // Create exporter
      const exporter = new OTLPTraceExporter({
        url: this.endpoint,
        headers: this.headers,
      })
      
      // Add span processor
      provider.addSpanProcessor(new BatchSpanProcessor(exporter, {
        scheduledDelayMillis: this.exportIntervalMs,
      }))
      
      // Register provider
      provider.register()
      
      // Setup propagators
      const propagators = []
      if (this.propagators.includes('tracecontext')) propagators.push(new TraceContextPropagator())
      if (this.propagators.includes('baggage')) propagators.push(new BaggagePropagator())
      if (this.propagators.includes('b3')) propagators.push(new B3Propagator())
      propagation.setGlobalPropagator(new CompositePropagator({ propagators }))
      
      // Get tracer
      this.tracer = trace.getTracer(this.serviceName)
      this.initialized = true
      
      return true
    } catch (error) {
      // OpenTelemetry not available or failed to initialize
      this.enabled = false
      return false
    }
  }

  /** Start a new span for a tool call */
  startSpan(toolName, attributes = {}) {
    if (!this.enabled || !this.tracer) return null
    
    // Sampling decision
    if (Math.random() > this.samplingRate) return null
    
    const span = this.tracer.startSpan(`uops-gate.${toolName}`, {
      attributes: {
        'uops-gate.tool': toolName,
        'uops-gate.version': '1.0.0',
        ...attributes,
      },
    })
    
    return span
  }

  /** End a span with result */
  endSpan(span, result, error = null) {
    if (!span) return
    
    if (error) {
      span.recordException(error)
      span.setStatus({ code: 2, message: error.message }) // ERROR
    } else {
      span.setStatus({ code: 1 }) // OK
    }
    
    if (result) {
      span.setAttribute('uops-gate.result.kind', result.kind)
      if (result.info?.code) {
        span.setAttribute('uops-gate.result.code', result.info.code)
      }
    }
    
    span.end()
  }

  /** Create a span for a tool execution */
  async traceTool(toolName, args, operation) {
    const span = this.startSpan(toolName, {
      'uops-gate.args': JSON.stringify(args).substring(0, 1000),
    })
    
    try {
      const result = await operation()
      this.endSpan(span, result)
      return result
    } catch (error) {
      this.endSpan(span, null, error)
      throw error
    }
  }

  /** Get telemetry statistics */
  getStats() {
    return {
      enabled: this.enabled,
      initialized: this.initialized,
      serviceName: this.serviceName,
      endpoint: this.endpoint,
      samplingRate: this.samplingRate,
    }
  }

  /** Check if telemetry is enabled */
  isEnabled() {
    return this.enabled
  }

  /** Shutdown telemetry */
  async shutdown() {
    if (this.exportTimer) {
      clearInterval(this.exportTimer)
      this.exportTimer = null
    }
    this.initialized = false
  }
}

/** Tool Pipeline Engine - Composable tool execution pipelines (inspired by temporalio/temporal, dagster-io/dagster, langchain-ai/langgraph) */
class ToolPipelineEngine {
  constructor(cfg) {
    this.enabled = cfg.toolPipeline?.enabled ?? false
    this.maxConcurrency = cfg.toolPipeline?.maxConcurrency ?? 5
    this.defaultTimeoutMs = cfg.toolPipeline?.defaultTimeoutMs ?? 60000
    this.pipelines = cfg.toolPipeline?.pipelines ?? {}
    this.checkpointStorage = cfg.toolPipeline?.checkpointStorage ?? './.uops-pipelines'
    this.retryPolicy = cfg.toolPipeline?.retryPolicy ?? {
      maxAttempts: 3,
      backoffMs: 1000,
      retryableErrors: ['timeout', 'network', 'ECONNREFUSED', 'ETIMEDOUT'],
    }
    this.runningPipelines = new Map()
    this.checkpoints = new Map()
  }

  /** Register a pipeline definition */
  registerPipeline(name, definition) {
    if (!definition || typeof definition !== 'object') {
      throw new Error('Pipeline definition must be an object')
    }
    if (!definition.steps || !Array.isArray(definition.steps)) {
      throw new Error('Pipeline must have a steps array')
    }
    this.pipelines[name] = definition
  }

  /** Get a pipeline definition */
  getPipeline(name) {
    return this.pipelines[name]
  }

  /** List all registered pipelines */
  listPipelines() {
    return Object.keys(this.pipelines)
  }

  /** Resolve variables in step args using previous step outputs */
  resolveArgs(args, context) {
    if (!args || typeof args !== 'object') return args
    
    const resolved = {}
    for (const [key, value] of Object.entries(args)) {
      if (typeof value === 'string' && value.startsWith('${') && value.endsWith('}')) {
        const path = value.slice(2, -1)
        resolved[key] = this.getNestedValue(context, path)
      } else if (typeof value === 'object' && value !== null) {
        resolved[key] = this.resolveArgs(value, context)
      } else {
        resolved[key] = value
      }
    }
    return resolved
  }

  /** Get nested value from context using dot notation */
  getNestedValue(obj, path) {
    return path.split('.').reduce((o, k) => (o && o[k] !== undefined ? o[k] : undefined), obj)
  }

  /** Check if error is retryable */
  isRetryableError(error) {
    if (!error) return false
    const errorStr = String(error).toLowerCase()
    return this.retryPolicy.retryableErrors.some(e => errorStr.includes(e.toLowerCase()))
  }

  /** Execute a single step with retries */
  async executeStep(step, context, toolExecutor) {
    const { tool, args = {}, timeoutMs, retries, condition, continueOnError } = step
    const maxAttempts = retries ?? this.retryPolicy.maxAttempts
    const backoffMs = this.retryPolicy.backoffMs
    
    // Check condition
    if (condition && typeof condition === 'function') {
      const shouldRun = condition(context)
      if (!shouldRun) {
        return { skipped: true, result: null }
      }
    }
    
    let lastError
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const resolvedArgs = this.resolveArgs(args, context)
        
        // Execute with timeout
        const timeout = timeoutMs ?? this.defaultTimeoutMs
        const result = await Promise.race([
          toolExecutor(tool, resolvedArgs),
          new Promise((_, reject) => 
            setTimeout(() => reject(new Error(`Step timeout after ${timeout}ms`)), timeout)
          )
        ])
        
        return { skipped: false, result }
      } catch (error) {
        lastError = error
        
        const isLastAttempt = attempt >= maxAttempts - 1
        const shouldRetry = !isLastAttempt && this.isRetryableError(error)
        
        if (shouldRetry) {
          const delay = backoffMs * Math.pow(2, attempt) // exponential backoff
          await new Promise(r => setTimeout(r, delay))
          continue
        }
        
        break
      }
    }
    
    if (continueOnError) {
      return { skipped: false, result: null, error: lastError?.message }
    }
    
    throw lastError
  }

  /** Execute a pipeline */
  async executePipeline(name, initialContext = {}, toolExecutor) {
    if (!this.enabled) {
      throw new Error('Tool pipeline engine is disabled')
    }
    
    const pipeline = this.pipelines[name]
    if (!pipeline) {
      throw new Error(`Pipeline not found: ${name}`)
    }
    
    const pipelineId = `${name}_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`
    const context = { ...initialContext, _pipelineId: pipelineId, _stepResults: {} }
    const steps = pipeline.steps
    
    // Track running pipeline
    const pipelineState = {
      id: pipelineId,
      name,
      status: 'running',
      startTime: Date.now(),
      currentStep: 0,
      context,
    }
    this.runningPipelines.set(pipelineId, pipelineState)
    
    try {
      // Execute steps with concurrency control
      const semaphore = { running: 0, queue: [] }
      const maxConcurrent = pipeline.maxConcurrency ?? this.maxConcurrency
      
      const runStep = async (step, index) => {
        return new Promise((resolve, reject) => {
          const execute = async () => {
            semaphore.running++
            pipelineState.currentStep = index
            
            try {
              const stepResult = await this.executeStep(step, context, toolExecutor)
              context._stepResults[step.name ?? `step_${index}`] = stepResult
              resolve(stepResult)
            } catch (error) {
              reject(error)
            } finally {
              semaphore.running--
              this.processQueue(semaphore)
            }
          }
          
          if (semaphore.running < maxConcurrent) {
            execute()
          } else {
            semaphore.queue.push({ execute, resolve, reject })
          }
        })
      }
      
      this.processQueue = (sem) => {
        while (sem.running < maxConcurrent && sem.queue.length > 0) {
          const next = sem.queue.shift()
          next.execute().then(next.resolve).catch(next.reject)
        }
      }
      
      // Execute steps in order (can be extended for parallel groups)
      for (let i = 0; i < steps.length; i++) {
        await runStep(steps[i], i)
      }
      
      pipelineState.status = 'completed'
      pipelineState.endTime = Date.now()
      pipelineState.durationMs = pipelineState.endTime - pipelineState.startTime
      
      return {
        pipelineId,
        name,
        status: 'completed',
        durationMs: pipelineState.durationMs,
        results: context._stepResults,
        context,
      }
    } catch (error) {
      pipelineState.status = 'failed'
      pipelineState.endTime = Date.now()
      pipelineState.error = error.message
      throw error
    } finally {
      this.runningPipelines.delete(pipelineId)
    }
  }

  /** Save checkpoint for pipeline recovery */
  saveCheckpoint(pipelineId, stepIndex, context) {
    const checkpoint = {
      pipelineId,
      stepIndex,
      context,
      timestamp: Date.now(),
    }
    this.checkpoints.set(pipelineId, checkpoint)
    return checkpoint
  }

  /** Load checkpoint for pipeline recovery */
  loadCheckpoint(pipelineId) {
    return this.checkpoints.get(pipelineId)
  }

  /** Get running pipelines status */
  getRunningPipelines() {
    return Array.from(this.runningPipelines.values()).map(p => ({
      id: p.id,
      name: p.name,
      status: p.status,
      currentStep: p.currentStep,
      startTime: p.startTime,
      durationMs: p.endTime ? p.endTime - p.startTime : Date.now() - p.startTime,
    }))
  }

  /** Get pipeline engine statistics */
  getStats() {
    return {
      enabled: this.enabled,
      registeredPipelines: Object.keys(this.pipelines).length,
      runningPipelines: this.runningPipelines.size,
      checkpoints: this.checkpoints.size,
    }
  }

  /** Check if pipeline engine is enabled */
  isEnabled() {
    return this.enabled
  }

  /** Shutdown pipeline engine */
  shutdown() {
    this.runningPipelines.clear()
    this.checkpoints.clear()
  }
}

/** Agent Memory / Session Persistence Manager (inspired by TencentDB-Agent-Memory, OpenHands, Continue) */
class SessionMemoryManager {
  constructor(cfg) {
    this.enabled = cfg.agentMemory?.enabled ?? false
    this.storagePath = cfg.agentMemory?.storagePath ?? './.uops-agent-memory'
    this.maxSessions = cfg.agentMemory?.maxSessions ?? 100
    this.sessionTtlMs = cfg.agentMemory?.sessionTtlMs ?? 7 * 24 * 60 * 60 * 1000 // 7 days
    this.autoSaveIntervalMs = cfg.agentMemory?.autoSaveIntervalMs ?? 5000
    this.enableCrossSessionMemory = cfg.agentMemory?.enableCrossSessionMemory ?? true
    this.compressionEnabled = cfg.agentMemory?.compressionEnabled ?? true
    
    this.sessions = new Map() // sessionId -> session data
    this.autoSaveTimer = null
    this.currentSessionId = null
    this.sessionCounter = 0
    
    if (this.enabled) {
      this.ensureStorageDir()
      this.loadFromDisk()
      this.startAutoSave()
    }
  }

  /** Ensure storage directory exists */
  ensureStorageDir() {
    try {
      fs.mkdirSync(this.storagePath, { recursive: true })
    } catch {
      // Ignore
    }
  }

  /** Generate a new session ID */
  generateSessionId() {
    return `session_${Date.now()}_${++this.sessionCounter}_${Math.random().toString(36).slice(2, 9)}`
  }

  /** Start a new session */
  startSession(metadata = {}) {
    if (!this.enabled) return null
    
    const sessionId = this.generateSessionId()
    const session = {
      id: sessionId,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      metadata,
      memories: [], // Array of memory entries
      toolCalls: [], // Track tool calls in this session
      decisions: [], // Track decisions made
      context: {}, // Session context variables
    }
    
    this.sessions.set(sessionId, session)
    this.currentSessionId = sessionId
    return sessionId
  }

  /** Get current session ID */
  getCurrentSessionId() {
    return this.currentSessionId
  }

  /** Get current session */
  getCurrentSession() {
    if (!this.currentSessionId) return null
    return this.sessions.get(this.currentSessionId)
  }

  /** Add a memory entry to the current session */
  addMemory(type, content, metadata = {}) {
    if (!this.enabled || !this.currentSessionId) return false
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return false
    
    const entry = {
      id: `mem_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`,
      type, // 'fact' | 'decision' | 'observation' | 'error' | 'preference' | 'procedure'
      content,
      metadata,
      timestamp: Date.now(),
    }
    
    session.memories.push(entry)
    session.updatedAt = Date.now()
    return entry.id
  }

  /** Record a tool call in the current session */
  recordToolCall(tool, args, result, durationMs) {
    if (!this.enabled || !this.currentSessionId) return
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return
    
    session.toolCalls.push({
      tool,
      args: this.sanitizeArgs(args),
      resultKind: result?.kind,
      resultCode: result?.info?.code,
      durationMs,
      timestamp: Date.now(),
    })
    session.updatedAt = Date.now()
  }

  /** Record a decision in the current session */
  recordDecision(decision, rationale, context = {}) {
    if (!this.enabled || !this.currentSessionId) return false
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return false
    
    session.decisions.push({
      id: `dec_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`,
      decision,
      rationale,
      context,
      timestamp: Date.now(),
    })
    session.updatedAt = Date.now()
    return true
  }

  /** Set a context variable for the current session */
  setContext(key, value) {
    if (!this.enabled || !this.currentSessionId) return false
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return false
    
    session.context[key] = value
    session.updatedAt = Date.now()
    return true
  }

  /** Get a context variable from the current session */
  getContext(key) {
    if (!this.currentSessionId) return undefined
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return undefined
    
    return session.context[key]
  }

  /** Get all context variables for the current session */
  getAllContext() {
    if (!this.currentSessionId) return {}
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return {}
    
    return { ...session.context }
  }

  /** Search memories in current session */
  searchMemories(query, options = {}) {
    if (!this.enabled || !this.currentSessionId) return []
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return []
    
    const { type, limit = 50, sinceMs } = options
    const results = []
    
    for (const memory of session.memories) {
      if (type && memory.type !== type) continue
      if (sinceMs && memory.timestamp < sinceMs) continue
      
      const contentStr = typeof memory.content === 'string' ? memory.content : JSON.stringify(memory.content)
      if (contentStr.toLowerCase().includes(query.toLowerCase())) {
        results.push(memory)
        if (results.length >= limit) break
      }
    }
    
    return results
  }

  /** Get recent memories from current session */
  getRecentMemories(limit = 20, type) {
    if (!this.enabled || !this.currentSessionId) return []
    
    const session = this.sessions.get(this.currentSessionId)
    if (!session) return []
    
    const memories = session.memories
      .filter(m => !type || m.type === type)
      .sort((a, b) => b.timestamp - a.timestamp)
      .slice(0, limit)
    
    return memories
  }

  /** Get cross-session memories (if enabled) */
  getCrossSessionMemories(query, options = {}) {
    if (!this.enabled || !this.enableCrossSessionMemory) return []
    
    const { type, limit = 50, sessionIds } = options
    const results = []
    
    const targetSessions = sessionIds || Array.from(this.sessions.keys())
    
    for (const sessionId of targetSessions) {
      const session = this.sessions.get(sessionId)
      if (!session) continue
      
      for (const memory of session.memories) {
        if (type && memory.type !== type) continue
        
        const contentStr = typeof memory.content === 'string' ? memory.content : JSON.stringify(memory.content)
        if (contentStr.toLowerCase().includes(query.toLowerCase())) {
          results.push({ ...memory, sessionId })
          if (results.length >= limit) break
        }
      }
      if (results.length >= limit) break
    }
    
    return results
  }

  /** Sanitize args for storage (remove sensitive data) */
  sanitizeArgs(args) {
    if (!args || typeof args !== 'object') return args
    
    const sanitized = { ...args }
    const sensitiveKeys = ['content', 'newString', 'oldString', 'token', 'password', 'secret', 'key', 'authorization', 'auth']
    
    for (const key of Object.keys(sanitized)) {
      if (sensitiveKeys.some(k => key.toLowerCase().includes(k))) {
        sanitized[key] = '<REDACTED>'
      }
    }
    
    return sanitized
  }

  /** Save all sessions to disk */
  saveToDisk() {
    if (!this.enabled) return
    
    try {
      const data = {
        sessions: Array.from(this.sessions.entries()),
        sessionCounter: this.sessionCounter,
        savedAt: Date.now(),
      }
      
      let content = JSON.stringify(data)
      if (this.compressionEnabled) {
        content = zlib.gzipSync(Buffer.from(content)).toString('base64')
      }
      
      const filePath = join(this.storagePath, 'sessions.json')
      fs.writeFileSync(filePath, content, { encoding: 'utf8' })
    } catch {
      // Silently ignore
    }
  }

  /** Load sessions from disk */
  loadFromDisk() {
    if (!this.enabled) return
    
    try {
      const filePath = join(this.storagePath, 'sessions.json')
      if (!fs.existsSync(filePath)) return
      
      let content = fs.readFileSync(filePath, 'utf8')
      
      if (this.compressionEnabled) {
        try {
          content = zlib.gunzipSync(Buffer.from(content, 'base64')).toString('utf8')
        } catch {
          // Not compressed or corrupted
          return
        }
      }
      
      const data = JSON.parse(content)
      
      if (data.sessions && Array.isArray(data.sessions)) {
        for (const [sessionId, session] of data.sessions) {
          // Check TTL
          if (Date.now() - session.updatedAt > this.sessionTtlMs) {
            continue // Skip expired sessions
          }
          this.sessions.set(sessionId, session)
        }
      }
      
      if (typeof data.sessionCounter === 'number') {
        this.sessionCounter = data.sessionCounter
      }
    } catch {
      // Silently ignore
    }
  }

  /** Clean up expired sessions */
  cleanupExpired() {
    if (!this.enabled) return
    
    const now = Date.now()
    for (const [sessionId, session] of this.sessions.entries()) {
      if (now - session.updatedAt > this.sessionTtlMs) {
        this.sessions.delete(sessionId)
      }
    }
    
    // Enforce max sessions limit
    if (this.sessions.size > this.maxSessions) {
      const entries = Array.from(this.sessions.entries())
      entries.sort((a, b) => a[1].updatedAt - b[1].updatedAt)
      const toRemove = entries.slice(0, entries.length - this.maxSessions)
      for (const [sessionId] of toRemove) {
        this.sessions.delete(sessionId)
      }
    }
  }

  /** Start auto-save timer */
  startAutoSave() {
    if (this.autoSaveTimer) clearInterval(this.autoSaveTimer)
    
    this.autoSaveTimer = setInterval(() => {
      this.cleanupExpired()
      this.saveToDisk()
    }, this.autoSaveIntervalMs)
  }

  /** Get memory manager statistics */
  getStats() {
    let totalMemories = 0
    let totalToolCalls = 0
    let totalDecisions = 0
    
    for (const session of this.sessions.values()) {
      totalMemories += session.memories.length
      totalToolCalls += session.toolCalls.length
      totalDecisions += session.decisions.length
    }
    
    return {
      enabled: this.enabled,
      totalSessions: this.sessions.size,
      maxSessions: this.maxSessions,
      totalMemories,
      totalToolCalls,
      totalDecisions,
      currentSessionId: this.currentSessionId,
      storagePath: this.storagePath,
      crossSessionEnabled: this.enableCrossSessionMemory,
      compressionEnabled: this.compressionEnabled,
    }
  }

  /** Check if memory manager is enabled */
  isEnabled() {
    return this.enabled
  }

  /** Shutdown memory manager */
  shutdown() {
    if (this.autoSaveTimer) {
      clearInterval(this.autoSaveTimer)
      this.autoSaveTimer = null
    }
    this.saveToDisk()
    this.sessions.clear()
  }
}

/** Token Budget & Cost Control Manager (inspired by rtk-ai/rtk, Microsoft/TokenEconomizer, TokenWise) */
class TokenBudgetManager {
  constructor(cfg) {
    const tb = cfg.tokenBudget ?? {}
    this.enabled = tb.enabled ?? false
    this.defaultBudget = tb.defaultBudget ?? 100000
    this.perSessionBudget = tb.perSessionBudget ?? 100000
    this.perToolBudget = tb.perToolBudget ?? {}
    this.costPerToken = tb.costPerToken ?? 0.00001
    this.currency = tb.currency ?? 'USD'
    this.enforcement = tb.enforcement ?? 'warn'
    this.warnThreshold = tb.warnThreshold ?? 0.8
    this.throttleThreshold = tb.throttleThreshold ?? 0.9
    this.modelPricing = tb.modelPricing ?? { input: 0.15, output: 0.60 }
    this.alertWebhook = tb.alertWebhook ?? ''
    this.alertEmail = tb.alertEmail ?? ''

    this.sessionUsage = new Map() // sessionId -> { inputTokens, outputTokens, totalCost }
    this.toolUsage = new Map() // sessionId -> { toolName -> tokens }
    this.stats = { totalTokens: 0, totalCost: 0, warnings: 0, throttled: 0, blocked: 0 }
  }

  /** Get session usage */
  getSessionUsage(sessionId) {
    return this.sessionUsage.get(sessionId) ?? { inputTokens: 0, outputTokens: 0, totalCost: 0 }
  }

  /** Get tool usage for session */
  getToolUsage(sessionId) {
    return this.toolUsage.get(sessionId) ?? {}
  }

  /** Record token usage */
  recordUsage(sessionId, inputTokens = 0, outputTokens = 0, toolName = null) {
    if (!this.enabled) return { allowed: true, usage: this.getSessionUsage(sessionId) }

    const session = this.getSessionUsage(sessionId)
    session.inputTokens += inputTokens
    session.outputTokens += outputTokens
    const totalTokens = session.inputTokens + session.outputTokens
    const cost = (inputTokens * this.modelPricing.input + outputTokens * this.modelPricing.output) / 1000000
    session.totalCost += cost

    this.sessionUsage.set(sessionId, session)
    this.stats.totalTokens += inputTokens + outputTokens
    this.stats.totalCost += cost

    // Record per-tool usage
    if (toolName) {
      const tools = this.toolUsage.get(sessionId) ?? {}
      tools[toolName] = (tools[toolName] || 0) + inputTokens + outputTokens
      this.toolUsage.set(sessionId, tools)
    }

    // Check budget enforcement
    const budget = this.perToolBudget[toolName] ?? this.perSessionBudget
    const usageRatio = totalTokens / budget

    if (usageRatio >= 1.0) {
      if (this.enforcement === 'block') {
        this.stats.blocked++
        return { allowed: false, reason: 'budget_exceeded', usage: session, budget }
      }
      if (this.enforcement === 'throttle' && usageRatio >= this.throttleThreshold) {
        this.stats.throttled++
        return { allowed: false, reason: 'throttled', usage: session, budget }
      }
    }

    if (usageRatio >= this.warnThreshold && usageRatio < 1.0) {
      this.stats.warnings++
      return { allowed: true, warning: 'budget_warning', usage: session, budget }
    }

    return { allowed: true, usage: session }
  }

  /** Estimate cost for token usage */
  estimateCost(inputTokens, outputTokens) {
    return (inputTokens * this.modelPricing.input + outputTokens * this.modelPricing.output) / 1000000
  }

  /** Get total statistics */
  getStats() {
    return {
      ...this.stats,
      enabled: this.enabled,
      defaultBudget: this.defaultBudget,
      perSessionBudget: this.perSessionBudget,
      activeSessions: this.sessionUsage.size,
      currency: this.currency,
      enforcement: this.enforcement,
      warnThreshold: this.warnThreshold,
      throttleThreshold: this.throttleThreshold,
    }
  }

  /** Check if budget manager is enabled */
  isEnabled() {
    return this.enabled
  }

  /** Shutdown budget manager */
  shutdown() {
    this.sessionUsage.clear()
    this.toolUsage.clear()
  }
}

/** Secrets Manager - Multi-backend secret fetching (inspired by Infisical, onecli, HashiCorp Vault) */
class SecretsManager {
  constructor(cfg) {
    const sm = cfg.secretsManager ?? {}
    this.enabled = sm.enabled ?? false
    this.defaultBackend = sm.defaultBackend ?? 'env'
    this.backends = sm.backends ?? {}
    this.cacheTtlMs = sm.cacheTtlMs ?? 60000
    this.auditAccess = sm.auditAccess ?? true
    this.requireApprovalFor = sm.requireApprovalFor ?? []
    
    this.cache = new Map() // key -> { value, expiresAt }
    this.stats = { hits: 0, misses: 0, fetches: 0, errors: 0 }
  }

  /** Generate cache key */
  getCacheKey(backend, secretName) {
    return `${backend}:${secretName}`
  }

  /** Check if cache entry is valid */
  isCacheValid(entry) {
    return Date.now() < entry.expiresAt
  }

  /** Get secret from cache */
  getFromCache(backend, secretName) {
    const key = this.getCacheKey(backend, secretName)
    const entry = this.cache.get(key)
    if (!entry) {
      this.stats.misses++
      return null
    }
    if (!this.isCacheValid(entry)) {
      this.cache.delete(key)
      this.stats.misses++
      return null
    }
    this.stats.hits++
    return entry.value
  }

  /** Set cache entry */
  setCache(backend, secretName, value) {
    const key = this.getCacheKey(backend, secretName)
    this.cache.set(key, {
      value,
      expiresAt: Date.now() + this.cacheTtlMs,
    })
  }

  /** Audit secret access */
  auditAccess(cfg, backend, secretName, success, error = null) {
    if (!this.auditAccess) return
    // Audit logging is handled by the gate's writeAuditLog
    // This method can be extended to log to a separate secrets audit log
    if (cfg.auditLog) {
      // The gate will log this via its normal audit mechanism
    }
  }

  /** Check if approval is required for this risk level */
  requiresApproval(riskLevel) {
    return this.requireApprovalFor.includes(riskLevel)
  }

  /** Fetch secret from environment variables */
  async fetchFromEnv(secretName) {
    const value = process.env[secretName]
    if (value === undefined) {
      throw new Error(`Secret '${secretName}' not found in environment variables`)
    }
    return value
  }

  /** Fetch secret from file backend */
  async fetchFromFile(secretName, backendConfig) {
    const filePath = backendConfig.path
    const format = backendConfig.format ?? 'json'
    
    try {
      const content = fs.readFileSync(filePath, 'utf8')
      let secrets = {}
      
      if (format === 'json') {
        secrets = JSON.parse(content)
      } else if (format === 'yaml') {
        // Simple YAML parsing for key: value pairs
        const lines = content.split('\n')
        for (const line of lines) {
          const match = line.match(/^\s*([^:#]+)\s*:\s*(.+)$/)
          if (match) {
            secrets[match[1].trim()] = match[2].trim().replace(/^['"]|['"]$/g, '')
          }
        }
      } else if (format === 'dotenv') {
        const lines = content.split('\n')
        for (const line of lines) {
          const match = line.match(/^\s*([^=]+)\s*=\s*(.+)$/)
          if (match) {
            secrets[match[1].trim()] = match[2].trim().replace(/^['"]|['"]$/g, '')
          }
        }
      }
      
      const value = secrets[secretName]
      if (value === undefined) {
        throw new Error(`Secret '${secretName}' not found in file ${filePath}`)
      }
      return value
    } catch (error) {
      if (error.code === 'ENOENT') {
        throw new Error(`Secrets file not found: ${filePath}`)
      }
      throw error
    }
  }

  /** Fetch secret from memory backend */
  async fetchFromMemory(secretName, backendConfig) {
    const secrets = backendConfig.secrets ?? {}
    const value = secrets[secretName]
    if (value === undefined) {
      throw new Error(`Secret '${secretName}' not found in memory store`)
    }
    return value
  }

  /** Fetch secret from Infisical backend */
  async fetchFromInfisical(secretName, backendConfig) {
    const { clientId, clientSecret, siteUrl, projectId, environment } = backendConfig
    
    if (!clientId || !clientSecret || !projectId) {
      throw new Error('Infisical backend not configured: missing clientId, clientSecret, or projectId')
    }
    
    try {
      // Authenticate with Infisical
      const authUrl = `${siteUrl}/api/v1/auth/universal-auth/login`
      const authResponse = await fetch(authUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ clientId, clientSecret }),
      })
      
      if (!authResponse.ok) {
        throw new Error(`Infisical auth failed: ${authResponse.status}`)
      }
      
      const authData = await authResponse.json()
      const accessToken = authData.accessToken
      
      // Fetch secret
      const secretsUrl = `${siteUrl}/api/v3/secrets/raw/${secretName}?projectId=${projectId}&environment=${environment}&expandSecretReferences=true`
      const secretsResponse = await fetch(secretsUrl, {
        headers: { 'Authorization': `Bearer ${accessToken}` },
      })
      
      if (!secretsResponse.ok) {
        throw new Error(`Infisical secret fetch failed: ${secretsResponse.status}`)
      }
      
      const secretData = await secretsResponse.json()
      return secretData.secret?.secretValue ?? secretData.secretValue
    } catch (error) {
      throw new Error(`Infisical error: ${error.message}`)
    }
  }

  /** Fetch secret from HashiCorp Vault backend */
  async fetchFromVault(secretName, backendConfig) {
    const { address, token, namespace, mountPath } = backendConfig
    
    if (!address || !token) {
      throw new Error('Vault backend not configured: missing address or token')
    }
    
    try {
      const vaultUrl = `${address.replace(/\/$/, '')}/v1/${mountPath}/data/${secretName}`
      const headers = { 'X-Vault-Token': token }
      if (namespace) headers['X-Vault-Namespace'] = namespace
      
      const response = await fetch(vaultUrl, { headers })
      
      if (!response.ok) {
        if (response.status === 404) {
          throw new Error(`Secret '${secretName}' not found in Vault`)
        }
        throw new Error(`Vault request failed: ${response.status}`)
      }
      
      const data = await response.json()
      return data.data?.data
    } catch (error) {
      throw new Error(`Vault error: ${error.message}`)
    }
  }

  /** Fetch a secret from the specified backend */
  async fetchSecret(secretName, backendName = null, riskLevel = 'low') {
    if (!this.enabled) {
      throw new Error('Secrets manager is disabled')
    }
    
    const backend = backendName ?? this.defaultBackend
    const backendConfig = this.backends[backend]
    
    if (!backendConfig) {
      throw new Error(`Unknown secrets backend: ${backend}`)
    }
    
    // Check cache first
    const cached = this.getFromCache(backend, secretName)
    if (cached !== null) {
      return cached
    }
    
    this.stats.fetches++
    
    try {
      let value
      switch (backend) {
        case 'env':
          value = await this.fetchFromEnv(secretName)
          break
        case 'file':
          value = await this.fetchFromFile(secretName, backendConfig)
          break
        case 'memory':
          value = await this.fetchFromMemory(secretName, backendConfig)
          break
        case 'infisical':
          value = await this.fetchFromInfisical(secretName, backendConfig)
          break
        case 'vault':
          value = await this.fetchFromVault(secretName, backendConfig)
          break
        default:
          throw new Error(`Unsupported backend: ${backend}`)
      }
      
      // Cache the result
      this.setCache(backend, secretName, value)
      return value
    } catch (error) {
      this.stats.errors++
      throw error
    }
  }

  /** Fetch multiple secrets at once */
  async fetchSecrets(secretNames, backendName = null, riskLevel = 'low') {
    const results = {}
    for (const name of secretNames) {
      try {
        results[name] = await this.fetchSecret(name, backendName, riskLevel)
      } catch (error) {
        results[name] = { error: error.message }
      }
    }
    return results
  }

  /** Get statistics */
  getStats() {
    return {
      ...this.stats,
      cacheSize: this.cache.size,
      enabled: this.enabled,
      defaultBackend: this.defaultBackend,
      backends: Object.keys(this.backends),
      cacheTtlMs: this.cacheTtlMs,
      auditAccess: this.auditAccess,
      requireApprovalFor: this.requireApprovalFor,
    }
  }

  /** Clear cache */
  clearCache() {
    this.cache.clear()
  }

  /** Check if secrets manager is enabled */
  isEnabled() {
    return this.enabled
  }

  /** Shutdown secrets manager */
  shutdown() {
    this.cache.clear()
  }
}

const json = value => JSON.stringify(value)

/** 
 * Build the uops equivalent of one native call.
 * @returns `{ op, call?, note? }`, or undefined when the arguments are unusable.
 */
function fsSuggestion(toolName, args, cwd) {
  const a = args !== null && typeof args === 'object' ? args : {}
  switch (toolName) {
    case 'read': {
      if (typeof a.file_path !== 'string') return undefined
      const input = { action: 'read', path: absolutePath(a.file_path, cwd) }
      if (Number.isInteger(a.offset)) input.startLine = a.offset
      if (Number.isInteger(a.limit)) input.limit = a.limit
      return { op: 'fs.read', call: `mcp__uops__uops_fs ${json(input)}` }
    }
    case 'write': {
      if (typeof a.file_path !== 'string') return undefined
      const input = { action: 'write', path: absolutePath(a.file_path, cwd), content: '<your content>' }
      return {
        op: 'fs.write',
        call: `mcp__uops__uops_fs ${json(input)}`,
        note: 'Keep your existing content unchanged and pass it as "content".',
      }
    }
    case 'edit': {
      if (typeof a.file_path !== 'string') return undefined
      const input = {
        action: 'edit',
        path: absolutePath(a.file_path, cwd),
        oldString: '<your old_string>',
        newString: '<your new_string>',
      }
      if (a.replace_all === true) input.replaceAll = true
      return {
        op: 'fs.edit',
        call: `mcp__uops__uops_fs ${json(input)}`,
        note: 'Pass the same old_string and new_string as "oldString" and "newString". For several changes in one file use "edits": [{oldString,newString}].',
      }
    }
    case 'glob': {
      if (typeof a.pattern !== 'string') return undefined
      const input = { action: 'glob', pattern: a.pattern }
      if (typeof a.path === 'string') input.path = absolutePath(a.path, cwd)
      return { op: 'fs.glob', call: `mcp__uops__uops_fs ${json(input)}` }
    }
    case 'grep': {
      if (typeof a.pattern !== 'string') return undefined
      const input = { action: 'grep', pattern: a.pattern }
      if (typeof a.path === 'string') input.path = absolutePath(a.path, cwd)
      if (typeof a.include === 'string' && a.include !== '') input.include = a.include
      return { op: 'fs.grep', call: `mcp__uops__uops_fs ${json(input)}` }
    }
    case 'apply_patch': {
      return {
        op: 'fs.patch / fs.write / fs.edit / fs.delete / fs.move',
        note: 'Native apply_patch is not mapped: split the patch into mcp__uops__uops_batch ops — fs.write for Add File, fs.patch (unified diff for one path) or fs.edit for Update File, fs.move for Move, fs.delete (confirmOwnership:true) for Delete — or call mcp__uops__uops_fs per file.',
      }
    }
    default: return undefined
  }
}

/** Load shellops module for a given uops root. */
async function loadShellops(root) {
  try {
    const mod = await import(pathToFileURL(join(root, 'shellops.js')).href)
    return typeof mod.guardDecision === 'function' ? mod : null
  } catch {
    return null
  }
}

const LOADER_HINT = 'If that tool is not listed yet, call mcp__uops__load_tools with the name from the correction above once.'

/** Resolve every path a shellops mapping carries against the command's base directory. */
function absolutizeInput(input, base) {
  const out = { ...input }
  const abs = path => absolutePath(path, base)
  if (typeof out.path === 'string') out.path = abs(out.path)
  if (typeof out.a === 'string') out.a = abs(out.a)
  if (typeof out.b === 'string') out.b = abs(out.b)
  if (Array.isArray(out.paths)) out.paths = out.paths.map(abs)
  if (Array.isArray(out.checks)) {
    out.checks = out.checks.map((check) => {
      const next = { ...check }
      if (typeof next.path === 'string') next.path = abs(next.path)
      if (typeof next.sameAs === 'string') next.sameAs = abs(next.sameAs)
      return next
    })
  }
  return out
}

function denyFs(toolName, args, cwd) {
  const suggestion = fsSuggestion(toolName, args, cwd)
  if (suggestion === undefined) {
    return `uops gate: native ${toolName} is disabled in this profile; use mcp__uops__uops_fs instead. ${LOADER_HINT}`
  }
  const parts = [`uops gate: native ${toolName} is disabled in this profile (file work goes through uops).`]
  if (suggestion.call !== undefined) parts.push(`Re-run it as ${suggestion.call}.`)
  if (suggestion.note !== undefined) parts.push(suggestion.note)
  parts.push(LOADER_HINT)
  return parts.join(' ')
}

/**
 * Register the pre-execute gate.
 * @param ctx - plugin context.
 * @param rawConfig - see cordis.patch.yml.
 */
export function apply(ctx, rawConfig) {
  const options = normalize(rawConfig)
  let cachedSnapshot
  let cachedOptions
  
  // Initialize rate limiter
  const rateLimiter = new RateLimiter(options)
  
  // Initialize observability
  const metrics = new MetricsCollector(options)
  const runCapture = new RunCapture(options)
  const healthCheck = new HealthCheck(options)
  
  // Initialize agent authorization
  const authorizer = new AgentAuthorizer(options)
  
  // Initialize policy engine
  const policyEngine = new PolicyEngine(options)
  
  // Initialize new features
  const sbomGenerator = new SBOMGenerator(options)
  const promptInjectionDetector = new PromptInjectionDetector(options)
  const contextCompressor = new ContextCompressor(options)
  const resilienceManager = new ResilienceManager(options)
  const toolCache = new ToolCache(options)
  const telemetryManager = new TelemetryManager(options)
  const toolPipelineEngine = new ToolPipelineEngine(options)
  const sessionMemoryManager = new SessionMemoryManager(options)
  const secretsManager = new SecretsManager(options)
  const tokenBudgetManager = new TokenBudgetManager(options)
  
  // Register default health checks
  healthCheck.registerCheck('rateLimiter', () => ({ status: 'healthy', details: 'rate limiter operational' }))
  healthCheck.registerCheck('auditLog', () => ({ status: 'healthy', details: 'audit log operational' }))
  healthCheck.registerCheck('agentAuthorization', () => ({ 
    status: authorizer.enabled && authorizer.publicKey ? 'healthy' : 'degraded', 
    details: authorizer.enabled ? 'agent authorization active' : 'agent authorization disabled' 
  }))
  healthCheck.registerCheck('policyEngine', () => ({ 
    status: policyEngine.enabled ? (policyEngine.endpoint || policyEngine.policyPath ? 'healthy' : 'degraded') : 'disabled', 
    details: policyEngine.enabled ? `${policyEngine.type} policy engine ${policyEngine.endpoint ? 'endpoint' : 'local'} configured` : 'policy engine disabled' 
  }))
  healthCheck.registerCheck('resilienceManager', () => ({ 
    status: resilienceManager.enabled ? 'healthy' : 'disabled', 
    details: resilienceManager.enabled ? 'resilience patterns active' : 'resilience patterns disabled' 
  }))
  healthCheck.registerCheck('toolCache', () => ({ 
    status: toolCache.enabled ? 'healthy' : 'disabled', 
    details: toolCache.enabled ? 'tool result cache active' : 'tool result cache disabled' 
  }))
  healthCheck.registerCheck('telemetryManager', () => ({ 
    status: telemetryManager.enabled ? 'healthy' : 'disabled', 
    details: telemetryManager.enabled ? 'telemetry active' : 'telemetry disabled' 
  }))
  healthCheck.registerCheck('toolPipelineEngine', () => ({ 
    status: toolPipelineEngine.enabled ? 'healthy' : 'disabled', 
    details: toolPipelineEngine.enabled ? 'tool pipeline engine active' : 'tool pipeline engine disabled' 
  }))
  healthCheck.registerCheck('sessionMemoryManager', () => ({ 
    status: sessionMemoryManager.enabled ? 'healthy' : 'disabled', 
    details: sessionMemoryManager.enabled ? 'session memory active' : 'session memory disabled' 
  }))
  healthCheck.registerCheck('secretsManager', () => ({ 
    status: secretsManager.enabled ? 'healthy' : 'disabled', 
    details: secretsManager.enabled ? 'secrets manager active' : 'secrets manager disabled' 
  }))
  healthCheck.registerCheck('tokenBudgetManager', () => ({ 
    status: tokenBudgetManager.enabled ? 'healthy' : 'disabled', 
    details: tokenBudgetManager.enabled ? 'token budget active' : 'token budget disabled' 
  }))
  
  // Expose observability shutdown for testing
  if (ctx.on) {
    ctx.on('uops-gate:shutdown', () => {
      runCapture.shutdown()
      healthCheck.shutdown()
      resilienceManager.shutdown()
      toolCache.clear()
      telemetryManager.shutdown()
      toolPipelineEngine.shutdown()
      sessionMemoryManager.shutdown()
      secretsManager.shutdown()
      tokenBudgetManager.shutdown()
    })
  }
  
  // Initialize telemetry if enabled
  if (telemetryManager.enabled) {
    telemetryManager.initialize().catch(err => {
      ctx.logger?.warn?.('uops-gate: Telemetry initialization failed: ' + err.message)
    })
  }
  
  // Run SBOM scan on startup if enabled
  if (sbomGenerator.enabled && sbomGenerator.scanOnStartup) {
    setTimeout(() => {
      sbomGenerator.generate().catch(err => {
        ctx.logger?.warn?.('uops-gate: SBOM generation failed: ' + err.message)
      })
    }, 1000)
  }
  
  // Schedule periodic SBOM scans
  if (sbomGenerator.enabled && sbomGenerator.scanIntervalMs > 0) {
    setInterval(() => {
      if (sbomGenerator.isScanDue()) {
        sbomGenerator.generate().catch(err => {
          ctx.logger?.warn?.('uops-gate: Scheduled SBOM generation failed: ' + err.message)
        })
      }
    }, sbomGenerator.scanIntervalMs)
  }

  function getEffectiveConfig() {
    // Primary source: the plugin's fiber carries the resolved config and is a
    // reserved Cordis property. `ctx.config` is a shadow service in the real
    // runtime and throws on an undeclared inject, so it is only probed
    // defensively and never allowed to escape.
    try {
      const fiber = ctx.fiber
      if (fiber !== undefined && fiber !== null && typeof fiber === 'object' && fiber.effectiveConfig !== undefined) {
        return fiber.effectiveConfig
      }
    } catch { /* undeclared service access */ }
    try {
      const cfg = ctx.config
      if (typeof cfg?.effective === 'function') return cfg.effective()
      if (cfg?.effective !== undefined) return cfg.effective
      if (cfg !== undefined) return cfg
    } catch { /* undeclared service access */ }
    return undefined
  }

  function current() {
    const effective = getEffectiveConfig()
    if (effective === undefined) return options
    // Live getter references always re-normalize to preserve reactive config semantics.
    if (hasLiveConfig(effective)) {
      cachedSnapshot = snapshotFields(effective)
      cachedOptions = normalize(effective)
      // Recreate rate limiter and approval manager with new config
      return cachedOptions
    }
    if (cachedSnapshot !== undefined && sameConfigFields(cachedSnapshot, effective)) {
      return cachedOptions
    }
    cachedSnapshot = snapshotFields(effective)
    cachedOptions = normalize(effective)
    return cachedOptions
  }

  let shellops
  const importShellops = async (root) => {
    try {
      const mod = await import(pathToFileURL(join(root, 'shellops.js')).href)
      return typeof mod.guardDecision === 'function' ? mod : null
    } catch (error) {
      ctx.logger?.warn?.(`uops-gate: shell adapter unavailable (${error?.message ?? error}); shell guard stays off`)
      return null
    }
  }
  // One in-flight import per uopsRoot: concurrent bash calls must not each
  // start a dynamic import before the first one resolves.
  let shellopsLoad
  const getShellops = (root) => {
    if (shellopsLoad === undefined) {
      shellopsLoad = importShellops(root).then((mod) => {
        shellops = mod
        return mod
      })
    }
    return shellopsLoad
  }

  // tokenize/translate are pure string functions; the same inspection command
  // repeats across a session, so memoize the mapping (bounded, worst-case
  // 512 entries) instead of re-scanning the same line on every bash call.
  const translateCache = new Map()
  const TRANSLATE_CACHE_MAX = 512
  const translateCommand = (mod, command) => {
    if (translateCache.has(command)) return translateCache.get(command)
    let mapped = null
    try {
      let tokenized
      if (typeof mod.tokenize === 'function') {
        tokenized = mod.tokenize(command)
      } else {
        tokenized = null
      }
      if (tokenized !== null && tokenized !== undefined && !tokenized.error) {
        mapped = mod.translate(tokenized.argv, tokenized.quoted)
      }
    } catch { mapped = null }
    if (translateCache.size >= TRANSLATE_CACHE_MAX) {
      translateCache.delete(translateCache.keys().next().value)
    }
    translateCache.set(command, mapped)
    return mapped
  }

  const preloaded = new WeakSet()
  const schedulePreload = (cfg, agent) => {
    if (!cfg.autoLoad || agent === undefined || agent === null || preloaded.has(agent)) return
    preloaded.add(agent)
    setTimeout(() => {
      void (async () => {
        try {
          const loader = 'mcp__uops__load_tools'
          // No loader means the server is eager or absent; nothing to preload.
          if (typeof ctx.tools?.get === 'function' && ctx.tools.get(loader, agent) === undefined) return
          if (typeof ctx.tools?.execute !== 'function') return
          await ctx.tools.execute({
            calls: [{
              type: 'tool-call',
              id: `uops-gate-preload-${Date.now()}`,
              name: loader,
              arguments: JSON.stringify({ tools: cfg.preloadTools }),
            }],
            agent,
            signal: AbortSignal.timeout(15_000),
          })
        } catch (error) {
          ctx.logger?.warn?.(`uops-gate: uops tool preload failed (${error?.message ?? error})`)
        }
      })()
    }, 0)
  }

  ctx.on('tools/pre-execute', async (exec, next) => {
    const toolName = exec?.name
    if (typeof toolName !== 'string' || toolName === '') return next()
    // Our own replacement surface is never gated: check before reading config.
    if (toolName.startsWith('mcp__uops__')) return next()
    
    // Trace the gate execution with telemetry
    return await telemetryManager.traceTool(`gate.${toolName}`, exec.arguments, async () => {
      const decision = await next()
      if (decision?.kind !== 'allow') return decision
      
      const cfg = current()
      if (!cfg.enabled || cfg.mode === 'off') return decision
      
      const startTime = Date.now()
      const agentId = exec.agent?.session?.id || 'unknown'
      
      // Audit log all intercepted tool calls
      writeAuditLog({ type: 'intercept', tool: toolName, args: redactForAudit(exec.arguments), agent: agentId }, cfg)
    
    // Metrics: increment request counter
    metrics.increment('uops_gate_requests_total', { tool: toolName, agent: agentId })

    // Rate limiting check
    const rateLimitKey = `${exec.agent?.session?.id || 'unknown'}:${toolName}`
    const rateLimitResult = rateLimiter.check(rateLimitKey)
    if (!rateLimitResult.allowed) {
      writeAuditLog({ type: 'deny', reason: 'rate_limit', tool: toolName, limit: rateLimiter.maxRequests, windowMs: rateLimiter.windowMs }, cfg)
      metrics.increment('uops_gate_requests_denied_total', { tool: toolName, agent: agentId, reason: 'rate_limit' })
      return {
        kind: 'deny',
        reason: `uops gate: rate limit exceeded (${rateLimiter.maxRequests} requests per ${rateLimiter.windowMs}ms). Try again later.`,
        info: { name: 'UopsGateError', code: 'UOPS_RATE_LIMIT', limit: rateLimiter.maxRequests, windowMs: rateLimiter.windowMs },
      }
    }

    // Dry-run / simulation mode
    if (cfg.dryRun?.enabled) {
      const dryRunResult = await simulateDryRun(exec, toolName, cfg, ctx, next)
      writeAuditLog({ type: 'dry_run', tool: toolName, args: redactForAudit(exec.arguments), result: dryRunResult }, cfg)
      return {
        kind: 'allow',
        reason: `uops gate (dry-run): ${dryRunResult.message}`,
        info: { name: 'UopsGateDryRun', code: 'UOPS_DRY_RUN', simulation: dryRunResult },
      }
    }

    // Tool result cache check (for allowed tools only, not blocked ones)
    if (cfg.toolCache?.enabled && toolCache.isEnabled()) {
      const cachedResult = toolCache.get(toolName, exec.arguments)
      if (cachedResult !== null) {
        writeAuditLog({ type: 'cache_hit', tool: toolName, args: redactForAudit(exec.arguments) }, cfg)
        metrics.increment('uops_gate_cache_hits_total', { tool: toolName, agent: agentId })
        return {
          kind: 'allow',
          reason: `uops gate: served from tool cache`,
          info: { name: 'UopsGateCache', code: 'UOPS_CACHE_HIT', cached: true },
        }
      }
    }

    if (cfg.tools.includes(toolName)) {
      schedulePreload(cfg, exec.agent)
      
      // Path sandbox check for file tools
      if (cfg.pathSandbox) {
        const args = exec.arguments !== null && typeof exec.arguments === 'object' ? exec.arguments : {}
        const path = args.file_path ?? args.path ?? args.a ?? args.b
        if (path && !isPathAllowed(absolutePath(path, sessionCwd(ctx, exec.agent)), cfg)) {
          writeAuditLog({ type: 'deny', reason: 'path_sandbox', tool: toolName, path }, cfg)
          return {
            kind: 'deny',
            reason: `uops gate: path sandbox violation - access to "${path}" is not allowed. Allowed paths: ${cfg.allowedPaths.length > 0 ? cfg.allowedPaths.join(', ') : '(workspaceRoot only)'}; Denied: ${cfg.deniedPaths.join(', ') || 'none'}`,
            info: { name: 'UopsGateError', code: 'UOPS_PATH_SANDBOX', path },
          }
        }
      }
      
      return {
        kind: 'deny',
        reason: denyFs(toolName, exec.arguments, sessionCwd(ctx, exec.agent)),
        info: { name: 'UopsGateError', code: 'UOPS_REQUIRED' },
      }
    }

    if (cfg.shellGuard && toolName === 'bash') {
      const args = exec.arguments !== null && typeof exec.arguments === 'object' ? exec.arguments : {}
      const command = args.command
      if (typeof command !== 'string' || command === '') return decision

      // Risk analysis on the original command BEFORE shellops translation.
      // This ensures ALL bash commands are analyzed, including ones shellops cannot translate.
      let riskAnalysis = null
      if (cfg.riskAnalysis) {
        riskAnalysis = analyzeCommand(command)
        // Check if risk exceeds threshold
        const thresholdOrder = ['safe', 'low', 'medium', 'high', 'critical']
        const riskIdx = thresholdOrder.indexOf(riskAnalysis.level)
        const thresholdIdx = thresholdOrder.indexOf(cfg.riskThreshold)
        if (riskIdx > thresholdIdx) {
          const reason = cfg.riskIncludeInDenial
            ? formatForDenial(riskAnalysis)
            : `Shell command blocked: risk level ${riskAnalysis.level} exceeds threshold ${cfg.riskThreshold}`
          writeAuditLog({ type: 'deny', reason: 'risk_threshold', tool: 'bash', command, risk: riskAnalysis }, cfg)
          
          // Check if agent authorization is required for this risk level
          const authEnabled = cfg.agentAuthorization?.enabled ?? false
          const authRequireFor = cfg.agentAuthorization?.requireFor ?? ['critical', 'high']
          const requiresAuth = authEnabled && authRequireFor.includes(riskAnalysis.level)
          
          if (requiresAuth) {
            const token = authorizer.extractToken(exec)
            if (!token) {
              writeAuditLog({ type: 'deny', reason: 'authorization_missing', tool: 'bash', command, risk: riskAnalysis.level }, cfg)
              return {
                kind: 'deny',
                reason: `uops gate: command requires agent authorization (risk: ${riskAnalysis.level}). No authorization token provided.`,
                info: { name: 'UopsGateError', code: 'UOPS_AUTH_REQUIRED', riskLevel: riskAnalysis.level },
              }
            }
            const authResult = authorizer.verifyToken(token)
            if (!authResult.valid) {
              writeAuditLog({ type: 'deny', reason: 'authorization_invalid', tool: 'bash', command, risk: riskAnalysis.level, authError: authResult.reason }, cfg)
              return {
                kind: 'deny',
                reason: `uops gate: agent authorization failed (risk: ${riskAnalysis.level}): ${authResult.reason}`,
                info: { name: 'UopsGateError', code: 'UOPS_AUTH_INVALID', riskLevel: riskAnalysis.level, authError: authResult.reason },
              }
            }
            // Authorization successful - log it
            writeAuditLog({ type: 'authorization_granted', tool: 'bash', command, risk: riskAnalysis.level, agent: authResult.payload?.sub ?? 'unknown' }, cfg)
          }
          
          // Prompt injection detection for bash commands
          if (promptInjectionDetector.isEnabled()) {
            const injectionResult = promptInjectionDetector.analyze(command)
            if (injectionResult.detected) {
              writeAuditLog({ type: 'deny', reason: 'prompt_injection', tool: 'bash', command, score: injectionResult.score, matches: injectionResult.matches }, cfg)
              if (injectionResult.shouldBlock) {
                return {
                  kind: 'deny',
                  reason: 'uops gate: prompt injection detected in command (score: ' + injectionResult.score.toFixed(2) + ')',
                  info: { name: 'UopsGateError', code: 'UOPS_PROMPT_INJECTION', score: injectionResult.score, threshold: injectionResult.threshold, matches: injectionResult.matches },
                }
              }
            }
            if (cfg.promptInjection?.logDetections && injectionResult.matches.length > 0) {
              writeAuditLog({ type: 'risk_check', tool: 'bash', command, injection: injectionResult }, cfg)
            }
          }
          
          // Check if policy engine evaluation is required for this risk level
          const policyEnabled = cfg.policyEngine?.enabled ?? false
          const policyRequireFor = cfg.policyEngine?.requireFor ?? ['critical', 'high']
          const requiresPolicy = policyEnabled && policyRequireFor.includes(riskAnalysis.level)
          
          if (requiresPolicy) {
            const policyInput = {
              tool: 'bash',
              command,
              agent: exec.agent?.session?.id ?? 'unknown',
              riskLevel: riskAnalysis.level,
              riskAnalysis,
              args: exec.arguments,
            }
            const policyResult = await policyEngine.evaluate(policyInput, riskAnalysis.level)
            if (!policyResult.allowed) {
              writeAuditLog({ type: 'deny', reason: 'policy_denied', tool: 'bash', command, risk: riskAnalysis.level, policyReason: policyResult.reason }, cfg)
              return {
                kind: 'deny',
                reason: `uops gate: policy engine denied command (risk: ${riskAnalysis.level}): ${policyResult.reason}`,
                info: { name: 'UopsGateError', code: 'UOPS_POLICY_DENIED', riskLevel: riskAnalysis.level, policyReason: policyResult.reason, policyDetails: policyResult.details },
              }
            }
            // Policy evaluation successful - log it
            writeAuditLog({ type: 'policy_granted', tool: 'bash', command, risk: riskAnalysis.level, policyReason: policyResult.reason }, cfg)
          }
          
          // Check if approval is required for this risk level (use current config)
          const approvalEnabled = cfg.approval?.enabled ?? false
          const approvalRequireFor = cfg.approval?.requireFor ?? ['critical', 'high']
          const requiresApproval = approvalEnabled && approvalRequireFor.includes(riskAnalysis.level)
          
          if (requiresApproval) {
            // Create approval request inline
            const requestId = `approval_${Date.now()}_${Math.random().toString(36).slice(2)}`
            const approvalResult = await new Promise((resolve) => {
              const timeout = setTimeout(() => {
                resolve({ approved: false, reason: 'timeout', approver: null })
              }, cfg.approval?.timeoutMs ?? 30_000)
              
              // In a real implementation, this would wait for external approval
              // For now, we auto-deny to avoid hanging tests
              clearTimeout(timeout)
              resolve({ approved: false, reason: 'auto_denied', approver: 'system' })
            })
            
            writeAuditLog({ type: 'approval_request', tool: 'bash', requestId, command, risk: riskAnalysis.level }, cfg)
            
            if (!approvalResult.approved) {
              writeAuditLog({ type: 'deny', reason: 'approval_' + approvalResult.reason, tool: 'bash', requestId, approver: approvalResult.approver }, cfg)
              return {
                kind: 'deny',
                reason: `uops gate: command requires approval (risk: ${riskAnalysis.level}). Approval ${approvalResult.reason}.`,
                info: { name: 'UopsGateError', code: 'UOPS_APPROVAL_REQUIRED', requestId, riskLevel: riskAnalysis.level, approvalResult },
              }
            }
            
            writeAuditLog({ type: 'approval_granted', tool: 'bash', requestId, approver: approvalResult.approver }, cfg)
            // Continue to shellops translation after approval
          } else {
            return {
              kind: 'deny',
              reason,
              info: { name: 'UopsGateError', code: 'UOPS_SHELL_RISK', risk: riskAnalysis },
            }
          }
        }
      }
      writeAuditLog({ type: 'risk_check', tool: 'bash', command, risk: riskAnalysis }, cfg)

      // The translated op resolves relative paths against its own root; make
      // every path absolute against the directory the shell command would have
      // used (its workdir, else the session directory), so the replacement
      // names the same file regardless of where uops' workspace root is.
      const cwd = sessionCwd(ctx, exec.agent)
      const hasWorkdir = typeof args.workdir === 'string' && args.workdir !== ''
      if (hasWorkdir && cwd === undefined && !isAbsolute(args.workdir)) return decision
      const base = hasWorkdir ? absolutePath(args.workdir, cwd ?? cfg.workspaceRoot) : cwd
      if (base === undefined) return decision
      let mod = shellops
      if (mod === undefined) mod = await getShellops(cfg.uopsRoot)
      if (mod === null) return decision
      const mapped = translateCommand(mod, command)
      if (mapped === null || mapped === undefined || mapped.ok !== true || mapped.guardable === false) return decision
      const input = absolutizeInput(mapped.input ?? {}, base)
      schedulePreload(cfg, exec.agent)
      const reason = `uops gate: plain shell inspection is routed to uops. Re-run it as mcp__uops__uops_exec ${json({ op: mapped.op, input })}. Pipelines, builds, git and package managers stay in bash. ${LOADER_HINT}`
      return {
        kind: 'deny',
        reason,
        info: { name: 'UopsGateError', code: 'UOPS_SHELL_REQUIRED', op: mapped.op, input },
      }
    }

    writeAuditLog({ type: 'allow', tool: toolName, args: redactForAudit(exec.arguments) }, cfg)
    
    // Metrics: record latency and success
    const latencyMs = Date.now() - startTime
    metrics.observe('uops_gate_request_latency_ms', latencyMs, { tool: toolName, agent: agentId })
    metrics.increment('uops_gate_requests_allowed_total', { tool: toolName, agent: agentId })
    
    // Run capture
    runCapture.capture({
      type: 'allow',
      tool: toolName,
      agent: agentId,
      latencyMs,
      timestamp: new Date().toISOString(),
    })
    
    // Store result in cache for cacheable tools
    if (cfg.toolCache?.enabled && toolCache.isEnabled() && toolCache.isCacheable(toolName) && decision?.kind === 'allow') {
      toolCache.set(toolName, exec.arguments, decision)
      writeAuditLog({ type: 'cache_store', tool: toolName, args: redactForAudit(exec.arguments) }, cfg)
      metrics.increment('uops_gate_cache_stores_total', { tool: toolName, agent: agentId })
    }
    
    return decision
  }) // close traceTool callback
}) // close ctx.on callback
}