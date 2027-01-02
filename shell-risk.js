/**
 * Shell command risk analysis — inspired by cmdxray/sh-analysis, vet-run/vet, and trufflehog/git-secrets.
 *
 * Provides static analysis of shell commands for security risks, plus command
 * inspection/preview capabilities to show what a command would do before execution.
 * Includes secret detection to prevent credential leakage.
 * @module @local/uops-gate/shell-risk
 */

export const RiskLevel = {
  SAFE: 'safe',
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
}

export const RiskCategory = {
  DESTRUCTIVE: 'destructive',
  PRIVILEGE_ESCALATION: 'privilege_escalation',
  NETWORK_EXFILTRATION: 'network_exfiltration',
  CODE_INJECTION: 'code_injection',
  DATA_LOSS: 'data_loss',
  SENSITIVE_ACCESS: 'sensitive_access',
  OBFUSCATION: 'obfuscation',
  SUBSHELL_HIDING: 'subshell_hiding',
  PIPE_TO_SHELL: 'pipe_to_shell',
  CURL_PIPE_BASH: 'curl_pipe_bash',
  UNKNOWN_BINARY: 'unknown_binary',
  SECRET_EXPOSURE: 'secret_exposure',
}

/** Threshold order for config comparison (lowest to highest). */
export const THRESHOLD_ORDER = ['safe', 'low', 'medium', 'high', 'critical']

/** Patterns that indicate high-risk shell constructs. */
const RISK_PATTERNS = [
  // Pipe to shell — vet-run/vet primary target
  { pattern: /\|\\s*(sudo\\s+)?(bash|sh|zsh|fish)\\s*$/i, level: 'critical', category: 'pipe_to_shell', desc: 'Piping output directly to a shell interpreter' },
  { pattern: /\|\\s*(sudo\\s+)?(bash|sh|zsh|fish)\\s+\\-/i, level: 'critical', category: 'pipe_to_shell', desc: 'Piping to shell with flags' },

  // curl | bash and variants
  { pattern: /\b(curl|wget|fetch)\b.*\|\s*(sudo\s+)?(bash|sh|zsh|fish)\b/i, level: 'critical', category: 'network_exfiltration', desc: 'Downloading and executing script in one command' },
  { pattern: /\b(curl|wget)\b.*\-\s*\|\s*(sudo\s+)?(bash|sh)\b/i, level: 'critical', category: 'network_exfiltration', desc: 'curl/wget to stdout piped to shell' },

  // Command substitution in dangerous contexts
  { pattern: /\$(.*(curl|wget|fetch).*)/i, level: 'high', category: 'code_injection', desc: 'Command substitution with network download' },
  { pattern: /`.*(curl|wget|fetch).*`/i, level: 'high', category: 'code_injection', desc: 'Backtick command substitution with network download' },

  // Process substitution
  { pattern: /<\s*\(\s*(curl|wget|fetch)/i, level: 'high', category: 'code_injection', desc: 'Process substitution with network download' },

  // Destructive commands
  { pattern: /\brm\s+.*-[a-z]*r[a-z]*f[a-z]*\s+\//i, level: 'critical', category: 'destructive', desc: 'Recursive force deletion of root filesystem' },
  { pattern: /\brm\s+.*-[a-z]*r[a-z]*\s+/i, level: 'high', category: 'destructive', desc: 'Recursive file deletion' },
  { pattern: /\brm\s+.*-[a-z]*f[a-z]*\s+/i, level: 'medium', category: 'destructive', desc: 'Force file deletion' },
  { pattern: /\bdd\s+.*of=\//i, level: 'critical', category: 'destructive', desc: 'dd writing to block device' },
  { pattern: /\bmkfs\b/i, level: 'critical', category: 'destructive', desc: 'Filesystem creation (destroys data)' },
  { pattern: /\bshred\b/i, level: 'high', category: 'destructive', desc: 'Secure file deletion' },
  { pattern: /\bwipefs\b/i, level: 'high', category: 'destructive', desc: 'Wipe filesystem signatures' },

  // Privilege escalation
  { pattern: /\bsudo\s+/i, level: 'high', category: 'privilege_escalation', desc: 'Privilege elevation via sudo' },
  { pattern: /\bdoas\s+/i, level: 'high', category: 'privilege_escalation', desc: 'Privilege elevation via doas' },
  { pattern: /\bsu\s+/i, level: 'medium', category: 'privilege_escalation', desc: 'Switch user (potential privilege escalation)' },
  { pattern: /\bsetuid\b/i, level: 'high', category: 'privilege_escalation', desc: 'Setuid bit manipulation' },
  { pattern: /\bcapsh\b/i, level: 'high', category: 'privilege_escalation', desc: 'Linux capabilities manipulation' },

  // Network exfiltration
  { pattern: /\b(nc|netcat|ncat)\b.*\-/i, level: 'high', category: 'network_exfiltration', desc: 'Netcat for data transfer' },
  { pattern: /\bssh\b.*\-/i, level: 'medium', category: 'network_exfiltration', desc: 'SSH for remote access/tunneling' },
  { pattern: /\bscp\b/i, level: 'medium', category: 'network_exfiltration', desc: 'SCP file transfer' },
  { pattern: /\brsync\b.*--rsh=/i, level: 'medium', category: 'network_exfiltration', desc: 'Rsync with custom remote shell' },

  // Upload operations
  { pattern: /\b(curl|wget)\b.*--upload/i, level: 'medium', category: 'network_exfiltration', desc: 'File upload via curl/wget' },
  { pattern: /\b(curl|wget)\b.*--post/i, level: 'medium', category: 'network_exfiltration', desc: 'POST data via curl/wget' },

  // Code injection vectors
  { pattern: /\beval\s+/i, level: 'high', category: 'code_injection', desc: 'eval execution' },
  { pattern: /\bexec\s+/i, level: 'high', category: 'code_injection', desc: 'exec replacing shell process' },
  { pattern: /\bsource\s+/i, level: 'medium', category: 'code_injection', desc: 'Sourcing external script' },
  { pattern: /\.\s+\//i, level: 'medium', category: 'code_injection', desc: 'Dot-sourcing relative script' },

  // Sensitive file access
  { pattern: /\b(cat|head|tail|less|more)\s+\/etc\/(passwd|shadow|sudoers|ssh|ssl)/i, level: 'high', category: 'sensitive_access', desc: 'Reading sensitive system files' },
  { pattern: /\b(cat|head|tail|less|more)\s+.*\.(pem|key|crt|p12|pfx)/i, level: 'high', category: 'sensitive_access', desc: 'Reading private keys/certificates' },
  { pattern: /\b(cat|head|tail|less|more)\s+.*\.env/i, level: 'medium', category: 'sensitive_access', desc: 'Reading environment files' },
  { pattern: /\b(cat|head|tail|less|more)\s+\/root\//i, level: 'high', category: 'sensitive_access', desc: 'Reading root home directory' },
  { pattern: /\b(cat|head|tail|less|more)\s+(\/home\/[^/]+|~)\/\.ssh\//i, level: 'high', category: 'sensitive_access', desc: 'Reading SSH keys' },
  { pattern: /\b(cat|head|tail|less|more)\s+\/proc\/.*\/environ/i, level: 'medium', category: 'sensitive_access', desc: 'Reading process environment' },

  // Obfuscation techniques
  { pattern: /\b(base64|xxd|od)\b.*-[dD]/i, level: 'medium', category: 'obfuscation', desc: 'Base64/hex decode (potential payload hiding)' },
  { pattern: /\bprintf\s+.*\\x[0-9a-f]{2}/i, level: 'medium', category: 'obfuscation', desc: 'Hex escape sequences in printf' },
  { pattern: /\becho\s+.*\\x[0-9a-f]{2}/i, level: 'low', category: 'obfuscation', desc: 'Hex escapes in echo' },
  { pattern: /\$(\{|\([^)]*\))/i, level: 'high', category: 'obfuscation', desc: 'Obfuscated command with network/encoding' },

  // Subshell hiding
  { pattern: /\(\s*(curl|wget|bash|sh)\b/i, level: 'high', category: 'subshell_hiding', desc: 'Subshell with dangerous command' },
  { pattern: /\{(curl|wget|bash|sh)\b/i, level: 'high', category: 'subshell_hiding', desc: 'Brace group with dangerous command' },

  // Data loss risks
  { pattern: /\btruncate\s+-s\s+0/i, level: 'high', category: 'data_loss', desc: 'File truncation to zero' },
  { pattern: /\bshred\s+-n/i, level: 'high', category: 'data_loss', desc: 'Secure overwrite with iterations' },
  { pattern: />\s*\//i, level: 'medium', category: 'data_loss', desc: 'Redirecting to root filesystem' },

  // Unknown/unsigned binaries - only match at start of command or after space
  { pattern: /(^|\s)\.\/[a-zA-Z0-9_.-]+/i, level: 'low', category: 'unknown_binary', desc: 'Executing local binary' },
  { pattern: /\b[a-zA-Z0-9_-]+\.sh\s*$/i, level: 'low', category: 'unknown_binary', desc: 'Executing shell script' },
]

/** Secret detection patterns — inspired by trufflehog, git-secrets, detect-secrets. */
const SECRET_PATTERNS = [
  // AWS
  { pattern: /AKIA[0-9A-Z]{16}/, name: 'AWS Access Key ID', severity: 'critical' },
  { pattern: /[A-Za-z0-9/+=]{40}/, name: 'AWS Secret Access Key', severity: 'critical', context: /aws|secret|key/i },

  // GitHub
  { pattern: /gh[pousr]_[A-Za-z0-9_]{36,}/, name: 'GitHub Token', severity: 'critical' },
  { pattern: /github_pat_[A-Za-z0-9_]{22,}/, name: 'GitHub Personal Access Token', severity: 'critical' },

  // Generic API keys
  { pattern: /[aA][pP][iI][-_]?[kK][eE][yY][\s:=]+['\"]?[A-Za-z0-9_-]{20,}['\"]?/, name: 'Generic API Key', severity: 'high' },
  { pattern: /[sS][eE][cC][rR][eE][tT][\s:=]+['\"]?[A-Za-z0-9_-]{20,}['\"]?/, name: 'Generic Secret', severity: 'high' },
  { pattern: /[tT][oO][kK][eE][nN][\s:=]+['\"]?[A-Za-z0-9_-]{20,}['\"]?/, name: 'Generic Token', severity: 'high' },

  // Database URLs
  { pattern: /(postgres|mysql|mongodb|redis):\/\/[^\s]+:[^\s]+@[^\s]+/, name: 'Database Connection String', severity: 'critical' },

  // Private keys
  { pattern: /-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----/, name: 'Private Key', severity: 'critical' },

  // JWT
  { pattern: /eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/, name: 'JWT Token', severity: 'high' },

  // Slack
  { pattern: /xox[baprs]-[A-Za-z0-9-]{10,}/, name: 'Slack Token', severity: 'high' },

  // Stripe
  { pattern: /sk_live_[A-Za-z0-9]{24,}/, name: 'Stripe Secret Key', severity: 'critical' },
  { pattern: /rk_live_[A-Za-z0-9]{24,}/, name: 'Stripe Restricted Key', severity: 'high' },

  // SendGrid
  { pattern: /SG\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{43,}/, name: 'SendGrid API Key', severity: 'high' },

  // Twilio
  { pattern: /AC[A-Za-z0-9]{32}/, name: 'Twilio Account SID', severity: 'medium' },
  { pattern: /SK[A-Za-z0-9]{32}/, name: 'Twilio API Key', severity: 'high' },

  // Generic high-entropy strings (potential secrets)
  { pattern: /['\"][A-Za-z0-9/+=]{40,}['\"]/, name: 'High Entropy String', severity: 'medium' },
]

/** Known safe patterns that reduce risk score. */
const SAFE_PATTERNS = [
  { pattern: /^\s*(git|npm|yarn|pnpm|bun)\s/, desc: 'Common package managers' },
  { pattern: /^\s*(ls|head|tail|grep|find|wc|echo|printf)\s/, desc: 'Read-only inspection commands (cat excluded - checked for sensitive paths)' },
  { pattern: /^\s*(mkdir|touch|cp|mv|ln)\s/, desc: 'File management (non-destructive)' },
  { pattern: /^\s*(cd|pwd)\s/, desc: 'Directory navigation' },
  { pattern: /^\s*(man|help|which|type)\s/, desc: 'Help/documentation commands' },
  { pattern: /^\s*(node|python|python3|go|rustc|cargo)\s/, desc: 'Language runtimes/build tools' },
  { pattern: /^\s*(docker|podman|kubectl|helm)\s/, desc: 'Container/orchestration tools' },
  { pattern: /^\s*(ssh|scp|rsync)\s+.*@/, desc: 'Remote operations with explicit host' },
]

/** Sensitive paths that override safe patterns. */
const SENSITIVE_PATHS = [
  /\/etc\/(passwd|shadow|sudoers|ssh|ssl|gshadow)/i,
  /\.(pem|key|crt|p12|pfx)$/i,
  /\.env$/i,
  /\/root\//i,
  /(\/home\/[^/]+|~)\/\.ssh\//i,
  /\/proc\/[^/]+\/environ/i,
]

/** Heuristics for command structure analysis. */
function analyzeStructure(command) {
  const findings = []

  // Check for pipes
  const pipeCount = (command.match(/\|/g) || []).length
  if (pipeCount > 0) {
    findings.push({ type: 'pipe', count: pipeCount, desc: `${pipeCount} pipe(s) in command chain` })
  }

  // Check for command substitution
  const cmdSubCount = (command.match(/\$/g) || []).length + (command.match(/`/g) || []).length
  if (cmdSubCount > 0) {
    findings.push({ type: 'command_substitution', count: cmdSubCount, desc: `${cmdSubCount} command substitution(s)` })
  }

  // Check for process substitution
  const procSubCount = (command.match(/\(/g) || []).length
  if (procSubCount > 0) {
    findings.push({ type: 'process_substitution', count: procSubCount, desc: `${procSubCount} process substitution(s)` })
  }

  // Check for redirections
  const redirectCount = (command.match(/>[^|&]/g) || []).length
  if (redirectCount > 0) {
    findings.push({ type: 'redirection', count: redirectCount, desc: `${redirectCount} output redirection(s)` })
  }

  // Check for background execution
  if (command.match(/&\s*($|;)/)) {
    findings.push({ type: 'background', desc: 'Background execution detected' })
  }

  // Check for subshells
  const subshellCount = (command.match(/\([^)]*\)/g) || []).length
  if (subshellCount > 0) {
    findings.push({ type: 'subshell', count: subshellCount, desc: `${subshellCount} subshell(s)` })
  }

  // Check for brace groups
  const braceCount = (command.match(/\{[^}]*\}/g) || []).length
  if (braceCount > 0) {
    findings.push({ type: 'brace_group', count: braceCount, desc: `${braceCount} brace group(s)` })
  }

  return findings
}

/** Score a single risk match. */
function scoreMatch(match, command) {
  const baseScores = { critical: 100, high: 70, medium: 40, low: 20, safe: 0 }
  let score = baseScores[match.level] || 0

  // Boost score for certain combinations
  if (match.category === 'network_exfiltration' || match.category === 'pipe_to_shell') {
    score = Math.max(score, 100)
  }

  // Check if command has sudo + destructive
  if (match.category === 'destructive' && /\bsudo\b/i.test(command)) {
    score = Math.max(score, 90)
  }

  return score
}

/** Detect secrets in command string. */
function detectSecrets(command) {
  const findings = []
  for (const secret of SECRET_PATTERNS) {
    const matches = command.match(secret.pattern)
    if (matches) {
      for (const match of matches) {
        // Check context if required
        if (secret.context && !secret.context.test(command)) continue
        findings.push({
          type: secret.name,
          match: match.length > 50 ? match.slice(0, 50) + '...' : match,
          severity: secret.severity,
        })
      }
    }
  }
  return findings
}

/** Determine overall risk level from max score. */
function levelFromScore(score) {
  if (score >= 90) return RiskLevel.CRITICAL
  if (score >= 70) return RiskLevel.HIGH
  if (score >= 40) return RiskLevel.MEDIUM
  if (score >= 20) return RiskLevel.LOW
  return RiskLevel.SAFE
}

/** Check if command accesses sensitive paths. */
function accessesSensitivePath(command) {
  return SENSITIVE_PATHS.some(p => p.test(command))
}

/** Check if command matches any safe pattern. */
function isSafeCommand(command) {
  const trimmed = command.trim()
  // Never consider safe if accessing sensitive paths
  if (accessesSensitivePath(trimmed)) return false
  return SAFE_PATTERNS.some(p => p.pattern.test(trimmed))
}

/** Main analysis function. */
export function analyzeCommand(command) {
  if (!command || typeof command !== 'string') {
    return {
      level: RiskLevel.SAFE,
      score: 0,
      categories: [],
      risks: [],
      matches: [],
      structure: [],
      secrets: [],
      safe: true,
      summary: 'Empty or invalid command',
      preview: null,
    }
  }

  const trimmed = command.trim()
  if (!trimmed) {
    return {
      level: RiskLevel.SAFE,
      score: 0,
      categories: [],
      risks: [],
      matches: [],
      structure: [],
      secrets: [],
      safe: true,
      summary: 'Empty command',
      preview: null,
    }
  }

  // Secret detection
  const secrets = detectSecrets(trimmed)

  // Quick safe-path check
  if (isSafeCommand(trimmed) && secrets.length === 0) {
    return {
      level: RiskLevel.SAFE,
      score: 0,
      categories: [],
      risks: [],
      matches: [],
      structure: analyzeStructure(trimmed),
      secrets,
      safe: true,
      summary: 'Recognized safe command pattern',
      preview: generatePreview(trimmed),
    }
  }

  const matches = []
  const categories = new Set()

  for (const pattern of RISK_PATTERNS) {
    if (pattern.pattern.test(trimmed)) {
      const score = scoreMatch(pattern, trimmed)
      matches.push({
        pattern: pattern.pattern.toString(),
        level: pattern.level,
        category: pattern.category,
        description: pattern.desc,
        score,
      })
      categories.add(pattern.category)
    }
  }

  // Add secret exposure as a category if secrets found
  if (secrets.length > 0) {
    categories.add('secret_exposure')
    // Score secrets
    for (const secret of secrets) {
      const severityScores = { critical: 100, high: 80, medium: 50, low: 20 }
      matches.push({
        pattern: 'secret_detection',
        level: secret.severity,
        category: 'secret_exposure',
        description: `Secret detected: ${secret.type} (${secret.match})`,
        score: severityScores[secret.severity] || 50,
      })
    }
  }

  const maxScore = matches.length > 0 ? Math.max(...matches.map(m => m.score)) : 0
  const level = levelFromScore(maxScore)
  const structure = analyzeStructure(trimmed)

  return {
    level,
    score: maxScore,
    categories: Array.from(categories),
    risks: matches,
    matches,
    structure,
    secrets,
    safe: level === RiskLevel.SAFE && secrets.length === 0,
    summary: matches.length > 0
      ? `Detected ${matches.length} risk indicator(s): ${matches.map(m => m.category).join(', ')}`
      : 'No specific risk patterns matched; structural analysis only',
    preview: generatePreview(trimmed),
  }
}

/** Generate a human-readable preview of what the command would do. */
export function generatePreview(command) {
  const trimmed = command.trim()
  const parts = []

  // Detect curl/wget downloads
  const downloadMatch = trimmed.match(/\b(curl|wget|fetch)\b\s+([^\s|&;]+)/i)
  if (downloadMatch) {
    parts.push(`Download from: ${downloadMatch[2]}`)
    if (trimmed.includes('|')) {
      parts.push('Output is piped — inspect before executing')
    }
  }

  // Detect pipe to shell
  if (/\|s*(bash|sh|zsh|fish)\b/i.test(trimmed)) {
    parts.push('PIPE TO SHELL: Output will be executed as script')
    parts.push('   This is the primary vector for supply-chain attacks')
  }

  // Detect destructive operations
  if (/\brm\s+.*-[a-z]*r/.test(trimmed)) {
    parts.push('Recursive deletion detected')
  }
  if (/\bdd\s+.*of=/.test(trimmed)) {
    parts.push('Disk write operation (dd) — verify target device')
  }

  // Detect privilege escalation
  if (/\bsudo\b/.test(trimmed)) {
    parts.push('Requires elevated privileges (sudo)')
  }

  // Detect sensitive file access
  if (/\/etc\/(passwd|shadow|sudoers)/.test(trimmed)) {
    parts.push('Accessing sensitive system files')
  }
  if (/\.ssh\/(id_rsa|id_ed25519|authorized_keys)/.test(trimmed)) {
    parts.push('Accessing SSH private keys')
  }

  // Detect network operations
  if (/\b(nc|netcat|ssh|scp|rsync)\b/.test(trimmed)) {
    parts.push('Network operation detected')
  }

  // Detect obfuscation
  if (/\\x[0-9a-f]{2}/i.test(trimmed) || /\b(base64|xxd)\b.*-[dD]/.test(trimmed)) {
    parts.push('Obfuscated/encoded content detected')
  }

  // Detect secrets
  const secrets = detectSecrets(trimmed)
  if (secrets.length > 0) {
    parts.push('⚠️ SECRET DETECTED:')
    for (const secret of secrets) {
      parts.push(`   ${secret.type}: ${secret.match} (${secret.severity})`)
    }
  }

  if (parts.length === 0) {
    parts.push('Standard command — no special preview available')
  }

  return parts
}

/** Inspect a command chain (piped commands) individually. */
export function inspectCommandChain(command) {
  const trimmed = command.trim()
  if (!trimmed.includes('|')) {
    return [analyzeCommand(trimmed)]
  }

  // Split on pipes, respecting quotes
  const segments = []
  let current = ''
  let inSingle = false
  let inDouble = false

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]
    if (ch === "'" && !inDouble) inSingle = !inSingle
    else if (ch === '"' && !inSingle) inDouble = !inDouble
    else if (ch === '|' && !inSingle && !inDouble) {
      segments.push(current.trim())
      current = ''
      continue
    }
    current += ch
  }
  if (current.trim()) segments.push(current.trim())

  return segments.map((seg, idx) => ({
    index: idx,
    command: seg,
    analysis: analyzeCommand(seg),
    isFirst: idx === 0,
    isLast: idx === segments.length - 1,
  }))
}

/** Format analysis for denial message (used by gate). */
export function formatForDenial(analysis) {
  const lines = [
    `Shell command blocked by Risk Analysis`,
    `   Risk level: ${analysis.level.toUpperCase()} (score: ${analysis.score})`,
    `   Categories: ${analysis.categories.length > 0 ? analysis.categories.join(', ') : 'none'}`,
    `   Summary: ${analysis.summary}`,
    '',
    'Risk details:',
  ]

  for (const match of analysis.matches) {
    lines.push(`  [${match.level.toUpperCase()}] ${match.category}: ${match.description}`)
  }

  if (analysis.secrets && analysis.secrets.length > 0) {
    lines.push('')
    lines.push('⚠️ SECRETS DETECTED:')
    for (const secret of analysis.secrets) {
      lines.push(`  [${secret.severity.toUpperCase()}] ${secret.type}: ${secret.match}`)
    }
  }

  if (analysis.preview && analysis.preview.length > 0) {
    lines.push('')
    lines.push('Command preview:')
    for (const line of analysis.preview) {
      lines.push(`  ${line}`)
    }
  }

  if (analysis.structure && analysis.structure.length > 0) {
    lines.push('')
    lines.push('Structure analysis:')
    for (const s of analysis.structure) {
      lines.push(`  ${s.desc}`)
    }
  }

  lines.push('')
  lines.push('To override, adjust riskThreshold config or use bash directly for trusted commands.')

  return lines.join('\n')
}

/** Compare command against known-good patterns (vet-inspired). */
export function compareWithKnownGood(command, knownGoodPatterns = []) {
  const trimmed = command.trim()

  for (const pattern of knownGoodPatterns) {
    if (pattern.regex && new RegExp(pattern.regex).test(trimmed)) {
      return { match: true, pattern: pattern.name, description: pattern.description }
    }
    if (pattern.exact && pattern.exact === trimmed) {
      return { match: true, pattern: pattern.name, description: pattern.description }
    }
  }

  return { match: false }
}

/** Get default known-good patterns for common safe commands. */
export function getDefaultKnownGoodPatterns() {
  return [
    { name: 'git-status', regex: '^git\s+(status|diff|log|show)', description: 'Git read-only operations' },
    { name: 'npm-test', regex: '^npm\s+test', description: 'npm test script' },
    { name: 'ls-files', regex: '^ls(\s+-[la]+)?\s*$', description: 'List directory contents' },
    { name: 'cat-readonly', regex: '^cat\s+(?!.*\|)', description: 'Simple file read' },
    { name: 'grep-search', regex: '^grep\s+(-r|-i|-v)?\s+', description: 'Grep search' },
    { name: 'find-files', regex: '^find\s+\.\s+-name', description: 'Find files by name' },
  ]
}

export default {
  RiskLevel,
  RiskCategory,
  THRESHOLD_ORDER,
  analyzeCommand,
  generatePreview,
  inspectCommandChain,
  formatForDenial,
  compareWithKnownGood,
  getDefaultKnownGoodPatterns,
}