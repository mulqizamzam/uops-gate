/**
 * uops gate — forces every native file tool through the uops MCP server.
 *
 * DSH freezes tool arguments before policy and provides no input rewriting, so
 * this gate denies the native call before dispatch and returns the exact uops
 * equivalent to re-run. On the first interception for an agent it preloads the
 * uops tools into that agent's tool list, so the replacement is callable on the
 * next step without a manual loader round trip.
 *
 * @module @local/uops-gate
 */

import { isAbsolute, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const name = 'uops-gate'
export const inject = ['tools']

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
}

/** Volatile config fields may arrive as references with `get()`. */
const live = value => (value !== null && typeof value === 'object' && typeof value.get === 'function')
  ? value.get()
  : value

function normalize(raw) {
  const value = raw !== null && typeof raw === 'object' ? raw : {}
  const tools = live(value.tools)
  const preload = live(value.preloadTools)
  const uopsRoot = live(value.uopsRoot)
  const workspaceRoot = live(value.workspaceRoot)
  return {
    enabled: live(value.enabled) !== false,
    mode: live(value.mode) === 'off' ? 'off' : 'strict',
    tools: Array.isArray(tools)
      ? tools.filter(tool => typeof tool === 'string' && tool !== '')
      : DEFAULTS.tools,
    shellGuard: live(value.shellGuard) !== false,
    autoLoad: live(value.autoLoad) !== false,
    preloadTools: Array.isArray(preload)
      ? preload.filter(tool => typeof tool === 'string' && tool !== '')
      : DEFAULTS.preloadTools,
    uopsRoot: typeof uopsRoot === 'string' && uopsRoot !== '' ? uopsRoot : DEFAULTS.uopsRoot,
    workspaceRoot: typeof workspaceRoot === 'string' && workspaceRoot !== '' ? workspaceRoot : DEFAULTS.workspaceRoot,
  }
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
  const current = () => {
    const effective = ctx.fiber !== undefined
      && typeof ctx.fiber.effectiveConfig === 'object'
      && ctx.fiber.effectiveConfig !== null
      ? ctx.fiber.effectiveConfig
      : options
    return normalize(effective)
  }

  let shellops
  const getShellops = async (root) => {
    if (shellops !== undefined) return shellops
    try {
      const mod = await import(pathToFileURL(join(root, 'shellops.js')).href)
      shellops = typeof mod.guardDecision === 'function' ? mod : null
    } catch (error) {
      ctx.logger?.warn?.(`uops-gate: shell adapter unavailable (${error?.message ?? error}); shell guard stays off`)
      shellops = null
    }
    return shellops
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
    const decision = await next()
    if (decision?.kind !== 'allow') return decision
    const cfg = current()
    if (!cfg.enabled || cfg.mode === 'off') return decision
    const toolName = exec?.name
    if (typeof toolName !== 'string' || toolName === '') return decision
    // Our own replacement surface is never gated.
    if (toolName.startsWith('mcp__uops__')) return decision

    if (cfg.tools.includes(toolName)) {
      schedulePreload(cfg, exec.agent)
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
      // The translated op resolves relative paths against its own root; make
      // every path absolute against the directory the shell command would have
      // used (its workdir, else the session directory), so the replacement
      // names the same file regardless of where uops' workspace root is.
      const cwd = sessionCwd(ctx, exec.agent)
      const hasWorkdir = typeof args.workdir === 'string' && args.workdir !== ''
      if (hasWorkdir && cwd === undefined && !isAbsolute(args.workdir)) return decision
      const base = hasWorkdir ? absolutePath(args.workdir, cwd ?? cfg.workspaceRoot) : cwd
      if (base === undefined) return decision
      const mod = await getShellops(cfg.uopsRoot)
      if (mod === null) return decision
      let mapped
      try {
        const tokenized = typeof mod.tokenize === 'function' ? mod.tokenize(command) : null
        if (tokenized === null || tokenized === undefined || tokenized.error) return decision
        mapped = mod.translate(tokenized.argv, tokenized.quoted)
      } catch { mapped = null }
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

    return decision
  })
}
