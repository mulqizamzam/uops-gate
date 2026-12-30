import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { apply, name, inject } from '../index.js'

const WS = '/home/administrator/workspace'

/** Mount the plugin against a minimal Cordis-like context. */
function mount(config = {}, extra = {}) {
  let handler
  const calls = []
  const tools = {
    get: () => ({ name: 'mcp__uops__load_tools' }),
    execute: async (input) => { calls.push(input); return { results: [], additionalContexts: [], concluded: false } },
  }
  const ctx = {
    tools,
    get(service) {
      if (service === 'workingDirectory') return { get: () => WS }
      return undefined
    },
    on(event, fn) {
      assert.equal(event, 'tools/pre-execute')
      handler = fn
      return () => {}
    },
    logger: { warn() {} },
    ...extra,
  }
  apply(ctx, config)
  assert.equal(typeof handler, 'function')
  return {
    calls,
    run(name_, args, options = {}) {
      const exec = { name: name_, arguments: args, agent: options.agent ?? {}, signal: new AbortController().signal }
      const next = async () => options.decision ?? { kind: 'allow' }
      return handler(exec, next)
    },
  }
}

test('package manifest declares name, engine range, and exports', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.equal(pkg.name, '@local/uops-gate')
  assert.equal(pkg.engines.dsh, '^0.2.3-alpha.3')
  assert.equal(pkg.dsh.bundle.patch, './cordis.patch.yml')
  assert.ok(pkg.exports['./locale/*.json'])
  assert.ok(pkg.exports['./icon'])
})

test('exports plugin identity', () => {
  assert.equal(name, 'uops-gate')
  assert.deepEqual(inject, ['tools'])
})

test('denies native read with the exact uops_fs call', async () => {
  const { run } = mount()
  const decision = await run('read', { file_path: 'a.txt', offset: 10, limit: 20 })
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'UOPS_REQUIRED')
  assert.match(decision.reason, /native read is disabled/)
  assert.ok(decision.reason.includes('mcp__uops__uops_fs {"action":"read","path":"/home/administrator/workspace/a.txt","startLine":10,"limit":20}'))
})

test('denies write and edit with argument placeholders', async () => {
  const { run } = mount()
  const w = await run('write', { file_path: 'x.txt', content: 'xx' })
  assert.equal(w.info.code, 'UOPS_REQUIRED')
  assert.ok(w.reason.includes('"content":"<your content>"'))
  const e = await run('edit', { file_path: 'x.txt', old_string: 'a', new_string: 'b', replace_all: true })
  assert.ok(e.reason.includes('"oldString":"<your old_string>"'))
  assert.ok(e.reason.includes('"newString":"<your new_string>"'))
  assert.ok(e.reason.includes('"replaceAll":true'))
})

test('denies glob and grep with path and include', async () => {
  const { run } = mount()
  const g = await run('glob', { pattern: '**/*.js', path: 'uops' })
  assert.ok(g.reason.includes('{"action":"glob","pattern":"**/*.js","path":"/home/administrator/workspace/uops"}'))
  const gr = await run('grep', { pattern: 'TODO', path: 'uops', include: '*.js' })
  assert.ok(gr.reason.includes('"action":"grep"'))
  assert.ok(gr.reason.includes('"include":"*.js"'))
})

test('denies apply_patch with batch guidance', async () => {
  const { run } = mount()
  const d = await run('apply_patch', { input: '*** Begin Patch\n*** End Patch' })
  assert.equal(d.info.code, 'UOPS_REQUIRED')
  assert.match(d.reason, /uops__uops_batch/)
  assert.match(d.reason, /fs\.write/)
})

test('allows non-gated tools and the uops surface', async () => {
  const { run } = mount()
  for (const tool of ['bash', 'skill', 'present', 'read_image', 'mcp__uops__uops_fs', 'mcp__uops__load_tools']) {
    const args = tool === 'bash' ? { command: 'npm test' } : {}
    const decision = await run(tool, args)
    assert.deepEqual(decision, { kind: 'allow' }, tool)
  }
})

test('respects an earlier deny decision', async () => {
  const { run } = mount()
  const earlier = { kind: 'deny', reason: 'other policy' }
  const decision = await run('read', { file_path: 'a.txt' }, { decision: earlier })
  assert.deepEqual(decision, earlier)
})

test('disabled config and off mode pass through', async () => {
  assert.deepEqual(await mount({ enabled: false }).run('read', { file_path: 'a.txt' }), { kind: 'allow' })
  assert.deepEqual(await mount({ mode: 'off' }).run('read', { file_path: 'a.txt' }), { kind: 'allow' })
})

test('routes plain bash inspection to the absolute uops op and leaves real shell work alone', async () => {
  const { run } = mount()
  const denied = await run('bash', { command: 'cat README.md' })
  assert.equal(denied.kind, 'deny')
  assert.equal(denied.info.code, 'UOPS_SHELL_REQUIRED')
  assert.ok(denied.reason.includes('mcp__uops__uops_exec {"op":"fs.read","input":{"path":"/home/administrator/workspace/README.md"}}'))
  assert.equal(denied.info.op, 'fs.read')
  for (const command of ['npm test', 'git status', 'cat a | head', 'grep -rn TODO . && echo done']) {
    assert.deepEqual(await run('bash', { command }), { kind: 'allow' }, command)
  }
})

test('bash shell guard resolves the workdir and an arbitrary session directory', async () => {
  const withWorkdir = await mount().run('bash', { command: 'cat a.txt', workdir: '/tmp' })
  assert.equal(withWorkdir.kind, 'deny')
  assert.equal(withWorkdir.info.input.path, '/tmp/a.txt')
  const otherCwd = mount({}, {
    get(service) { return service === 'workingDirectory' ? { get: () => '/home/administrator/workspace/uops' } : undefined },
  })
  const denied = await otherCwd.run('bash', { command: 'grep -rn TODO src' })
  assert.equal(denied.kind, 'deny')
  assert.deepEqual(denied.info.input, { pattern: 'TODO', path: '/home/administrator/workspace/uops/src' })
  assert.equal(denied.info.op, 'fs.grep')
  assert.deepEqual(await mount({ shellGuard: false }).run('bash', { command: 'cat a' }), { kind: 'allow' })
})

test('preloads uops tools once per agent on first interception', async () => {
  const { run, calls } = mount()
  const agent = {}
  await run('read', { file_path: 'a' }, { agent })
  await run('write', { file_path: 'a', content: 'x' }, { agent })
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(calls.length, 1)
  const [input] = calls
  assert.equal(input.calls[0].name, 'mcp__uops__load_tools')
  assert.deepEqual(JSON.parse(input.calls[0].arguments), {
    tools: ['uops_fs', 'uops_exec', 'uops_sh', 'uops_bash', 'uops_job', 'uops_result'],
  })
  assert.equal(input.agent, agent)
})

test('autoLoad false skips preload', async () => {
  const { run, calls } = mount({ autoLoad: false })
  await run('read', { file_path: 'a' })
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(calls.length, 0)
})

test('caches normalized config by field identity and still sees live references', async () => {
  const reader = (value) => ({ get: () => value })
  const tools = reader(['read'])
  let effective = { tools }
  const fiber = {}
  Object.defineProperty(fiber, 'effectiveConfig', { get: () => effective })
  const { run } = mount({}, { fiber })
  const denied = await run('read', { file_path: 'a.txt' })
  assert.equal(denied.kind, 'deny')
  // A live tools reference whose getter now returns nothing stops gating read.
  tools.get = () => []
  assert.deepEqual(await run('read', { file_path: 'a.txt' }), { kind: 'allow' })
  // A new plain effective object with a different tools array is re-normalized.
  effective = { tools: ['glob'] }
  const fresh = await run('glob', { pattern: '**/*.js' })
  assert.equal(fresh.kind, 'deny')
  assert.match(fresh.reason, /native glob is disabled/)
})

test('shell mapping is cached per command string', async () => {
  const { run } = mount()
  const first = await run('bash', { command: 'cat README.md' })
  const second = await run('bash', { command: 'cat README.md' })
  assert.equal(first.kind, 'deny')
  assert.deepEqual(second.info, first.info)
  assert.equal(second.reason, first.reason)
})

test('normalized config cache detects in-place field replacement', async () => {
  const effective = { tools: ['read'] }
  const fiber = {}
  Object.defineProperty(fiber, 'effectiveConfig', { get: () => effective })
  const { run } = mount({}, { fiber })
  assert.equal((await run('read', { file_path: 'a.txt' })).kind, 'deny')
  effective.tools = ['glob']
  assert.deepEqual(await run('read', { file_path: 'a.txt' }), { kind: 'allow' })
  assert.equal((await run('glob', { pattern: '**/*.js' })).kind, 'deny')
})
