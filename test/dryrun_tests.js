// Dry-run / simulation mode tests
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { apply } from '../index.js'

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
      assert.ok(['tools/pre-execute', 'uops-gate:shutdown'].includes(event))
      if (event === 'tools/pre-execute') handler = fn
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

test('dry-run mode simulates file tool routing', async () => {
  const { run } = mount({ dryRun: { enabled: true, logLevel: 'summary' } })
  
  const decision = await run('read', { file_path: 'test.txt' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
  assert.ok(decision.info.simulation)
  assert.equal(decision.info.simulation.simulated, true)
  assert.equal(decision.info.simulation.tool, 'read')
  assert.equal(decision.info.simulation.uopsOp, 'fs.read')
})

test('dry-run mode simulates write tool', async () => {
  const { run } = mount({ dryRun: { enabled: true, logLevel: 'summary' } })
  
  const decision = await run('write', { file_path: 'test.txt', content: 'hello' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
  assert.ok(decision.info.simulation)
  assert.equal(decision.info.simulation.tool, 'write')
  assert.equal(decision.info.simulation.uopsOp, 'fs.write')
})

test('dry-run mode simulates edit tool', async () => {
  const { run } = mount({ dryRun: { enabled: true, logLevel: 'summary' } })
  
  const decision = await run('edit', { file_path: 'test.txt', old_string: 'a', new_string: 'b' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
  assert.ok(decision.info.simulation)
  assert.equal(decision.info.simulation.tool, 'edit')
  assert.equal(decision.info.simulation.uopsOp, 'fs.edit')
})

test('dry-run mode with verbose logging includes full details', async () => {
  const { run } = mount({ dryRun: { enabled: true, logLevel: 'verbose' } })
  
  const decision = await run('read', { file_path: 'test.txt' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
  assert.ok(decision.info.simulation)
  assert.ok(decision.info.simulation.uopsCall)
  assert.ok(decision.info.simulation.args)
})

test('dry-run mode simulates bash command with risk analysis', async () => {
  const { run } = mount({ 
    dryRun: { enabled: true, logLevel: 'summary' },
    riskAnalysis: { enabled: true, threshold: 'medium' }
  })
  
  // Safe command
  const decision1 = await run('bash', { command: 'ls -la' })
  assert.equal(decision1.kind, 'allow')
  assert.equal(decision1.info.code, 'UOPS_DRY_RUN')
  assert.equal(decision1.info.simulation.tool, 'bash')
  assert.equal(decision1.info.simulation.wouldBlock, false)
  
  // High-risk command
  const decision2 = await run('bash', { command: 'rm -rf /' })
  assert.equal(decision2.kind, 'allow')
  assert.equal(decision2.info.code, 'UOPS_DRY_RUN')
  assert.equal(decision2.info.simulation.tool, 'bash')
  assert.equal(decision2.info.simulation.wouldBlock, true)
  assert.equal(decision2.info.simulation.riskLevel, 'critical')
})

test('dry-run mode simulates bash command routing to uops', async () => {
  const { run } = mount({ 
    dryRun: { enabled: true, logLevel: 'verbose', simulateShell: true },
    riskAnalysis: { enabled: true, threshold: 'medium' }
  })
  
  // This is a command that shellops can translate
  const decision = await run('bash', { command: 'cat test.txt' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
  assert.ok(decision.info.simulation)
  assert.ok(decision.info.simulation.uopsOp)
})

test('dry-run mode for non-gated tools', async () => {
  const { run } = mount({ dryRun: { enabled: true, logLevel: 'summary' } })
  
  const decision = await run('skill', { name: 'test' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
  assert.equal(decision.info.simulation.tool, 'skill')
})

test('dry-run disabled by default', async () => {
  const { run } = mount({})
  
  const decision = await run('read', { file_path: 'test.txt' })
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'UOPS_REQUIRED')
})

test('dry-run config validation accepts valid options', async () => {
  const { run } = mount({ 
    dryRun: { enabled: true, logLevel: 'verbose', simulateShell: false }
  })
  
  const decision = await run('read', { file_path: 'test.txt' })
  assert.equal(decision.kind, 'allow')
  assert.equal(decision.info.code, 'UOPS_DRY_RUN')
})

test('dry-run config validation rejects invalid logLevel', async () => {
  try {
    const { run } = mount({ dryRun: { logLevel: 'invalid' } })
    throw new Error('Should have thrown')
  } catch (e) {
    if (e.message.includes('Should have thrown')) throw e
    assert.ok(e.message.includes('must be one of: none, summary, verbose'))
  }
})