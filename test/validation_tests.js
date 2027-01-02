// Config validation tests
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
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

test('config validation rejects invalid mode', async () => {
  try {
    const { run } = mount({ mode: 'invalid' })
    throw new Error('Should have thrown')
  } catch (e) {
    if (e.message.includes('Should have thrown')) throw e
    assert.ok(e.message.includes('invalid value "invalid"'))
    assert.ok(e.message.includes('must be one of'))
  }
})

test('config validation rejects invalid riskThreshold', async () => {
  try {
    const { run } = mount({ riskAnalysis: { threshold: 'invalid' } })
    throw new Error('Should have thrown')
  } catch (e) {
    if (e.message.includes('Should have thrown')) throw e
    assert.ok(e.message.includes('does not match any allowed schema variant'))
  }
})

test('config validation rejects invalid rateLimit maxRequests', async () => {
  try {
    const { run } = mount({ rateLimit: { maxRequests: 0 } })
    throw new Error('Should have thrown')
  } catch (e) {
    if (e.message.includes('Should have thrown')) throw e
    assert.ok(e.message.includes('value 0 below minimum 1'))
  }
})

test('config validation rejects unexpected property', async () => {
  try {
    const { run } = mount({ unknownField: 'value' })
    throw new Error('Should have thrown')
  } catch (e) {
    if (e.message.includes('Should have thrown')) throw e
    assert.ok(e.message.includes('unexpected property'))
  }
})

test('config validation accepts valid partial config', async () => {
  // Should not throw - partial config is valid
  const { run } = mount({ 
    riskAnalysis: { enabled: true, threshold: 'high' },
    rateLimit: { enabled: false }
  })
  const decision = await run('read', { file_path: 'test.txt' })
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'UOPS_REQUIRED')
})

test('config validation accepts tamperEvident option', async () => {
  // Should not throw - tamperEvident is valid
  const { run } = mount({ 
    auditLog: { enabled: true, tamperEvident: true, hashAlgorithm: 'sha256', path: '/tmp/test-audit.log' }
  })
  const decision = await run('read', { file_path: 'test.txt' })
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'UOPS_REQUIRED')
})

test('config validation rejects invalid hashAlgorithm', async () => {
  try {
    const { run } = mount({ auditLog: { hashAlgorithm: 'md5' } })
    throw new Error('Should have thrown')
  } catch (e) {
    if (e.message.includes('Should have thrown')) throw e
    assert.ok(e.message.includes('does not match any allowed schema variant'))
  }
})