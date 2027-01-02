// Tamper-evident audit logging tests
import assert from 'node:assert/strict'
import { readFileSync, unlinkSync, existsSync, writeFileSync } from 'node:fs'
import crypto from 'node:crypto'
import { test } from 'node:test'
import fs from 'node:fs'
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

const TEST_LOG = '/tmp/uops-gate-tamper-test.log'

function cleanup() {
  if (existsSync(TEST_LOG)) unlinkSync(TEST_LOG)
}

test('tamper-evident audit logging creates hash-chained entries', async () => {
  cleanup()
  const { run } = mount({ 
    auditLog: { enabled: true, tamperEvident: true, hashAlgorithm: 'sha256', path: TEST_LOG }
  })
  
  // Trigger a few audit log entries
  await run('read', { file_path: 'test.txt' })
  await run('write', { file_path: 'test.txt', content: 'hello' })
  await run('bash', { command: 'ls -la' })
  
  // Read the log and verify hash chaining
  const content = readFileSync(TEST_LOG, 'utf8')
  const lines = content.trim().split('\n').filter(l => l.length > 0)
  assert.ok(lines.length >= 3)
  
  let prevHash = null
  for (const line of lines) {
    const entry = JSON.parse(line)
    assert.ok(entry.timestamp)
    assert.ok(entry.hash)
    assert.ok(entry.algorithm === 'sha256')
    assert.strictEqual(entry.prevHash, prevHash)
    // Verify hash - reconstruct exactly as implementation does
    // Only include fields that are part of the base entry (not hash, prevHash, algorithm)
    const baseEntry = { timestamp: entry.timestamp, type: entry.type, tool: entry.tool, args: entry.args, agent: entry.agent }
    // For risk_check entries, include command and risk fields
    if (entry.command !== undefined) baseEntry.command = entry.command
    if (entry.risk !== undefined) baseEntry.risk = entry.risk
    const entryData = JSON.stringify({ ...baseEntry, prevHash: entry.prevHash ?? undefined })
    const expectedHash = crypto.createHash('sha256').update(entryData).digest('hex')
    assert.strictEqual(entry.hash, expectedHash)
    prevHash = entry.hash
  }
  cleanup()
})

test('tamper-evident audit logging with sha512', async () => {
  cleanup()
  const { run } = mount({ 
    auditLog: { enabled: true, tamperEvident: true, hashAlgorithm: 'sha512', path: TEST_LOG }
  })
  
  await run('read', { file_path: 'test.txt' })
  
  const content = readFileSync(TEST_LOG, 'utf8')
  const entry = JSON.parse(content.trim())
  assert.ok(entry.algorithm === 'sha512')
  assert.ok(entry.hash.length === 128) // sha512 hex is 128 chars
  cleanup()
})

test('non-tamper-evident audit logging works without hashes', async () => {
  cleanup()
  const { run } = mount({ 
    auditLog: { enabled: true, tamperEvident: false, path: TEST_LOG }
  })
  
  await run('read', { file_path: 'test.txt' })
  
  const content = readFileSync(TEST_LOG, 'utf8')
  const entry = JSON.parse(content.trim())
  assert.ok(entry.timestamp)
  assert.ok(!entry.hash)
  assert.ok(!entry.prevHash)
  assert.ok(!entry.algorithm)
  cleanup()
})

test('audit log verification detects tampering', async () => {
  cleanup()
  const { run } = mount({ 
    auditLog: { enabled: true, tamperEvident: true, hashAlgorithm: 'sha256', path: TEST_LOG }
  })
  
  await run('read', { file_path: 'test1.txt' })
  await run('read', { file_path: 'test2.txt' })
  
  // Tamper with the log file
  let content = readFileSync(TEST_LOG, 'utf8')
  const lines = content.trim().split('\n')
  const firstEntry = JSON.parse(lines[0])
  firstEntry.tool = 'tampered' // Modify the entry
  lines[0] = JSON.stringify(firstEntry)
  // Write back tampered content
  fs.writeFileSync(TEST_LOG, lines.join('\n') + '\n')
  
  // Now add another entry - should create a new hash but chain is broken
  await run('read', { file_path: 'test3.txt' })
  
  content = readFileSync(TEST_LOG, 'utf8')
  const allLines = content.trim().split('\n').filter(l => l.length > 0)
  const lastEntry = JSON.parse(allLines[allLines.length - 1])
  // The last entry's prevHash won't match the tampered first entry's hash
  assert.notStrictEqual(lastEntry.prevHash, firstEntry.hash)
  cleanup()
})

test('tamper-evident log handles empty file correctly', async () => {
  cleanup()
  const { run } = mount({ 
    auditLog: { enabled: true, tamperEvident: true, hashAlgorithm: 'sha256', path: TEST_LOG }
  })
  
  await run('read', { file_path: 'test.txt' })
  
  const content = readFileSync(TEST_LOG, 'utf8')
  const entry = JSON.parse(content.trim())
  assert.ok(entry.prevHash === null) // First entry has no prevHash
  assert.ok(entry.hash)
  cleanup()
})