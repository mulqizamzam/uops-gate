// Benchmarks the uops-gate pre-execute hook in-process.
// Usage: node bench/gate-bench.mjs [baseline-index.js]
// With a baseline (for example a git worktree or `git show HEAD:index.js`),
// runs an interleaved A/B and prints us/op for each side.
import { performance } from 'node:perf_hooks'
import * as current from '../index.js'

const baseline = process.argv[2] ? await import(process.argv[2]) : null
const WS = '/home/administrator/workspace'

function mount(plugin) {
  let handler
  plugin.apply({
    tools: { get: () => ({}), execute: async () => ({}) },
    get(service) {
      return service === 'workingDirectory' ? { get: () => WS } : undefined
    },
    on(event, fn) { handler = fn; return () => {} },
    logger: { warn() {} },
  }, {})
  return (name, args) => handler({ name, arguments: args, agent: {} }, async () => ({ kind: 'allow' }))
}

const cases = {
  'allow bash (npm test)': ['bash', { command: 'npm test' }],
  'deny bash (cat README.md)': ['bash', { command: 'cat README.md' }],
  'deny bash (grep -rn TODO src)': ['bash', { command: 'grep -rn TODO src' }],
  'deny read': ['read', { file_path: 'a.txt', offset: 1, limit: 20 }],
  'deny grep': ['grep', { pattern: 'TODO', path: 'uops', include: '*.js' }],
  'allow skill': ['skill', { name: 'x' }],
  'allow mcp tool': ['mcp__uops__uops_fs', { action: 'read', path: 'a' }],
}

const median = (xs) => xs.sort((a, b) => a - b)[xs.length >> 1]
const N = 4000
const ROUNDS = 11

console.log('scenario | before us/op | after us/op | speedup')
for (const [label, [name, args]] of Object.entries(cases)) {
  const beforeSamples = []
  const afterSamples = []
  for (let round = 0; round < ROUNDS; round++) {
    const order = round % 2 === 0
      ? [[current, afterSamples], [baseline, beforeSamples]]
      : [[baseline, beforeSamples], [current, afterSamples]]
    for (const [plugin, samples] of order) {
      if (plugin === null) continue
      const run = mount(plugin)
      for (let i = 0; i < 300; i++) await run(name, args)
      const t0 = performance.now()
      for (let i = 0; i < N; i++) await run(name, args)
      samples.push((performance.now() - t0) * 1000 / N)
    }
  }
  const ma = median(afterSamples)
  if (baseline === null) {
    console.log(`${label} | - | ${ma.toFixed(2)} | -`)
    continue
  }
  const mb = median(beforeSamples)
  console.log(`${label} | ${mb.toFixed(2)} | ${ma.toFixed(2)} | ${(mb / ma).toFixed(2)}x`)
}
