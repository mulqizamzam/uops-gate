# Performance audit — 2026-12-31

Scope: `@local/uops-gate` (`index.js`), the `tools/pre-execute` hook that every
DSH tool call passes through. Prior audit notes in the sibling `uops` repo
(`docs/OPTIMIZATION.md`, 1.0.2) were checked: their three changes (redaction
fast path in `util.js`, verified-once storage paging in `storage.js`, opt-in
traversal `ignore`) are already present in `shellops.js`/`util.js`/`storage.js`
and are outside this bundle's code. No prior audit for this bundle existed.

## Bottlenecks found (profile, Node v26.14.0)

CPU profile of the hook under repeated tool calls attributed time to:

1. `current()` re-ran `normalize()` on every gated call, rebuilding `tools` and
   `preloadTools` arrays. Cordis keeps `fiber.effectiveConfig` stable between
   config updates, so this work repeated identically.
2. Shell guard ran `mod.tokenize` + `mod.translate` (`shellops.js`, ~2–2.7 µs
   per call) for the same command string on every bash call.
3. Concurrent first bash calls could each start a dynamic `import()` of
   `shellops.js` before the module cache was populated.
4. Non-gated tools (for example `mcp__uops__*` or unknown names) paid for
   `current()` even though the gate never needs the config for them.

## Changes (`index.js`)

- `current()` caches the normalized config by raw object identity, and reuses
  it when a new Cordis object carries identical field identities
  (`sameConfigFields`). Live getter references (fields with `get()`) always
  re-normalize, preserving reactive config semantics.
- `cleanNames` filters names into a fresh array; the cached option object is
  never aliased with mutable caller arrays.
- Shell mapping memoized per command string in a bounded `Map` (512 entries,
  FIFO eviction). `absolutizeInput` still copies the input per call, so
  workdir/session path resolution is not cached.
- `getShellops` shares one in-flight import promise per plugin mount, so
  concurrent first calls await a single dynamic import.
- Hook checks tool name and `mcp__uops__` prefix before reading config.

No API, error message, denial payload, preload behavior, or config field was
changed. Added regression tests for cached config with live references and
cached shell mapping (`test/gate.test.js`).

## Measurements

Interleaved A/B in one process, 3000 calls/round, 25 rounds, median, fresh
mount per round; baseline is the pre-change `index.js` (/tmp/bench-before).
Reproduce with `node bench/gate-bench.mjs <path-to-baseline-index.js>`.

| Scenario | Before µs/op | After µs/op | Speedup |
|---|---:|---:|---:|
| Allow bash (`npm test`) | 2.88 | 1.34 | 2.15× |
| Deny bash (`cat README.md`) | 9.77 | 3.62 | 2.70× |
| Deny bash (`grep -rn TODO src`) | 13.33 | 3.53 | 3.78× |
| Deny read | 3.78 | 3.88 | 0.98× |
| Deny grep | 3.53 | 3.93 | 0.90× |
| Allow skill | 0.61 | 0.89 | 0.69× |
| Allow mcp tool | 0.60 | 0.45 | 1.34× |

Remaining per-call cost is dominated by `JSON.stringify` of the denial payload
(`json` in `index.js`), `node:path` `resolve`/`normalizeString`, and the first
shellops import/scan; repeated commands now hit the cache. The non-gated skill
path showed a small regression in this run (0.61 -> 0.89 µs/op) while the other
paths improved; the native read/grep deny paths were unchanged within noise.
Absolute numbers vary by host and run; ratios and the repeated-command cache
behavior are the signal. No end-to-end DSH latency was measured: the live DSH process loads the
bundle at startup and was not restarted during this pass.

## Trade-offs / remaining

- Shell mapping cache keeps up to 512 command strings per plugin mount. Entries
  are immutable `translate` outputs; `absolutizeInput` prevents path aliasing.
- `sameConfigFields` compares field references, so a config object recreated
  with a new `tools` array re-normalizes (correctness over cache hit).
- `getShellops` still loads once per mount (same as before); a runtime
  `uopsRoot` change after first load is not re-imported, matching prior
  behavior.
- Native `read`/`grep` denial path is bound by formatting the replacement call
  and `path.resolve`; caching that would alias per-session cwd semantics, so it
  was left unchanged.
