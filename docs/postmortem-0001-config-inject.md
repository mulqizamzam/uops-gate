# Post-mortem 0001: all DSH native tools failed with `cannot get property "config" without inject`

Date: 2027-01-02
Status: fixed
Affected: `uops-gate` bundle in the `web` profile

## Symptom

Every DSH-native tool call (`bash`, `read`, `write`, `edit`, `apply_patch`,
`glob`, `grep`, `todo_write`, `skill`, `get_goal`, `pctx_*`, `load_deferred_tools`)
failed with the exact error:

```
Error: cannot get property "config" without inject
```

Only MCP tools that do not pass through the `tools/pre-execute` hook
(`mcp__uops__uops_fs`, `mcp__uops__uops_exec`, `mcp__*__load_tools`) kept working.

## Root cause

`index.js` registers a `tools/pre-execute` hook (line 4124) and resolves its
effective config inside `getEffectiveConfig()` (line 4009). The first draft of
that helper read `ctx.config` first:

```js
if (typeof ctx.config?.effective === 'function') return ctx.config.effective()
```

In Cordis, a context property is a *service* resolved by the reflect proxy
(`deepseek-harness/vendor/cordis/src/reflect.ts:185`). When a plugin reads a
service it does not declare in `inject`, the proxy throws
`cannot get property "<prop>" without inject`. `uops-gate` declares only:

```js
export const inject = ['tools']   // index.js:446
```

So the first native tool call reached the hook, the hook called `current()` →
`getEffectiveConfig()` → `ctx.config`, and the proxy threw. The rejection
propagated out of the hook and broke **every** native tool call, not only file
tools. `mcp__uops__*` survived because the hook returns `next()` before
reading config (line 4128).

The earlier committed code (HEAD `bc3d5ff`) read only
`ctx.fiber.effectiveConfig` (a reserved Cordis property reached as `ctx.fiber`),
so it never hit the proxy. The regression came from rewriting that helper to
"support multiple config sources" and putting the unsafe read first.

## Why the tests missed it

The test mount (`test/gate.test.js`, `mount()`) builds a plain fake `ctx` with a
plain `config` object. No proxy, no inject rule, so `ctx.config` never threw.
A regression test would have needed a getter that throws on `config`.

## Fix

`index.js:4009` now resolves `ctx.fiber.effectiveConfig` first and wraps every
service access in `try/catch` so an undeclared-service error can never escape
the hook:

```js
function getEffectiveConfig() {
  try {
    const fiber = ctx.fiber
    if (fiber && typeof fiber === 'object' && fiber.effectiveConfig !== undefined) {
      return fiber.effectiveConfig
    }
  } catch { /* undeclared service access */ }
  try {
    const cfg = ctx.config
    ...
  } catch { /* undeclared service access */ }
  return undefined
}
```

`ctx.fiber` is a reserved Cordis property (`isSpecialProperty`), not a service,
so it stays readable without `inject`.

Regression test added at `test/gate.test.js:203`
(`config lookup survives a throwing ctx.config shadow service`): the fake `ctx`
defines a `config` getter that throws the exact proxy error, and the gate must
still deny a native `read` (`UOPS_PATH_SANDBOX`, because config was resolved and
the gate is active).

## Verification

```
$ cd /home/administrator/workspace/uops-gate && node --test
ℹ tests 72  ℹ pass 72  ℹ fail 0

$ cd /home/administrator/workspace/uops && node --test
ℹ tests 650  ℹ pass 649  ℹ fail 0  ℹ skipped 1
```

Live check after the bundle reloaded (`ctx.on` + `ctx.fiber` path):
`bash` executed `echo`/`node -e`/`git status`, `todo_write` and `skill`
responded; native `read`/`write`/`glob`/`edit`/`apply_patch` were again denied
with `UOPS_REQUIRED` / `UOPS_PATH_SANDBOX`, i.e. the gate's intended outcome.

## Lesson / reminder

- In Cordis, never read `ctx.<service>` unless `<service>` is in `inject`.
  Reserved fibers (`ctx.fiber`, `ctx.events`, …) are different — check
  `isSpecialProperty` in `vendor/cordis/src/reflect.ts`.
- Any code inside a `tools/pre-execute` hook must be fail-safe: an exception
  there disables the whole tool surface. Wrap optional service reads in
  `try/catch`.
- When adding a "fallback config source" chain, put the untyped/optional source
  last, not first, and prove the declaration matches.
- Tests must mimic the runtime proxy (`inject` guard), not just a plain object.
