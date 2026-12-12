/**
 * Enable Node's ambient typings for `packages/dsh-link` only.
 *
 * The package's `tsconfig.json` (repo skeleton, not owned by this task) sets
 * `"types": []`, which suppresses the automatic inclusion of `@types/node`; every
 * `node:*` import in `src/ports` and `src/core` would then be unresolvable.
 *
 * A triple-slash reference is scoped to this program: Node built-ins typecheck for
 * this package and every other workspace package keeps its `types: []` behaviour.
 * `@types/node` is a devDependency of `dsh-link` for exactly this reason.
 */

/// <reference types="node" />
