# oidcraft

An OpenID Provider library: RFC-compliant core, runtime-portable, pluggable storage, and identity
brokering as a first-class mode.

## Docs

**Root `ARCHITECTURE.md`, `REQUIREMENTS.md` and `PLAN.md` are the entry points** — how it is built,
what it must do, and what is left. Each is one file carrying the current answer and no history.
Read the relevant one before anything else.

- **Before implementing anything, read twice:** `REQUIREMENTS.md` for the `FR-*`/`NFR-*` the
  request is about — the actual text, not the request's paraphrase of it — and `ARCHITECTURE.md`
  for what it would touch. If a real conflict turns up, stop and say what it is; do not implement
  until it is explicitly resolved.
- **A requirement id is a citation, not a hint.** `FR-*`, `NFR-*` and `G-*` ids are stable and are
  how requirements, architecture and code refer to each other. When either cites an id, look it up;
  when writing either, cite the id rather than restating the requirement.
- `PLAN.md` is working state — tick items off and add notes as work lands. The other two change
  only when the answer changes.

## Conventions

`ARCHITECTURE.md` §9 is normative. In short:

- **No commentary in code.** One exception: a fact the code cannot state and a reader could violate
  — an invariant, a constraint, a deliberate omission. One line, citing the `FR-*`/`NFR-*` id.
- **No explicit return type where it can be inferred.**
- **No file extension on a relative import** — `from './adapter'`, never `'./adapter.js'`.
- **No `@/` alias in `apps/*`** — it resolves under `bun build` but not under `Bun.serve`'s dev
  bundler. App-internal imports are relative (ARCHITECTURE.md §1.1).
- **Server code reads `Bun.env.X`; only browser-reachable code reads `process.env.X`.** Never
  `import.meta.env`, never a destructure or indexed read. Only `OIDCRAFT_PUBLIC_*` is inlined into
  a client bundle.
- **A file using a Bun global carries `/// <reference types="bun" />` itself.**
- **One word per meaning (ARCHITECTURE.md §9.3).** Storage verbs: `find`/`findBy*` (one or
  `undefined`), `list`/`listBy*`, `upsert` and `destroy` (unconditional), `create` and `destroyIf`
  (atomic, resolve a boolean), `update` (only the fields given, never creating, resolves whether the
  record existed). An instant is `EpochMillis` everywhere but a protocol claim, and a record composes
  `Created`/`Timestamped`/`Expiring`/`Used` rather than declaring `createdAt` and kin again; the end of
  something a record holds is that thing's `Expiring`, nested (`family.expiresAt`, `lock.expiresAt`). _Provider_ is oidcraft; an external IdP is an _upstream_, though a
  field named for a token claim keeps the claim's name (`idp`). _Sign up_ makes an account,
  _register_ adds a WebAuthn credential, _client registration_ is FR-C9's. A _grant_ is the consent
  record; a _grant type_ is never shortened to _grant_ in a name. Above storage the verbs are fixed
  too: `assert*` throws, `check*` returns a refusal, `verify*` is a signature or proof, `resolve*`
  turns a reference into what it names, `redeem*` is every grant type; `xOf` never refuses, `xFor`
  may, `xFrom` refuses malformed untrusted input. `on*` is only ever an event, never a hook. A
  refusal is `{ ok: false, reason }`.
- Formatting is settled by `biome.json` and applied by `bun run format`. Do not argue with it.

## Hard rules

These are the ones where a plausible-looking change is a security bug:

- **The core never imports `node:*`** and never reads `X-Forwarded-*` on its own authority.
  The issuer is configuration (FR-R1, FR-R4, NFR-S6).
- **A runtime global belongs to its own entry.** `node:` only in `./runtimes/node`, `Bun.` only in
  `./runtimes/bun`, `Deno.` only in `./runtimes/deno`. Only Node needs an HTTP bridge; every runtime needs a context provider,
  because client IP and the TLS client certificate are not on `Request` anywhere (ARCHITECTURE.md §3.1).
- **The core performs no I/O and holds no state across requests.** Everything goes through the
  `Adapter` (FR-A1).
- **PKCE is required except for the one OAuth 2.1 exemption** — a confidential client the host
  opted out, on a request carrying a `nonce` — and never for a public client, nor for a dynamically
  registered one the host's `registrationPolicy` did not vouch for. Refresh tokens rotate — the only exception
  is a client under the FAPI 2.0 profile, confidential and sender-constrained — and replaying a
  single-use artifact revokes its grant; neither is a configuration flag (FR-C3, FR-T3, FR-T4, FR-C21).
- **Account linking defaults to `(upstream, subject)`.** Never add email matching as a default —
  it is an account-takeover primitive against any upstream that does not verify addresses
  (FR-F5, NFR-S8).
- **The library never decides who is an administrator** (FR-M1).

## Commands

Always `bun`, never npm/yarn/pnpm.

**Run `bun run verify` before every commit.** It is the CI sequence in CI's order and stops at
the first failure — printing four exit codes and reading past a red one is how this repo got two
broken pushes.

```sh
bun install
bun run dev              # server (3001) + client (3000)
bun run dev:server
bun run dev:client
bun run typecheck        # bun check everywhere; it runs a package's `check` script when there is one
bun run test
bun run lint             # biome check ., then bun lint for the promise rules (bunfig.toml); it needs a build
bun run format           # biome check --write .
bun run conformance      # OpenID Foundation suite against apps/demo-server
bun run smoke            # the demo apps clicked through in a headless browser (Bun.WebView); a Chromium
                         # it does not find on PATH is named by BUN_CHROME_PATH
bun run bench            # the token flows over memory, Postgres and Redis: rates, and storage trips in a row
bun run docs             # the docs site, VitePress on :5173
```

## Gotchas

- **Every published package is `@oidcraft/<directory>`.** `packages/provider` is `@oidcraft/provider`,
  `packages/vue` is `@oidcraft/vue`. `bun run --filter` matches package names, not directories.
- **The provider is nine subpath entries; storage is its own packages** (ARCHITECTURE.md §2.1–2.2).
  `@oidcraft/adapter` is the contract the provider depends on; `@oidcraft/drizzle`, `kysely`, `typeorm`
  and `redis` peer on it and **never on the provider** — do not add that edge. Each package's
  `verify-entries.ts` runs in its `build` and fails on an undeclared import, an inlined sibling, a
  storage library in the provider, or `node:` outside the `./runtimes/node` entry. Release
  `core`, then `adapter`, then the provider and the adapters: `adapter` takes the client's identity
  types from `core`.
- **`@oidcraft/core` and `@oidcraft/client` are published dependencies, not compiled in.** `core` is
  the protocol, used by `@oidcraft/provider/broker` _and_ by every client binding; `client` is the
  stateful browser-facing half and is for the bindings only — the server never depends on it, which
  is what keeps `localStorage` structurally out of it. Each `verify-entries.ts` fails the build on an
  import `package.json` does not declare, on a compiled-in copy, or on `@oidcraft/client` in the
  server. Do not add either to `peerDependencies` (ARCHITECTURE.md §2.1–2.2).
- **A sibling is `workspace:^` in `dependencies`, so never `npm publish` from a package directory.**
  npm ships `workspace:^` verbatim and the package is broken on install; `bun pm pack` rewrites it.
  Publish the tarball: `bun pm pack` then `npm publish <file>.tgz --access public`, which is what
  `publish.yml` does. `core` before `client` before the bindings (ARCHITECTURE.md §11).
- **`@oidcraft/client` must keep `@oidcraft/core` external.** Bundling it puts a second copy of every
  protocol type in `client`'s declarations, and a binding that imports `OAuthFunctions` from one and
  is handed the other fails its own dts emit with TS4023 "cannot be named".
- **Do not add a `paths` alias in `packages/provider/tsconfig.json` for a sibling package.** Pointing
  one at `../<pkg>/src` makes tsdown's declaration emit write `.d.ts` files beside that package's
  sources. Each package type-checks against the built `.d.mts`, which is what a consumer resolves
  anyway; `bun run --filter` builds siblings first.
- **`bun install` honours a `!` exclusion in `workspaces`; `bun run --filter` does not.** The filter
  globs directories, so an excluded directory's scripts still run under `bun run --filter='*'` — with
  no dependency ordering, because there is no workspace edge. That is why `apps/demo-angular`'s real
  build is named `bundle`: as `build` it raced `packages/angular`'s tsdown `clean` and failed about
  one root build in three. Its `typecheck` keeps the plain name because that step runs after the
  build. Do not rename it back.
- **`apps/demo-angular` is not a workspace member and must not become one.** `@angular/compiler-cli`
  needs TypeScript 6 and this workspace is on 7, and bun would hoist the compiler to the root where it
  finds 7. Its own `bun install` holds **only** the compiler toolchain; every runtime package,
  `@angular/core` above all, resolves up to the root, because Angular breaks on two copies
  (`_desc is protected …`). Do not add `@angular/core`, `@angular/common`, `@angular/router` or
  `@oidcraft/angular` to that app's `package.json` (ARCHITECTURE.md §8.4).
- **There is no build step for the apps.** `bun index.html` is the client — Bun bundles Vue, compiles Tailwind
  and inlines `OIDCRAFT_PUBLIC_*` itself. The server runs from source. Do not add a bundler or a
  `dist/`; `build` scripts are typechecks. The one exception is `apps/docs`: VitePress, with Vite
  contained there, built by its `bundle` script and deployed by `docs.yml` (ARCHITECTURE.md §8.5). Biome's markdown
  formatter flattens YAML front-matter, so `biome.json` leaves `apps/docs/**/*.md` unformatted.
- **Each app needs its own `bunfig.toml`.** Bun reads plugins from `[serve.static]` next to the
  served entrypoint, so the root one does not reach `apps/*`. Missing, it does not error — a `.vue`
  import resolves to a path string and the page renders blank.
- **`bun check` skips `.vue` files unless the tsconfig names a content mapper and the command line says
  `--runExternalCode`.** Every `typecheck` is `bun check`, which defers to a package's `check` script:
  `bun check --no-script -p tsconfig.vue.json --runExternalCode` in each package with SFCs, TypeScript 6 `tsc`
  in the Angular demo. Never drop that `check` script — the package would still pass, with its components
  unchecked — and never move `contentMappers` into `tsconfig.json`: type-aware `bun lint` refuses it. Do not
  drop `typescript`: tsdown emits declarations with it (ARCHITECTURE.md §1.2).
- **The credential form is split by purity, not by consumer.** `@oidcraft/core` holds the rules and
  the view — pure, so the OP's server-rendered login screen validates with the same
  `oauthFieldError` a browser binding does, and `@oidcraft/provider/interaction` re-exports them for a host
  replacing those screens. `@oidcraft/client` holds only the stateful controller. A binding is a
  reactive wrapper over one `view` and nothing more; do not re-explode it into a property per field.
- **The screens live in `packages/ui` (`@oidcraft/ui`): private, no build, imported from source.**
  They are server-rendered Vue with no script and must keep working as plain posting forms: the
  conformance suite's browser runs little JavaScript, and `screens.test.ts` pins what its plan
  clicks on. Brand, theme and form URLs are passed in per issuer, never hardcoded (ARCHITECTURE.md §8.1).
  A browser bundle imports `@oidcraft/ui/components` and `@oidcraft/ui/theme.css`, never the root:
  `bun-plugin-vue3` resolves a package `.vue` specifier as a relative path, and the root builds the
  server stylesheet at import time.
- **The suite runs as `bun test --parallel`, which gives every file its own globals; a plain `bun test`
  shares one process and one DOM between them.** `scripts/test-dom.ts` registers happy-dom for both, so
  a test still never deletes or replaces `globalThis.document` without putting it back: the tests after
  it in the file, or in a plain run every later file, lose it. `bunfig.toml` has no key for the flag.
- **Bun's dev server serves an HTML bundle only to a `Host` of `localhost` or the name it listens on;
  `0.0.0.0` does not widen it.** Serving the demo under another name, as Proton Pass needs for a
  passkey, takes `SERVER_HOSTNAME` (`.cert/README.md`). `bun index.html` takes neither a certificate
  nor a hostname, so `apps/demo-vue` stays on `http://localhost`.
