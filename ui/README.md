# Symbolon UI (`ui/`)

The shared React UI of the desktop app (Wails, AP 2.2) and the browser extension (AP 2.4); AP 2.1 of
`docs/umsetzungsplan.md`. There is **no web vault**: this code never talks to the network, never holds keys and never
decrypts anything. Everything it shows comes through one typed interface, `VaultBackend`
([`src/backend/types.ts`](src/backend/types.ts)). The look follows the approved mockups in
[`docs/design/mockups.html`](../docs/design/mockups.html).

## Layout

| Path | Content |
|---|---|
| `src/backend/types.ts` | `VaultBackend` contract and data types (items, vaults, sharing state, security report), `BackendError` |
| `src/backend/schema.ts` | Item types and field kinds of `core/items` for the editor; which kinds are concealed |
| `src/backend/fake.ts`, `sample.ts`, `fake-history.ts` | In-memory `FakeBackend` with sample data, versions and the diff of two versions, for tests and the dev preview (no crypto, never real data) |
| `src/App.tsx` | Entry point for every host: `<App backend={…} messages={…} />`, lock handling, error boundary |
| `src/screens/` | Lock screen, main view (sidebar, item list, search), item view with attachments, history dialog with diff, trash, item editor, command palette, security center |
| `src/components/` | Shared pieces (avatar, empty/error/loading states, toast, confirmation dialog, inline SVG icons) |
| `src/components/ui/` | shadcn/ui-derived primitives (button, input, badge, dialog), adapted; see "Dependencies" |
| `src/i18n/` | Message catalogue (`de.ts`, the reference) and a small typed translator; English is a second `Messages` object |
| `src/lib/` | Small hooks: `useAsync`, `useReveal` (secret reveal with timeout), shortcuts, `cn` |
| `src/main.tsx` | Dev preview entry with the `FakeBackend` |

## Commands

Node 24 (`.nvmrc`), npm. Run heavy commands with `nice -n 10`, one at a time (`docs/engineering.md`).

```sh
npm ci --ignore-scripts   # install exactly the lockfile, no lifecycle scripts
npm run dev               # preview with sample data on http://127.0.0.1:5173 (no CSP in dev mode)
npm run lint              # ESLint incl. the attack-surface rules below, no inline disables
npm run typecheck         # tsc, strict
npm run coverage          # Vitest + Testing Library + axe, coverage gate
npm run build             # production build into dist/ with the CSP <meta> tag
npm run preview           # serve dist/ on http://127.0.0.1:4173 (CSP enforced)
```

CI runs the same steps in the job `ui` of `.github/workflows/ci.yml`, plus `npm audit signatures` and `npm audit`.

## The backend contract

`VaultBackend` is deliberately narrow, in the spirit of "schmale Bindings" (konzept 9.3): list and search items, get
one item, reveal one field, copy one field, TOTP code, open a URL, favourite, generate a password, create and update
an item, overview of vaults, security report and alert decisions, lock state, unlock and lock. AP 2.6 adds
attachments (`addAttachment`, `saveAttachment`, `removeAttachment`), the trash (`listTrash`, `moveToTrash`,
`restoreItem`, `purgeItem`, `Overview.trashCount`) and history with diff (`getHistory`, `getDiff`, `revealDiffValue`;
spec 04 §4–§6). AP 2.8 fills the security report with the password health of spec/10: per item the categories
`exposed`, `reused`, `weak` (problems) and `old`, `totp-available`, `passkey-available` (hints) with a number, the
totals and the state of the breach check; the security center lists them by category with links to the items.
There is no "export everything" and no call that returns all secrets. Rules every implementation must
keep (also in the file header):

- Lists and item details carry **no concealed values** (`FieldView.value === null`); a value leaves the backend only
  through `revealField` after a user action.
- Diff results carry **no secret values** either: a `DiffEntry` with `secret: true` (concealed field kinds, notes,
  TOTP, passkey; HI-6) has `old` and `new` null, its values leave the backend only through `revealDiffValue` after a
  user action, and TOTP and passkey values never (`revealDiffValue` rejects with `invalid`). The backend computes the
  diff from two verified versions; a server never supplies one (T12). `ItemHistory.withheld` reports versions the
  server withheld (HI-4).
- File contents never pass through the UI: `addAttachment` and `saveAttachment` show the operating system's file
  dialogs and encrypt, upload, download and verify in the backend (no partial file on `withheld` or `integrity`,
  AT-10). Cancelling resolves `null`/`false`, not an error.
- Trashed items appear only in `listTrash`; lists, search, the palette and `getItem` (`not-found`) never return them.
  Purging is final: the UI asks in a confirmation dialog first.
- Copying goes through `copyField`/`copyTotpCode`; the backend writes the clipboard and clears it after
  `clearsAfterSeconds` (konzept 12.3: 30 s).
- URLs open only through `openUrl`; the backend checks the scheme and opens the system browser (IT-8).
- Rejections are `BackendError`s with a code. The UI shows a catalogue text per code, never `error.message`.
- `onLockChange` reports every lock change, including auto-lock; the UI then unmounts everything that held values.
- Item types the client does not know arrive as `type: null` (IT-9) and are shown as "nicht unterstützt".
- The security report is computed by the backend on the client (spec/10); it names items and numbers, never a
  password, a hash or a hash prefix, and the breach check is the backend's only network contact for it.

## Dependencies

Runtime (shipped in the bundle):

| Package | Why |
|---|---|
| `react`, `react-dom` | The UI framework chosen in konzept 9.2 for desktop app and extension. Pulls in `scheduler`. |
| `@radix-ui/react-dialog` | The only Radix primitive we need: accessible modal dialogs (focus trap, Escape, outside click, `aria-modal`, hiding the background from screen readers) for the command palette, the editor, the history and confirmations. Writing this correctly by hand is error-prone. It brings 15 small `@radix-ui/*` helpers, `aria-hidden` and `tslib`. It also depends on `react-remove-scroll` (+ `react-style-singleton`, `use-sidecar`, `use-callback-ref`, `get-nonce`, `detect-node-es`), which is installed but **not bundled**: we do not use `Dialog.Overlay`, the only component that renders it (see CSP). |

Deliberately **not** used, although shadcn/ui or the template suggest them: `class-variance-authority`, `clsx`,
`tailwind-merge` (replaced by variant maps and the 3-line `cn`), `lucide-react` (inline SVG paths from the mockups),
`cmdk` (own palette on the combobox pattern, fully tested), `@radix-ui/react-select`/`scroll-area` (they inject
`<style>` elements; native `<select>` instead), TanStack Query (a small `useAsync` is enough without a network),
an i18n framework (a typed catalogue and `Intl.PluralRules`/`Intl.RelativeTimeFormat`), fonts and icon fonts.

Development only (never shipped):

| Package | Why |
|---|---|
| `typescript` | Strict typechecking (6.0: `typescript-eslint` does not support 7.x yet) |
| `vite` | Dev server and production bundler (JSX via its built-in transform; no `@vitejs/plugin-react`) |
| `tailwindcss`, `@tailwindcss/vite` | Utility CSS compiled to one static stylesheet; the shadcn/ui styling base |
| `vitest`, `@vitest/coverage-v8` | Test runner and coverage gate |
| `jsdom` | DOM for the tests |
| `@testing-library/react`, `@testing-library/dom`, `@testing-library/user-event` | Tests through roles, labels and real keyboard/pointer events |
| `axe-core` | Accessibility checks of every screen (used directly; `vitest-axe` would only wrap it) |
| `eslint`, `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks` | Lint, type-aware rules, rules of hooks and React Compiler checks |
| `@types/react`, `@types/react-dom` | Types |

### Supply chain

- Exact versions only (`.npmrc`: `save-exact=true`); `package-lock.json` is committed with an `integrity` hash for
  every package. CI installs with `npm ci --ignore-scripts`; `.npmrc` also sets `ignore-scripts=true`, so no
  `preinstall`/`postinstall` script ever runs (none of the current packages has one).
- Every version is at least two weeks old at the time it is added. Add or update a package with
  `npm install --before="$(date -d '-14 days' +%F)" --save-exact <name>@<version>` so that the transitive versions
  are old enough too. Renovate (`renovate.json`, rule "UI") waits 14 days for `ui/**` and groups the updates.
- `overrides.minimatch = 11.0.5`: the versions resolved for `eslint` 10.14 and `typescript-eslint` 8.72 pulled
  `minimatch` 10.2.6 (GHSA-g3hv-75wg-m249, ReDoS, development only). 11.0.5 is the fixed line that newer `eslint`
  releases use. Remove the override when Renovate brings `eslint` ≥ 10.15 and `typescript-eslint` ≥ 8.73.
- CI checks registry signatures (`npm audit signatures`) and known vulnerabilities (`npm audit --audit-level=moderate`).
- `konzept.md` mentions pnpm; the UI uses npm (lockfile with integrity hashes, `npm ci`, no extra tool to install).

## Attack-surface rules (ESLint, `eslint.config.js`)

`npm run lint` fails on: `dangerouslySetInnerHTML`, `innerHTML`/`outerHTML`, `insertAdjacentHTML`,
`document.write`, `eval`, `new Function`, implied eval, `javascript:` URLs, `console.*`, `fetch`, `XMLHttpRequest`,
`WebSocket`, `EventSource`, `navigator.sendBeacon`, `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`,
`window.open`, `location.assign/replace` and `navigator.clipboard`. Inline `eslint-disable` comments are switched off
(`noInlineConfig`); an exception needs a reviewed change of the config.

## Content Security Policy

The build injects this policy as `<meta http-equiv="Content-Security-Policy">` right after the charset, before any
script (`vite.config.ts`, constant `CSP`):

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none';
object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none';
require-trusted-types-for 'script'; trusted-types 'none'
```

- No `'unsafe-inline'`, no `'unsafe-eval'`, no nonces: the build emits one script file and one stylesheet, no inline
  script or style, no `data:` URIs (`assetsInlineLimit: 0`) and no module-preload polyfill.
- The UI never sets inline styles. Radix sets a few style properties through the CSSOM (`element.style.x = …`),
  which CSP does not restrict. Radix's `Dialog.Overlay` would mount `react-remove-scroll`, which inserts a `<style>`
  element at runtime and violates `style-src 'self'`; our dialog renders its own backdrop instead (scroll locking is
  not needed, the shell never scrolls the body). Verified in Chromium with the built app: no CSP violation and no
  `<style>` element while dialogs are open.
- Trusted Types with no policy at all: nothing in the UI writes HTML; React only uses HTML sinks for
  `dangerouslySetInnerHTML`, which is banned.
- Hosts that can send headers (Wails asset server) send the same policy as a header and add
  `frame-ancestors 'none'` (not allowed in `<meta>`). The extension repeats it in `content_security_policy`.
- The dev server (`npm run dev`) runs without CSP because hot reloading injects styles; `npm run preview` enforces it.

## Secrets in the UI

- Concealed fields render a fixed-length mask (`••••••••••••`, no length leak) plus a screen-reader text
  "verborgen". The plaintext is fetched with `revealField` only after "Zeigen" and rendered as a **text node** only.
- `useReveal` hides it again after 30 s, when the window loses focus or becomes hidden, on "Verbergen", when another
  item is opened (the item view is keyed by id) and on lock (the whole main view unmounts). Hiding drops the
  reference; JavaScript cannot wipe strings, so reveals stay short and on demand.
- Never in attributes, titles, ARIA labels, URLs, logs or storage. The editor uses **uncontrolled** inputs for
  concealed values (React mirrors controlled values into the `value` attribute); generated passwords are written to
  the input's `value` property. Existing concealed values are never loaded into the editor: an empty field keeps
  the stored value.
- Copy only through the backend; the toast says when the clipboard will be cleared, never what was copied.
- History diffs (`HistoryDialog.tsx`) show secret changes as a fixed mask with a "Zeigen" button per entry; the
  revealed old and new values are text nodes held by `useReveal` (same timeout, blur and lock rules, and dropped when
  another version is chosen). TOTP and passkey changes only say "geändert (geheim)" and have no button.
- The TOTP **code** (valid for one period) is visible as in the approved mockup; the TOTP **seed** never reaches the
  UI. Notes are shown like in the mockup; put secrets into concealed fields.
- Tests (`ItemDetail.test.tsx`, `ItemEditor.test.tsx`, `HistoryDialog.test.tsx`) check that a secret is in no text
  node, attribute or form value before reveal, only in a text node after it, and gone after timeout, blur and lock.
- Destructive actions ask first (`components/confirm.tsx`, focus starts on "Abbrechen"): removing an attachment and
  purging an item. Moving to the trash does not ask: it can be undone for 30 days.

## Accessibility and keyboard

Every screen and state has an axe-core test (`expectAccessible` in `src/test/helpers.tsx`, run on the whole document
including dialogs). `color-contrast` is off in jsdom (no layout); the tokens in `src/index.css` were adjusted from the
mockup for at least 4.5:1 (e.g. `--faint`) and should be checked in the browser with axe when colours change.

| Keys | Action |
|---|---|
| Ctrl+K / ⌘K | Command palette (↑/↓, Bild↑/Bild↓, ↵ run, Ctrl/⌘+C copy the password of the selected item, Esc close) |
| Ctrl+N / ⌘N | New item |
| Ctrl+F / ⌘F | Focus the search |
| Ctrl+L / ⌘L | Lock |
| ↑/↓ in the item list | Previous/next item |

## Tests, coverage and MC/DC

Vitest with a small thread pool (`maxWorkers: 4`, `vite.config.ts`). The gate: **100 % statements, lines and
functions, ≥ 95 % branches** for `src/`; nothing is excluded except the test files and `src/test/`. Current state:
100 % in all four. Branch coverage (V8, mapped to source by `ast-v8-to-istanbul`) counts every operand of `&&`,
`||`, `??` and `?.` as a branch.

TypeScript has no MC/DC tool. As in the Go core (`docs/engineering.md`, testing standard 5) decisions are kept to a
single condition where practical. The remaining decisions with two or more conditions and the tests that flip each
condition independently:

| Decision | Tests |
|---|---|
| `ItemDetail`: edit, trash and attachment removal `supported && vault.writable` | "offers editing only in writable vaults" (true/true, writable false), "shows unsupported item types" (supported false) |
| `ItemDetail`: add attachments `editable && type !== 'totp'` | "adds an attachment …" (true/true), "offers only saving in read-only vaults and no attachments for TOTP items" (editable false; TOTP) |
| `ItemDetail`: no attachment section `attachments.length === 0 && !canAdd` | same test (read-only without files, TOTP without files: hidden; TOTP with files: shown), "adds an attachment …" (empty, can add) |
| `HistoryDialog`: TOTP/passkey `path === 'totp' \|\| path === 'passkey'` | "shows the diff to the current version with secret values masked" (totp, passkey, other paths) |
| `HistoryDialog`: mask `secret && !shown`, reveal button `secret && !hidden` | "… masked" (secret hidden), "reveals a secret change …" (shown), URL rows (not secret), TOTP rows (hidden) |
| `HistoryDialog`: arrow `old !== null && new !== null` | "shows changes of the type, unlabelled fields and the trash marker" (changed, added, removed) |
| `HistoryDialog`: translated type `path === 'type' && isItemType(value)` | same test (known type, unknown type, other paths) |
| `ItemDetail`: TOTP `code === null \|\| now >= validUntil` | "shows the TOTP code with a countdown and refreshes it" (null, valid, expired) |
| `ItemEditor`: keep a concealed value `value === '' && existing` | "edits an item … keeps them unless replaced" (empty/existing, typed/existing), "creates in the chosen vault" (empty/new) |
| `ItemEditor`: TOTP missing `required && secret === undefined`, then `&& !stored` | "requires a TOTP secret" (missing, given), "accepts a TOTP item with a stored secret", "creates a login" (optional) |
| `ItemEditor`: save disabled `saving \|\| (create && no writable vault)` | "disables saving while the backend works", "cannot create without a writable vault", "edits an item …" |
| `ItemEditor`: preferred vault `create && id === scope vault` | "offers to create the first item in an empty vault", "creates a login …" |
| `CommandPalette`: copy `key === 'c' && mod`, then `&& kind === 'item'` | "copies the password …", "does not copy from items without a secret, from actions or without the modifier" |
| `useAsync`: fresh result `load === load && attempt === attempt` | "loads, reloads keeping data visible …" (attempt changes), "drops results of outdated loads" (load changes) |

`FakeBackend` is a test double; its compound conditions are covered by `backend.test.ts` but not part of this table.
Purely presentational `cond && 'class'` expressions are single conditions.

## Open points for AP 2.2 (Wails) and AP 2.4 (extension)

- **Bindings:** implement `VaultBackend` on the Wails bindings (one Go method per interface method, data types as
  in `types.ts`, errors mapped to `BackendErrorCode`), with golden tests of the binding surface (testing strategy 9).
  A second entry (e.g. `src/entries/desktop.tsx`) renders `<App backend={wailsBackend} />`; `main.tsx` stays the
  preview. Decide Wails v2 vs v3: v3's runtime talks to the asset server with `fetch`, which needs
  `connect-src 'self'` in the CSP above.
- **Not in the interface yet:** sharing dialog and safety numbers (AP 2.5), restoring an older version from the
  history (HI-8; the dialog only compares), share links (AP 2.7), device management and pairing beyond the security report, settings (auto-lock
  time, clipboard time), import/export, the secret-store project view (mockup 4) and team admin (mockup 5).
- **AP 2.6 in the bindings:** `addAttachment`/`saveAttachment` open the native file dialogs in Go (no file bytes
  over the bridge); errors `sync.ErrMissing` → `withheld`, `items.ErrIntegrity` → `integrity`, `ResourceExhausted`
  → `quota`. The desktop app purges expired trash on sync (TR-3); `listTrash` only lists.
- **Security report:** the numbers come from the backend; AP 2.8 computes them (HIBP k-anonymity, weak/reused).
- **Extension (2.4):** the popup (mockup 7) is a new screen built from the same components on a much smaller backend
  surface (only the items for the current site); the native-messaging bridge implements that subset. The manifest
  CSP repeats the policy above; `-webkit-text-security` for masked multi-line fields needs a check in Firefox.
- **Unlock:** `unlock()` triggers the platform method; the lock screen only shows its label. Unlock with a security
  key PIN or a fallback flow needs UI once 2.2 defines it.
- **English catalogue:** add `src/i18n/en.ts` of type `Messages` and pass it to `<App messages={en} />`.
