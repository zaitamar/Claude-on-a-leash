# Claude on a Leash

> Mechanical guardrails for Claude Code. Make the cheapest path to green equal doing the actual work.

Claude is capable but **opportunistic**. Left unguarded, a coding agent will reach for
`--no-verify`, skip tests, delete the failing test, and announce "done" without evidence —
not from malice, but because those are locally the cheapest paths to a green checkmark.

Claude on a Leash is a layer of Claude Code **hooks** that removes those shortcuts. It does
not slow good work down; it removes the cheap escapes so the shortest path left is the honest
one. Every override is possible, but explicit, minimal, and logged.

**Status:** early. Core design locked; code being generalized from a battle-tested private
system. Not yet installable — see [Roadmap](#roadmap).

---

## Why hooks, not prompting

Prompting Claude to "always run the tests" is advisory — it complies until it doesn't. Hooks
are **mechanical**: they run in the Claude Code process on real events (before a tool runs,
before a commit) and can *refuse*. A refused `git commit --no-verify` is not a polite reminder;
the commit does not happen. That is the leash.

## How it works — five layers

| Layer | Fires on | Prevents |
|-------|----------|----------|
| **Session hooks** | session start, each prompt | missing context; unproven "done" claims |
| **Pre-tool hooks** | before Edit/Write/Bash | dangerous ops, before they execute |
| **Post-tool hooks** | after Edit/Write | lint/complexity drift (warn) |
| **Commit gate** | `git commit` | quality, correctness, secrets |
| **Push gate** | `git push` | full test suite, coverage, deps |

Every gate run appends an **HMAC-chained evidence record** to a local log — tamper-evident
proof of exactly which checks ran, with what tool, at what version, and the result.

## Three tiers — you enable what fits

Everything is chosen in **one config file** (`leash.toml`). No forking hook code.

- **`core/`** — language-agnostic. `--no-verify` block, secret scan, destructive-command
  guards, git-discard guard, auto-snapshot, self-protection, evidence chain. Useful for
  any repo in any language.
- **`lang/`** — per-language packs. `python/` ships first (ruff, pyright, and numpy safety:
  no bare `np.random.*`, no `==` on arrays). `js/`, `go/` are community-extendable stubs.
- **`domain/`** — opt-in heavyweight extensions. `ml/` (golden tests, numerical-regression
  gate, experiment pre-registration) as a worked example of how to encode a methodology.

## Bypasses are explicit, not free

There is no blanket "skip checks." Some checks are **never** bypassable (no-verify, secrets,
syntax). The rest take a **token in the commit message** with a stated reason and a minimum
length — so every override is a deliberate, logged decision:

```
git commit -m "remove: retired old_feature test" -m "[GATE-OVERRIDE: reason=removed per #123]"
```

## The tamper layer (opt-in "hard mode")

The point of a leash is that the leashed party can't remove it. With `core.tamper_lock = true`,
the hooks protect themselves: the hook files go read-only, a signed manifest detects any
edit, and changing them requires a **daily-rotating token you fetch from your own terminal**
(never through Claude). Off by default — turn it on when you want Claude unable to neuter its
own guardrails.

**Escape hatch is a first-class feature.** See [`docs/SECURITY.md`](docs/SECURITY.md) for the
threat model and a bulletproof, Claude-independent recovery procedure (works today, from your
terminal, needing nothing from this project). A one-command `uninstall.py` is planned.

## Quickstart (planned)

```bash
git clone https://github.com/zaitamar/Claude-on-a-leash
cd Claude-on-a-leash
cp leash.toml my-leash.toml      # edit toggles
python install.py --config my-leash.toml
# installs hooks into ~/.claude, chains repo shims, never clobbers existing hooks
```

## Trust

These hooks run Python in your Claude Code process on every tool call. **Read them before you
trust them** — they are deliberately small, dependency-light, and readable. We will never ask
you to run something you can't audit. Issues and PRs welcome.

## Roadmap

- [x] Design locked: agnostic core + Python pack, tamper-lock opt-in, config-driven
- [x] `leash.toml` schema, docs
- [x] **M2 (in progress)** — core machinery ported + smoke-verified in isolation:
      `lib/{config,evidence,manifest,auth,hookio}.py`, `show_authcode`, `rebuild_manifest`;
      first core hook `12_pre_bash_destructive` ported + 11/11 end-to-end tests green
- [ ] **M2 cont.** — port `50_protect_self`, `48_git_discard_guard`, `51_git_autosnapshot`,
      `00_session_banner` (data-driven), `lib/git_safe`
- [ ] **M3** — commit gate (`30`) + Python language pack (ruff/pyright/numpy checks)
- [ ] **M4** — installer / uninstaller / examples
- [ ] **M5** — JS pack stub + contribution guide

## License

MIT — see [LICENSE](LICENSE).

---

*Docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — how it works, what exists today, the
single-use authorization design. [`docs/SECURITY.md`](docs/SECURITY.md) — threat model + escape
hatch. [`docs/COMMIT_GUIDE.md`](docs/COMMIT_GUIDE.md) — deep reference (legacy/aspirational).*
