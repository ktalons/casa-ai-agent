# casa-ai-agent developer notes

This repository *is* the CASA plugin for Claude Code (v5, rebuilt in six phases; the PAI-era
tree is preserved at tag `v4.0.0-pai-legacy`). The investigation rules, agents and
skills live at the repo root (`agents/`, `skills/`, `hooks/`) and load only when the plugin
is loaded; they are not project-scope components. The SOC non-negotiables live in
`skills/standards/SKILL.md`, which every CASA agent preloads, not here.

## Working on CASA

- Two ways to load this checkout as the plugin:
  - `bun run plugin:link` once (adds this directory as a local-scope marketplace and installs
    `casa@casa` in place; both land in the gitignored `.claude/settings.local.json`). Claude Code
    then reads agents and skills live from the checkout. Use this for fixture runs and for
    headless `claude -p` evals.
  - `bun run dev` (`claude --plugin-dir .`). Claude Code protects a `--plugin-dir` directory, so
    every write into the repo prompts and headless runs cannot write `briefs/`. Fine for a
    quick interactive check, wrong for evals. Do not combine the two: run
    `claude plugin disable casa` first.
- Validate the plugin with `bun run validate:plugin`.
  - CI runs the same check.
  - The script wraps `claude plugin validate --strict .`.
- Before pushing, run the three fast checks:
  - `bun run typecheck`
  - `bun test`
  - `bun run validate:fixtures`
- Plugin components are namespaced: each agent is `casa:<agent-name>` (for example
  `casa:log-analyst`), and the skills are `/casa:investigate`, `/casa:evaluate` and `/casa:learn`.
- Eval loop: `bun run eval:full` (investigate then evaluate on every fixture, headless, needs
  the plugin linked and the workspace trusted); `bun evals/Grade.ts` alone for the deterministic
  half; real briefs worth keeping go to `evals/samples/<fixture>.runN.brief.md`.
- Each investigate step of an eval runs in its own new project under `~/.cache/casa-evals/`, with
  the plugin loaded by path and nothing of this repo readable but `skills/`; only its brief is
  copied back to `briefs/`. Do not edit `skills/`, `agents/`, `hooks/`, `intake/` or `evals/lib/`
  while a run is live: the children read them from this checkout. After a run,
  `bun run eval:scan` reads the children's transcripts and fails if a tool call outside a
  run's lane was not refused.
- Fixture sets live in `evals/fixture-sets.json`. Never change prompt text because of a held-out
  result; if a held-out fixture shaped a change, move it to authoring and write a new one.
  `bun evals/RunFull.ts --set held-out` runs that set; `bun evals/Grade.ts --summary` reports it.
- Fixtures use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
  2001:db8::/32), `corp*` host names and RFC 2606 domains; tests enforce all three.
- `claude plugin eval` is not used; the manifest points it at the empty `evals/plugin-eval/`.
- `portable/` is generated, so a hand edit there is overwritten by the next build. Change the
  plugin sources or the templates in `scripts/portable-src/`, then run `bun run build:portable`. The build pulls exact sentences
  from the skills, cards and agents and fails when one has changed, so a wording change there
  means updating the matching `swap` or `between` call in `scripts/build-portable.ts`. A version
  bump changes the pack too. `bun test` and CI fail on drift.
- `bun run pack:agensi` writes `dist/casa-soc-pack-<version>.zip`, the single archive Agensi takes
  as a skill pack. It builds from the pack sources, not from `portable/` on disk, and prints the
  file's hash. Two builds of one tree are byte-identical. `dist/` is gitignored.

## Conventions

- Agent files: kebab-case name matching the filename; explicit `tools:`; no `memory`, no
  `permissions`, no `voiceId`. `evals/lib/agents.test.ts` enforces this.
- Agent and skill bodies are harness-neutral prompts. Frontmatter is the only Claude-specific
  line. Anything deterministic belongs in a script under `intake/` or `evals/`, not in prose.
- Never put example telemetry (hosts, IPs, rule IDs) in agent or skill text. Placeholders only.
- Skill and agent bodies reach plugin files only as `${CLAUDE_PLUGIN_ROOT}/...`; Claude Code
  substitutes it at load, so the plugin works from any project. Bare `intake/...` or `evals/...`
  paths only work from this checkout; `evals/lib/paths.test.ts` fails on them.
- `intake/schema/soc-intake.v1.schema.json` is frozen. Field changes mean a v2 schema and fixtures.
- Zero runtime dependencies. Bun + TypeScript, `strict: true`.
