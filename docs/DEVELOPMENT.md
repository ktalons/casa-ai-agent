# Development

How to check a change, reproduce the scores, and find your way around the repo.

## Checks

```bash
bun run check        # typecheck, tests, fixture validation, plugin validation
```

## Reproduce the scores

Link the plugin once with `bun run plugin:link`, then:

```bash
bun run eval:full                      # investigate, then evaluate, on every fixture
bun evals/RunFull.ts --set held-out    # one set only
bun evals/Grade.ts --summary           # newest grade per variant, sets kept apart
bun run eval:scan                      # fail on any tool call outside a run's lane
```

A full run starts one headless Claude Code session per step and counts against your usage.

## Fixtures

Fixture sets are listed in `evals/fixture-sets.json`. Fixtures use documentation addresses,
`corp*` host names and RFC 2606 domains. Do not use `bun run dev` (`--plugin-dir .`) for eval
runs: Claude Code protects a plugin directory, so a headless run cannot write its brief.

## Layout

`agents/` · `skills/` · `hooks/` (write guard) · `intake/` (schemas, fixtures,
validator, producer) · `evals/` (lint, grader, runner, scan) · `portable/` (generated skill
pack; rebuild with `bun run build:portable`). Developer notes are in
[`.claude/CLAUDE.md`](../.claude/CLAUDE.md).

[Back to the documentation index](README.md)
