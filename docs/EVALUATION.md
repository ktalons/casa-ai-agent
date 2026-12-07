# Evaluation

How CASA's scores are produced, how the held-out set is kept unseen, and what the numbers do not show.

## Scores

Scores come from fixtures. A fixture is an intake file plus ground truth written with it. Each
brief is graded two ways.

- **Machine.** Nine deterministic checks per brief. The brief parses. Every cited token traces
  to the intake or a reference table. Status, thread count, confidence, CSF functions, option
  kinds, required citations and forbidden citations match the ground truth.
- **Rubric.** A separate evaluator agent judges what the brief had to identify and what it
  must not claim. Each verdict quotes the brief. A quote that is not in the brief does not count.

| Set | Variants | Machine | Rubric |
|---|---|---|---|
| Held-out | 4 | 36/36 | 28/30 |
| Authoring | 15 | 135/135 | 98/99 |

Run on 2026-12-06 on the tree committed as `f15e8cc`. One run per variant. Opus on the main thread, Sonnet
for the specialists. Both lost held-out points are on `empty-window.v3`, which scored 8/8 on three
reruns of this tree and on three runs of the tree before it (`3a1ac68`).

## How the held-out set stays unseen

The held-out number is the one that matters. Prompt text is tuned against the authoring set
only. The held-out set stays unseen in four ways.

- Tests fail if a held-out fixture's name, values or story appear in any skill, agent or card
  file.
- Each investigate run gets its own new, empty project that holds only its intake. It can read
  the plugin's `skills/` and nothing else in this repo: no ground truth, no earlier brief, no
  other fixture.
- After a run, `bun run eval:scan` reads every child transcript. It fails if a tool call
  outside the run's lane was not refused.
- A held-out fixture that shapes a change moves to the authoring set and is replaced. Two have
  moved so far.

## What these numbers do not show

- The held-out set is four fixtures. Every fixture is synthetic and written by one author.
- Each variant ran once. Model output varies between runs.
- There is no score on live alert volume yet.
- The lost held-out point is recorded and has not been tuned on.

Grade records stay on the machine that ran them. To reproduce the table, see
[Development](DEVELOPMENT.md#reproduce-the-scores).

[Back to the documentation index](README.md)
