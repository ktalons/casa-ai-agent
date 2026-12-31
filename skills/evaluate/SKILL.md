---
name: evaluate
description: Grade a CASA brief against ground truth, a fixture's or a session's own. Runs the deterministic grader (lint, status, thread count, confidence, citations, option kinds), then the evaluator agent for the rubric items, and merges both into one casa.grade/v1 record under evals/results/.
argument-hint: <fixture> [--brief <path>] | --intake <path> --expected <path> --brief <path>
---

# /casa:evaluate

Grades one brief against one ground truth file: a fixture's, or one an analyst wrote for a
session of their own. The deterministic half is the gate; the rubric half is advisory and comes
from `casa:evaluator`. Nothing here edits a brief.

## Steps

1. **Resolve inputs.** `<fixture>` is a name under `${CLAUDE_PLUGIN_ROOT}/intake/fixtures/` (for
   example `brute-force-dc-chain`, or `brute-force-dc-chain.v2` or `.v3` for a later-version twin). Intake:
   `${CLAUDE_PLUGIN_ROOT}/intake/fixtures/<fixture>.intake.json`. Expected: the base name's
   `${CLAUDE_PLUGIN_ROOT}/intake/fixtures/<base>.expected.json`, where `<base>` is `<fixture>` without a `.v2` or `.v3` suffix;
   the ground truth is the same for every intake version. Brief: the `--brief` path if given; otherwise the
   newest `briefs/*-<fixture>.brief.md` (the dash and the `.brief.md` suffix matter: they keep
   a `.v2` or `.v3` twin's brief from matching its base fixture); otherwise
   `${CLAUDE_PLUGIN_ROOT}/evals/samples/<fixture>.run1.brief.md`.
   Find files with the Glob tool (it returns newest first), not with `ls`, `find` or `cat`:
   those are not allowlisted and the call is refused. If any of the three is missing, say
   so and stop.

   **A session outside the fixture set.** When `--intake` and `--expected` are both given, they
   are the intake and the ground truth, used exactly as given, and no fixture is looked up. In
   the session form `--brief` is required: the brief is never guessed from a folder. The results
   folder `evals/results/<fixture>/` is then named by the `fixture` value inside the expected
   file; take it from the `path` the grader prints. If one of the three paths is missing or
   does not exist, say so and stop.
2. **Machine grade.** Run, as a single Bash command:

   ```bash
   bun ${CLAUDE_PLUGIN_ROOT}/evals/Grade.ts --brief <brief> --expected <expected> --intake <intake> --json
   ```

   Run it on its own, with nothing chained to it, from the project directory: the grade file
   goes to `evals/results/<fixture>/` under the current working directory, never under the
   plugin root. When the output root (standards §9), `${user_config.output_root}`, is set and
   is not the project directory, add `--out <output root>/evals/results` so the grade lands
   where the evaluator may write. Keep the printed `path` (the grade file). A non-zero exit means a machine check failed;
   continue to the rubric anyway so the record is complete, but say which checks failed.
3. **Rubric grade.** Use the Agent tool once with `subagent_type` `casa:evaluator` and a prompt
   that gives the four paths (brief, expected, intake, grade file) and asks for the rubric file
   in the same directory as the grade file. Take the rubric file path from its reply.
   Both files now sit in one `evals/results/<fixture>/` directory under the output root.
4. **Merge.** Run:

   ```bash
   bun ${CLAUDE_PLUGIN_ROOT}/evals/Grade.ts --brief <brief> --expected <expected> --intake <intake> --rubric <rubric file>
   ```

5. **Report.** Print the machine table, the rubric lines with their quotations, the score
   line, and the path of the merged grade file. Do not restate the brief.

## Rules

- The machine checks are deterministic and final. If you disagree with one, the fix is in the
  brief or in `expected.json`, never in the grade file.
- The evaluator's quotations must be verbatim. The merge in step 4 checks every passing quote
  against the brief and fails any it cannot find, with the reason in that item's `note`; report
  those failures as they stand, and do not edit the rubric or grade file by hand.
- Results are gitignored. If a grade should be kept, copy the brief under `${CLAUDE_PLUGIN_ROOT}/evals/samples/` as
  `<fixture>.runN.brief.md`; the test suite lints every run sample.
