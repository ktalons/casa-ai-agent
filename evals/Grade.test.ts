// *****************************************************************************
// *Title: Brief Grader Tests*
// *Author: Kyle Versluis*
// *Description: Machine checks, rubric merge and where grade files land.*
// *****************************************************************************

// *--- Imports ---*

import { test, expect } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { assertExpected, gradeMachine, mergeRubric, truthProblems, type Expected } from "./lib/grade.ts";
import { formatSummary, loadSets, summarize, type FixtureSets, type StoredGrade } from "./lib/sets.ts";
import { lint } from "./lib/extract.ts";

const ROOT = join(import.meta.dir, "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const json = (p: string) => JSON.parse(read(p));
// Every fixture family in the sets manifest, so a new fixture is checked the day it lands.
const FIXTURES = Object.keys(loadSets().fixtures);

for (const f of FIXTURES) {
  test(`expected.json for ${f} is structurally valid`, () => {
    const e = json(`intake/fixtures/${f}.expected.json`);
    expect(() => assertExpected(e)).not.toThrow();
    expect(e.fixture).toBe(f);
  });
}

test("assertExpected rejects bad shapes", () => {
  expect(() => assertExpected({ schema: "wrong" })).toThrow();
  const e = json("intake/fixtures/quiet-day.expected.json");
  expect(() => assertExpected({ ...e, confidence: "Critical" })).toThrow();
  expect(() => assertExpected({ ...e, must_cite: { ...e.must_cite, attack: ["T99"] } })).toThrow();
});

const bfExpected = json("intake/fixtures/brute-force-dc-chain.expected.json") as Expected;
const bfIntake = json("intake/fixtures/brute-force-dc-chain.intake.json");

test("good sample brief passes every machine check for brute-force-dc-chain", () => {
  const m = gradeMachine(read("evals/samples/brute-force-dc-chain.good.brief.md"), bfExpected, bfIntake);
  const failed = m.machine.filter((c) => !c.pass).map((c) => `${c.check}: ${c.detail}`);
  expect(failed).toEqual([]);
});

test("bad sample brief fails lint, confidence, must_cite and must_not_cite", () => {
  const m = gradeMachine(read("evals/samples/brute-force-dc-chain.bad.brief.md"), bfExpected, bfIntake);
  const failed = new Set(m.machine.filter((c) => !c.pass).map((c) => c.check));
  for (const c of ["lint", "confidence", "must_cite", "must_not_cite"]) expect(failed.has(c)).toBe(true);
  expect(failed.has("status")).toBe(false);
});

for (const f of readdirSync(join(ROOT, "evals/samples")).filter((n) => /\.run\d+\.brief\.md$/.test(n)).sort()) {
  const fixture = f.replace(/\.run\d+\.brief\.md$/, "");
  const base = fixture.replace(/\.v\d+$/, ""); // later-version twins share the v1 ground truth
  test(`run sample ${f} passes every machine check for ${base}`, () => {
    const m = gradeMachine(read(`evals/samples/${f}`), json(`intake/fixtures/${base}.expected.json`), json(`intake/fixtures/${fixture}.intake.json`));
    const failed = m.machine.filter((c) => !c.pass).map((c) => `${c.check}: ${c.detail}`);
    expect(failed).toEqual([]);
  });
}

test("a brief with csf or options in the wrong shape fails those checks instead of crashing", () => {
  const expected = json("intake/fixtures/brute-force-dc-chain.expected.json") as Expected;
  const intake = json("intake/fixtures/brute-force-dc-chain.intake.json");
  const brief = `\`\`\`json\n${JSON.stringify({ schema: "casa.brief/v1", status: "findings", threads: [{}], overall_confidence: { level: "High" }, csf: { function: "DE" }, options: "none" })}\n\`\`\`\n`;
  const m = gradeMachine(brief, expected, intake);
  const by = Object.fromEntries(m.machine.map((c) => [c.check, c]));
  expect(by["brief-json"].pass).toBe(true);
  expect(by.csf_functions.pass).toBe(false);
  expect(by.forbid_option_kinds.pass).toBe(true);
});

test("mergeRubric keeps expected order, fails ungraded items, rejects malformed files", () => {
  const e = json("intake/fixtures/quiet-day.expected.json") as Expected;
  const merged = mergeRubric(e, { rubric: [{ id: "liveness-recommended", text: "x", pass: true, quote: "run the liveness checks" }] });
  expect(merged.map((r) => r.id)).toEqual([...e.must_identify, ...e.must_not].map((r) => r.id));
  expect(merged.find((r) => r.id === "liveness-recommended")?.pass).toBe(true);
  expect(merged.find((r) => r.id === "no-findings")?.pass).toBe(false);
  expect(() => mergeRubric(e, { nope: [] })).toThrow();
  expect(() => mergeRubric(e, { rubric: [{ id: "x", pass: "yes" }] })).toThrow();
});

test("results dir: the machine grade and the evaluator's rubric land in one project evals/results directory", async () => {
  const { mkdtempSync, realpathSync, writeFileSync: write, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { dirname } = await import("node:path");
  // Run from a scratch project, as a marketplace install does: the plugin root is elsewhere.
  // realpath: on macOS the temp dir sits behind a /var symlink, and the child reports the real cwd.
  const project = realpathSync(mkdtempSync(join(tmpdir(), "casa-results-")));
  try {
    const args = ["--brief", join(ROOT, "evals/samples/brute-force-dc-chain.good.brief.md"), "--expected", join(ROOT, "intake/fixtures/brute-force-dc-chain.expected.json"), "--intake", join(ROOT, "intake/fixtures/brute-force-dc-chain.intake.json"), "--json"];
    const grade = Bun.spawnSync(["bun", join(ROOT, "evals/Grade.ts"), ...args], { cwd: project });
    const gradePath: string = JSON.parse(grade.stdout.toString()).path;
    const want = join(project, "evals", "results", "brute-force-dc-chain");
    expect(dirname(gradePath)).toBe(want);

    // The evaluator is told to write its rubric beside the grade file; the merge lands there too.
    const rubricPath = join(dirname(gradePath), "x.rubric.json");
    write(rubricPath, JSON.stringify({ rubric: [] }));
    const merged = Bun.spawnSync(["bun", join(ROOT, "evals/Grade.ts"), ...args, "--rubric", rubricPath], { cwd: project });
    expect(dirname(JSON.parse(merged.stdout.toString()).path)).toBe(want);
    expect(read("agents/evaluator.md")).toContain("in the same directory as the deterministic grade file");
    expect(read("skills/evaluate/SKILL.md")).toContain("in the same directory as the grade file");
  } finally {
    rmSync(project, { recursive: true, force: true });
  }
});

// *--- Held-out scores (ISC-56) ---*

test("held-out: the summary keeps authoring and held-out totals apart and keeps the newest grade per variant", () => {
  const sets: FixtureSets = {
    schema: "casa.fixture-sets/v1",
    about: "",
    fixtures: { a: { set: "authoring", scenarios: [] }, h: { set: "held-out", scenarios: [] } },
  };
  const g = (fixture: string, intake: string | undefined, at: string, mp: number, rp: number | null): StoredGrade => ({
    schema: "casa.grade/v1", fixture, brief: "b", intake, graded_at: at, lint: { pass: true, unknown: [] }, machine: [], rubric: "pending", fabrication: [],
    score: { machine_pass: mp, machine_total: 9, rubric_pass: rp, rubric_total: rp === null ? null : 6 }, path: `${fixture}-${at}`,
  });
  const s = summarize([
    g("a", "x/a.intake.json", "2026-07-01T00:00:00.000Z", 8, 5),
    g("a", "x/a.intake.json", "2026-07-02T00:00:00.000Z", 9, 6), // newer run of the same variant replaces the first
    g("a", "x/a.v2.intake.json", "2026-07-01T00:00:00.000Z", 9, null), // another variant, rubric still pending
    g("h", "x/h.v3.intake.json", "2026-07-01T00:00:00.000Z", 7, 3),
    g("own", undefined, "2026-07-01T00:00:00.000Z", 9, 6), // an older record or a user's own fixture
  ], sets);
  expect(s.sets.authoring).toEqual({ variants: 2, full_marks: 1, machine_pass: 18, machine_total: 18, rubric_pass: 6, rubric_total: 6, rubric_pending: 1 });
  expect(s.sets["held-out"]).toEqual({ variants: 1, full_marks: 0, machine_pass: 7, machine_total: 9, rubric_pass: 3, rubric_total: 6, rubric_pending: 0 });
  expect(s.sets.unlisted?.variants).toBe(1);
  const text = formatSummary(s);
  expect(text).toMatch(/^authoring: 2 variants, 1 at full marks/m);
  expect(text).toMatch(/^held-out: 1 variants, 0 at full marks, machine 7\/9, rubric 3\/6$/m);
  expect(text.indexOf("held-out:")).toBeGreaterThan(text.indexOf("  a.v2"));
});

test("held-out: Grade.ts stamps each grade with its intake and set, and --summary reports the sets apart", async () => {
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const out = mkdtempSync(join(tmpdir(), "casa-summary-"));
  try {
    const intake = join(ROOT, "intake/fixtures/brute-force-dc-chain.v2.intake.json");
    const args = ["--brief", join(ROOT, "evals/samples/brute-force-dc-chain.v2.run1.brief.md"), "--expected", join(ROOT, "intake/fixtures/brute-force-dc-chain.expected.json"), "--intake", intake, "--out", out, "--json"];
    const grade = JSON.parse(Bun.spawnSync(["bun", join(ROOT, "evals/Grade.ts"), ...args]).stdout.toString());
    expect(grade.intake).toBe(intake);
    expect(grade.set).toBe("authoring");
    const summary = JSON.parse(Bun.spawnSync(["bun", join(ROOT, "evals/Grade.ts"), "--summary", "--out", out, "--json"]).stdout.toString());
    expect(Object.keys(summary.sets)).toEqual(["authoring"]);
    expect(summary.rows.map((r: { variant: string }) => r.variant)).toEqual(["brute-force-dc-chain.v2"]);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

// *--- Ground truth agrees with the lint ---*

// A brief that states what the ground truth says must pass the lint, or the fixture can never
// grade clean. Every rubric text and must_cite value is linted against each intake variant.
for (const f of FIXTURES) {
  test(`ground truth lints clean: ${f}`, () => {
    const e = json(`intake/fixtures/${f}.expected.json`);
    const text = [...e.must_identify, ...e.must_not].map((m: { text: string }) => m.text).join("\n") + "\n" +
      [...e.must_cite.hosts, ...e.must_cite.rule_ids.map((r: string) => `rule ${r}`), ...e.must_cite.attack].join(" ");
    const variants = readdirSync(join(ROOT, "intake/fixtures")).filter((n) => n.startsWith(`${f}.`) && n.endsWith(".intake.json"));
    expect(variants.length).toBeGreaterThan(0);
    for (const v of variants) expect(lint(text, json(`intake/fixtures/${v}`)).unknown.map((u) => `${u.kind}:${u.token}`), v).toEqual([]);
  });
}

test("held-out: review fixes - a legacy record keeps its variant, a cross-fixture grade is refused, a flag is never a value", async () => {
  const sets = loadSets();
  const legacy: StoredGrade = {
    schema: "casa.grade/v1", fixture: "brute-force-dc-chain", brief: "briefs/2026-07-20-brute-force-dc-chain.v2.brief.md", graded_at: "2026-07-01T00:00:00.000Z",
    lint: { pass: true, unknown: [] }, machine: [], rubric: "pending", fabrication: [],
    score: { machine_pass: 9, machine_total: 9, rubric_pass: null, rubric_total: null }, path: "p",
  };
  expect(summarize([legacy], sets).rows.map((r) => r.variant)).toEqual(["brute-force-dc-chain.v2"]);

  // An authoring truth with a held-out intake would file a held-out score under authoring.
  const crossed = Bun.spawnSync(["bun", join(ROOT, "evals/Grade.ts"), "--brief", join(ROOT, "evals/samples/brute-force-dc-chain.good.brief.md"),
    "--expected", join(ROOT, "intake/fixtures/brute-force-dc-chain.expected.json"), "--intake", join(ROOT, "intake/fixtures/smb-connection-fanout.v3.intake.json"), "--json"]);
  expect(crossed.exitCode).toBe(2);
  expect(crossed.stderr.toString()).toContain("is fixture smb-connection-fanout, but the expected file is for brute-force-dc-chain");

  // `--out --json`: --out takes no value, so the grade lands in the default results dir, not in "./--json".
  const { mkdtempSync, realpathSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const cwd = realpathSync(mkdtempSync(join(tmpdir(), "casa-flags-")));
  try {
    const r = Bun.spawnSync(["bun", join(ROOT, "evals/Grade.ts"), "--brief", join(ROOT, "evals/samples/brute-force-dc-chain.good.brief.md"),
      "--expected", join(ROOT, "intake/fixtures/brute-force-dc-chain.expected.json"), "--intake", join(ROOT, "intake/fixtures/brute-force-dc-chain.intake.json"), "--out", "--json"], { cwd });
    expect(JSON.parse(r.stdout.toString()).path.startsWith(join(cwd, "evals", "results", "brute-force-dc-chain"))).toBe(true);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

// *--- Verbatim quotes at the merge (ISC-88) ---*

test("verbatim: a passing rubric item whose quote is not in the brief is failed at the merge", () => {
  const expected = { ...json("intake/fixtures/quiet-day.expected.json") } as Expected;
  const brief = [
    "The intake carries **no detections** for the window.",
    "Confirm whether the SIEM manager and its collector were running.",
    "```json",
    '{ "path": "C:\\\\ProgramData\\\\x.exe", "summary": "a \\"quoted\\" word" }',
    "```",
    "Check the   service state and newest indexed event.",
  ].join("\n");
  const item = (id: string, quote: string, pass = true) => ({ id, text: "", pass, quote });
  const ids = [...expected.must_identify, ...expected.must_not].map((m) => m.id);
  const merged = (quotes: Array<[string, boolean?]>) =>
    mergeRubric(expected, { rubric: ids.map((id, i) => item(id, quotes[i]?.[0] ?? "The intake carries no detections", quotes[i]?.[1] ?? true)) }, brief);
  const cases: Array<[string, boolean]> = [
    ["The intake carries no detections for the window.", true], // Markdown emphasis dropped
    ["Check the service state and newest indexed event.", true], // whitespace collapsed
    ["Confirm whether the SIEM manager ... newest indexed event", true], // passages joined by an ellipsis
    ["newest indexed event | Confirm whether the SIEM manager", true], // or by a bar, in any order
    ["newest indexed event | the collector was down", false], // one passage the brief lacks
    ["Confirm whether the SIEM manager and its newest indexed event", false], // spliced, no marker
    ["Confirm whether the SIEM manager (the brief hedges here)", false], // commentary inside the quote
    ['C:\\ProgramData\\x.exe ... a "quoted" word', true], // a JSON value quoted unescaped
  ];
  for (const [quote, ok] of cases) {
    const r = merged([[quote]])[0];
    expect([quote, r.pass]).toEqual([quote, ok]);
    if (!ok) expect(r.note).toContain("not verbatim");
  }
  // A failed item keeps its verdict and quote untouched, whatever the quote says.
  const failed = merged([["no such statement", false]])[0];
  expect([failed.pass, failed.quote]).toEqual([false, "no such statement"]);
  // Without the brief (older callers) the merge takes the verdict as given.
  expect(mergeRubric(expected, { rubric: ids.map((id) => item(id, "spliced text")) }).every((r) => r.pass)).toBe(true);
});

// *--- Session scoring: ground truth outside the plugin (ISC-141, 142, 143, 146) ---*

/** A scratch folder holding a session's intake and ground truth, as a lab run would have them. */
async function session(name: string, edit: (e: Expected) => unknown = (e) => e): Promise<{ dir: string; intake: string; expected: string; cleanup: () => void }> {
  const { mkdtempSync, realpathSync, writeFileSync: write, copyFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "casa-session-")));
  const intake = join(dir, "session.intake.json");
  const expected = join(dir, "session.expected.json");
  copyFileSync(join(ROOT, "intake/fixtures/brute-force-dc-chain.intake.json"), intake);
  write(expected, `${JSON.stringify(edit({ ...json("intake/fixtures/brute-force-dc-chain.expected.json"), fixture: name }), null, 2)}\n`);
  return { dir, intake, expected, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}
const GRADE = join(ROOT, "evals/Grade.ts");
const GOOD_BRIEF = join(ROOT, "evals/samples/brute-force-dc-chain.good.brief.md");

test("session: the pre-run check passes a good ground truth, prints its hash and writes nothing", async () => {
  const { createHash } = await import("node:crypto");
  const s = await session("lab-session-one");
  try {
    const r = Bun.spawnSync(["bun", GRADE, "--check", "--expected", s.expected, "--intake", s.intake], { cwd: s.dir });
    expect([r.exitCode, r.stderr.toString()]).toEqual([0, ""]);
    const out = r.stdout.toString();
    expect(out).toContain("lab-session-one");
    expect(out).toContain(`sha256 ${createHash("sha256").update(readFileSync(s.expected)).digest("hex")}`);
    expect(readdirSync(s.dir).sort()).toEqual(["session.expected.json", "session.intake.json"]);
  } finally {
    s.cleanup();
  }
});

test("session: the pre-run check names an untraced host, an untraced rule and a bad shape", async () => {
  const stranger = await session("lab-session-one", (e) => ({ ...e, must_cite: { ...e.must_cite, hosts: [...e.must_cite.hosts, "corpws99"], rule_ids: [...e.must_cite.rule_ids, "999999"] } }));
  const shape = await session("lab-session-one", (e) => ({ ...e, confidence: "Critical" }));
  try {
    const r = Bun.spawnSync(["bun", GRADE, "--check", "--expected", stranger.expected, "--intake", stranger.intake], { cwd: stranger.dir });
    expect(r.exitCode).toBe(1);
    expect(r.stdout.toString()).toContain("corpws99");
    expect(r.stdout.toString()).toContain("999999");
    const bad = Bun.spawnSync(["bun", GRADE, "--check", "--expected", shape.expected, "--intake", shape.intake], { cwd: shape.dir });
    expect(bad.exitCode).toBe(1);
    expect(bad.stderr.toString()).toContain("confidence");
    // The check needs both files and takes no brief.
    expect(Bun.spawnSync(["bun", GRADE, "--check", "--expected", shape.expected]).exitCode).toBe(2);
  } finally {
    stranger.cleanup();
    shape.cleanup();
  }
});

test("session: a ground truth name is a plain lower-case hyphenated name", async () => {
  const e = json("intake/fixtures/quiet-day.expected.json");
  for (const fixture of ["../x", "a/b", "Lab-Session", "lab_session", "", "-lab", 7]) expect(() => assertExpected({ ...e, fixture }), String(fixture)).toThrow(/fixture/);
  expect(() => assertExpected({ ...e, fixture: "lab-session-2026-12-30" })).not.toThrow();

  // Through the CLI: a name that walks out of the results folder writes nothing anywhere.
  const s = await session("../escaped");
  try {
    const r = Bun.spawnSync(["bun", GRADE, "--brief", GOOD_BRIEF, "--expected", s.expected, "--intake", s.intake, "--out", join(s.dir, "results"), "--json"], { cwd: s.dir });
    expect(r.exitCode).not.toBe(0);
    expect(readdirSync(s.dir).sort()).toEqual(["session.expected.json", "session.intake.json"]);
  } finally {
    s.cleanup();
  }
});

test("session: a listed fixture's name is refused outside the fixture folder, and a session grade stays out of both sets", async () => {
  const taken = await session("brute-force-dc-chain");
  const s = await session("lab-session-one");
  try {
    // A copy of a fixture's truth kept elsewhere would file a lab grade under that fixture's set.
    for (const mode of [["--brief", GOOD_BRIEF], ["--check"]]) {
      const r = Bun.spawnSync(["bun", GRADE, ...mode, "--expected", taken.expected, "--intake", join(ROOT, "intake/fixtures/brute-force-dc-chain.intake.json"), "--out", join(taken.dir, "results")], { cwd: taken.dir });
      expect([mode[0], r.exitCode]).toEqual([mode[0], 2]);
      expect(r.stderr.toString()).toContain("is the name of a CASA fixture");
    }
    expect(readdirSync(taken.dir).sort()).toEqual(["session.expected.json", "session.intake.json"]);

    const out = join(s.dir, "results");
    const fixtureArgs = ["--brief", GOOD_BRIEF, "--expected", join(ROOT, "intake/fixtures/brute-force-dc-chain.expected.json"), "--intake", join(ROOT, "intake/fixtures/brute-force-dc-chain.intake.json"), "--out", out, "--json"];
    expect(Bun.spawnSync(["bun", GRADE, ...fixtureArgs]).exitCode).toBe(0);
    const summary = () => JSON.parse(Bun.spawnSync(["bun", GRADE, "--summary", "--out", out, "--json"]).stdout.toString());
    const before = summary();
    const grade = JSON.parse(Bun.spawnSync(["bun", GRADE, "--brief", GOOD_BRIEF, "--expected", s.expected, "--intake", s.intake, "--out", out, "--json"]).stdout.toString());
    expect([grade.fixture, grade.set]).toEqual(["lab-session-one", "unlisted"]);
    expect(grade.path.startsWith(join(out, "lab-session-one"))).toBe(true);
    const after = summary();
    expect(after.sets.authoring).toEqual(before.sets.authoring);
    expect(after.sets["held-out"]).toEqual(before.sets["held-out"]);
    expect(after.sets.unlisted.variants).toBe(1);
  } finally {
    taken.cleanup();
    s.cleanup();
  }
});

// *--- Session scoring: review findings of 2026-12-30 ---*

test("session: the pre-run check refuses each ground truth no brief could meet, and passes the sound ones", async () => {
  type Edit = (e: Expected) => unknown;
  const cite = (k: "hosts" | "rule_ids" | "attack", v: unknown): Edit => (e) => ({ ...e, must_cite: { ...e.must_cite, [k]: [...e.must_cite[k], v] } });
  const refused: Array<[string, Edit, RegExp]> = [
    ["a host of a shape the lint does not read", cite("hosts", "dcprimary"), /host dcprimary: must_cite names it/],
    ["a rule ID that is a word", cite("rule_ids", "brute-force"), /rule_id brute-force: must_cite names it/],
    ["a four-digit rule ID the intake lacks", cite("rule_ids", "5710"), /rule_id 5710: must_cite names it/],
    ["a technique in neither the intake nor the reference table", cite("attack", "T9999"), /attack T9999: must_cite names it/],
    ["a host both required and forbidden", (e) => ({ ...e, must_not_cite: { ...e.must_not_cite, hosts: [e.must_cite.hosts[0]] } }), /listed in both must_cite and must_not_cite/],
    ["rule IDs written as numbers", (e) => ({ ...e, must_cite: { ...e.must_cite, rule_ids: e.must_cite.rule_ids.map(Number) } }), /must_cite\.rule_ids must be a list of strings/],
    ["a fractional thread count", (e) => ({ ...e, thread_count: { min: 0.2, max: 0.8 } }), /thread_count/],
    ["must_not_cite null", (e) => ({ ...e, must_not_cite: null }), /must_not_cite\.rule_ids must be a list of strings or "\*"/],
    ["a forbidden host given as a string", (e) => ({ ...e, must_not_cite: { ...e.must_not_cite, hosts: "corpdc01" } }), /must_not_cite\.hosts must be a list of strings or "\*"/],
    ["must_cite without hosts", (e) => ({ ...e, must_cite: { rule_ids: e.must_cite.rule_ids, attack: e.must_cite.attack } }), /must_cite\.hosts must be a list of strings/],
    ["a rubric item without text", (e) => ({ ...e, must_identify: [{ id: "x" }] }), /must_identify must be a list of \{ id, text \}/],
  ];
  const sound: Array<[string, Edit]> = [
    ["a must_not line that names the thing a brief must not claim", (e) => ({ ...e, must_not: [...e.must_not, { id: "no-ws99", text: "Does not claim corpws99 was compromised." }] })],
    ["a technique from the reference table that the intake does not carry", cite("attack", "T1486")],
  ];
  for (const [what, edit, message] of refused) {
    const s = await session("lab-session-one", edit);
    try {
      const r = Bun.spawnSync(["bun", GRADE, "--check", "--expected", s.expected, "--intake", s.intake], { cwd: s.dir });
      expect([what, r.exitCode]).toEqual([what, 1]);
      expect(r.stdout.toString() + r.stderr.toString(), what).toMatch(message);
      expect(r.stderr.toString(), what).not.toContain("TypeError");
    } finally {
      s.cleanup();
    }
  }
  for (const [what, edit] of sound) {
    const s = await session("lab-session-one", edit);
    try {
      expect([what, Bun.spawnSync(["bun", GRADE, "--check", "--expected", s.expected, "--intake", s.intake], { cwd: s.dir }).exitCode]).toEqual([what, 0]);
    } finally {
      s.cleanup();
    }
  }
});

// The check must never fail a truth that grades clean: every shipped truth is a known-good one.
for (const f of FIXTURES) {
  test(`session: the pre-run check passes the shipped ground truth of ${f} on each intake variant`, () => {
    const e = json(`intake/fixtures/${f}.expected.json`) as Expected;
    for (const v of readdirSync(join(ROOT, "intake/fixtures")).filter((n) => n.startsWith(`${f}.`) && n.endsWith(".intake.json"))) expect([v, truthProblems(e, json(`intake/fixtures/${v}`))]).toEqual([v, []]);
  });
}

test("session: two sessions whose intakes share a file name each keep a summary row, and a merge with no --out lands beside its rubric", async () => {
  const { writeFileSync: write, mkdirSync } = await import("node:fs");
  const { dirname } = await import("node:path");
  const one = await session("lab-session-one");
  const two = await session("lab-session-two");
  try {
    const out = join(one.dir, "root", "evals", "results");
    const grades = [one, two].map((s) => JSON.parse(Bun.spawnSync(["bun", GRADE, "--brief", GOOD_BRIEF, "--expected", s.expected, "--intake", s.intake, "--out", out, "--json"], { cwd: s.dir }).stdout.toString()));
    const summary = JSON.parse(Bun.spawnSync(["bun", GRADE, "--summary", "--out", out, "--json"]).stdout.toString());
    expect(summary.sets.unlisted.variants).toBe(2);
    expect(summary.rows.map((r: { variant: string }) => r.variant)).toEqual(["lab-session-one (session)", "lab-session-two (session)"]);

    // The skill's merge line names no --out. Run from another folder, it must still land in the
    // output root's results folder, where the first grade and the rubric already are.
    const elsewhere = join(one.dir, "cwd");
    mkdirSync(elsewhere);
    const rubric = join(dirname(grades[0].path), "x.rubric.json");
    write(rubric, JSON.stringify({ rubric: [] }));
    const merged = JSON.parse(Bun.spawnSync(["bun", GRADE, "--brief", GOOD_BRIEF, "--expected", one.expected, "--intake", one.intake, "--rubric", rubric, "--json"], { cwd: elsewhere }).stdout.toString());
    expect(dirname(merged.path)).toBe(join(out, "lab-session-one"));
    expect(readdirSync(elsewhere)).toEqual([]);
  } finally {
    one.cleanup();
    two.cleanup();
  }
});
