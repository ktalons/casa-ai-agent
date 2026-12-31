// *****************************************************************************
// *Title: Brief Grader*
// *Author: Kyle Versluis*
// *Description: Deterministic machine checks of a brief against ground truth.*
// *****************************************************************************

/** Pure functions for grading a brief against casa.expected/v1; evals/Grade.ts is the CLI. */

// *--- Imports ---*

import { analyze, firstJsonBlock, KINDS, type Kind, type LintOptions, type LintResult } from "./extract.ts";
import { NAME, type SetName } from "./sets.ts";

// *--- Types ---*

export type Level = "High" | "Medium" | "Low";
export interface Expected {
  schema: "casa.expected/v1";
  fixture: string;
  status: "findings" | "quiet";
  must_cite: { rule_ids: string[]; hosts: string[]; attack: string[] };
  must_not_cite: { rule_ids: string[] | "*"; hosts: string[] | "*"; attack: string[] | "*"; ip_literals: boolean };
  confidence: Level | null;
  csf_functions: string[];
  thread_count: { min: number; max: number };
  forbid_option_kinds: string[];
  must_identify: { id: string; text: string }[];
  must_not: { id: string; text: string }[];
}

export interface MachineCheck { check: string; pass: boolean; detail: string }
export interface Fabrication { token: string; kind: Kind; present: boolean }
export interface RubricItem { id: string; text: string; pass: boolean; quote: string; note?: string }

export interface GradeResult {
  schema: "casa.grade/v1";
  fixture: string;
  brief: string;
  // The intake variant graded and its fixture set (ISC-56); absent on records older than S2.
  intake?: string;
  set?: SetName | "unlisted";
  graded_at: string;
  lint: { pass: boolean; unknown: string[] };
  machine: MachineCheck[];
  rubric: "pending" | RubricItem[];
  fabrication: Fabrication[];
  score: { machine_pass: number; machine_total: number; rubric_pass: number | null; rubric_total: number | null };
}

// *--- Core Logic ---*

const EXPECTED_KEYS = ["schema", "fixture", "status", "must_cite", "must_not_cite", "confidence", "csf_functions", "thread_count", "forbid_option_kinds", "must_identify", "must_not"];

/** Structural check of an expected.json; throws with a reason on the first problem. */
export function assertExpected(e: unknown): asserts e is Expected {
  if (typeof e !== "object" || e === null) throw new Error("expected: not an object");
  const o = e as Record<string, unknown>;
  for (const k of EXPECTED_KEYS) if (!(k in o)) throw new Error(`expected: missing key ${k}`);
  if (o.schema !== "casa.expected/v1") throw new Error("expected: schema must be casa.expected/v1");
  // The name becomes a results folder, and a session's truth is a file the plugin did not ship.
  if (typeof o.fixture !== "string" || !NAME.test(o.fixture)) throw new Error("expected: fixture must be a plain lower-case hyphenated name");
  if (o.status !== "findings" && o.status !== "quiet") throw new Error("expected: status must be findings|quiet");
  if (!(o.confidence === null || ["High", "Medium", "Low"].includes(o.confidence as string))) throw new Error("expected: confidence must be High|Medium|Low|null");
  const tc = o.thread_count as { min: number; max: number };
  if (!Number.isInteger(tc?.min) || !Number.isInteger(tc?.max) || tc.min < 0 || tc.min > tc.max) throw new Error("expected: thread_count min/max invalid");
  // Every list the grader walks is checked here, so a misshapen truth fails with its reason
  // before a run, never as a crash or a silently skipped check at grading time.
  const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");
  const cite = o.must_cite as Record<string, unknown> | null;
  const forbid = o.must_not_cite as Record<string, unknown> | null;
  for (const k of ["rule_ids", "hosts", "attack"]) {
    if (!strings(cite?.[k])) throw new Error(`expected: must_cite.${k} must be a list of strings`);
    if (!(forbid?.[k] === "*" || strings(forbid?.[k]))) throw new Error(`expected: must_not_cite.${k} must be a list of strings or "*"`);
  }
  if (typeof forbid?.ip_literals !== "boolean") throw new Error("expected: must_not_cite.ip_literals must be true or false");
  for (const k of ["csf_functions", "forbid_option_kinds"]) if (!strings(o[k])) throw new Error(`expected: ${k} must be a list of strings`);
  for (const k of ["must_identify", "must_not"]) {
    const items = o[k];
    if (!Array.isArray(items) || !items.every((r) => typeof r?.id === "string" && typeof r?.text === "string")) throw new Error(`expected: ${k} must be a list of { id, text }`);
  }
  for (const a of (o.must_cite as { attack: string[] }).attack) if (!/^T\d{4}(\.\d{3})?$/.test(a)) throw new Error(`expected: bad technique id ${a}`);
  for (const f of o.csf_functions as string[]) if (!["GV", "ID", "PR", "DE", "RS", "RC"].includes(f)) throw new Error(`expected: bad CSF function ${f}`);
  for (const r of [...(o.must_identify as { id: string }[]), ...(o.must_not as { id: string }[])]) if (!/^[a-z0-9-]+$/.test(r.id)) throw new Error(`expected: bad rubric id ${r.id}`);
}

/**
 * Why no brief could grade clean against this truth on this intake; empty when one could. Each
 * must_cite value is read the way the grader reads a brief: a value the extractor would not see,
 * or that does not trace, can never be cited. must_not lines are left alone, since naming the
 * thing a brief must not claim is sound.
 */
export function truthProblems(e: Expected, intake: unknown, opts: LintOptions = {}): string[] {
  const problems: string[] = [];
  const cites: [Kind, string, string][] = [
    ...e.must_cite.hosts.map((h): [Kind, string, string] => ["host", h.toLowerCase(), h]),
    ...e.must_cite.rule_ids.map((r): [Kind, string, string] => ["rule_id", r, `rule ${r}`]),
    ...e.must_cite.attack.map((a): [Kind, string, string] => ["attack", a, a]),
  ];
  for (const [kind, token, phrase] of cites) {
    const { result, tokens } = analyze(phrase, intake, opts);
    if (!tokens[kind].has(token)) problems.push(`${kind} ${token}: must_cite names it, and a brief stating it would not be read as citing it; it is not in the intake`);
    else for (const u of result.unknown) problems.push(`${u.kind} ${u.token}: must_cite names it; ${u.reason}`);
  }
  for (const u of analyze(e.must_identify.map((m) => m.text).join("\n"), intake, opts).result.unknown) problems.push(`${u.kind} ${u.token}: a must_identify line names it; ${u.reason}`);
  const both: [string, string[], string[] | "*"][] = [["rule_id", e.must_cite.rule_ids, e.must_not_cite.rule_ids], ["host", e.must_cite.hosts, e.must_not_cite.hosts], ["attack", e.must_cite.attack, e.must_not_cite.attack]];
  for (const [kind, must, mustNot] of both) if (Array.isArray(mustNot)) for (const t of must) if (mustNot.includes(t)) problems.push(`${kind} ${t}: listed in both must_cite and must_not_cite`);
  return [...new Set(problems)];
}

// *--- Helper Functions ---*

/** The fields of a brief the grader reads. The brief is model-written, so any of them may be missing or misshapen. */
export interface BriefDoc {
  schema?: unknown;
  status?: unknown;
  threads?: unknown;
  overall_confidence?: { basis?: unknown; level?: unknown } | null;
  csf?: unknown;
  options?: unknown;
  [key: string]: unknown;
}

function parseBrief(text: string): BriefDoc | null {
  const block = firstJsonBlock(text);
  if (!block) return null;
  try {
    const b = JSON.parse(block);
    return b && b.schema === "casa.brief/v1" ? b : null;
  } catch {
    return null;
  }
}

export function gradeMachine(briefText: string, expected: Expected, intake: unknown, opts: LintOptions = {}): { lint: LintResult; machine: MachineCheck[]; fabrication: Fabrication[]; brief: BriefDoc | null } {
  const checks: MachineCheck[] = [];
  const brief = parseBrief(briefText);
  checks.push({ check: "brief-json", pass: brief !== null, detail: brief ? "first json block parses as casa.brief/v1" : "no parseable casa.brief/v1 block" });

  const { result: l, tokens, knowledge } = analyze(briefText, intake, opts);
  checks.push({ check: "lint", pass: l.pass, detail: l.pass ? "every citation traces to the intake or a reference table" : l.unknown.map((u) => `${u.kind}:${u.token}`).join(", ") });

  const fabrication: Fabrication[] = [];
  const known = new Set(l.unknown.map((u) => `${u.kind}:${u.token}`));
  for (const kind of KINDS) for (const t of tokens[kind]) fabrication.push({ token: t, kind, present: !known.has(`${kind}:${t}`) });

  if (brief) {
    checks.push({ check: "status", pass: brief.status === expected.status, detail: `brief ${brief.status}, expected ${expected.status}` });
    const n = Array.isArray(brief.threads) ? brief.threads.length : -1;
    checks.push({ check: "thread_count", pass: n >= expected.thread_count.min && n <= expected.thread_count.max, detail: `brief ${n}, expected ${expected.thread_count.min}..${expected.thread_count.max}` });
    const oc = brief.overall_confidence ?? {};
    if (expected.confidence === null) checks.push({ check: "confidence", pass: oc.basis === "coverage", detail: `basis ${oc.basis ?? "missing"}, expected coverage` });
    else checks.push({ check: "confidence", pass: oc.level === expected.confidence, detail: `brief ${oc.level ?? "missing"}, expected ${expected.confidence}` });
    // The brief is model-written: a wrong shape is a failed check, never a crash.
    const csfRows: { function?: unknown }[] = Array.isArray(brief.csf) ? brief.csf : [];
    const fns = new Set(csfRows.map((c) => (typeof c?.function === "string" ? c.function : "")));
    const missingFn = expected.csf_functions.filter((f) => !fns.has(f));
    checks.push({ check: "csf_functions", pass: missingFn.length === 0, detail: missingFn.length ? `missing ${missingFn.join(", ")}` : `brief has ${[...fns].join(", ") || "none"}` });
    const optRows: { kind?: unknown }[] = Array.isArray(brief.options) ? brief.options : [];
    const kinds = optRows.map((o) => (typeof o?.kind === "string" ? o.kind : ""));
    const forbidden = kinds.filter((k: string) => expected.forbid_option_kinds.includes(k));
    checks.push({ check: "forbid_option_kinds", pass: forbidden.length === 0, detail: forbidden.length ? `forbidden kinds present: ${[...new Set(forbidden)].join(", ")}` : `option kinds ${[...new Set(kinds)].join(", ") || "none"}` });
  }

  // must_cite: every listed token must appear in the brief text.
  const missing: string[] = [];
  for (const r of expected.must_cite.rule_ids) if (!tokens.rule_id.has(r)) missing.push(`rule_id:${r}`);
  for (const h of expected.must_cite.hosts) if (!tokens.host.has(h.toLowerCase())) missing.push(`host:${h}`);
  for (const a of expected.must_cite.attack) if (!tokens.attack.has(a)) missing.push(`attack:${a}`);
  checks.push({ check: "must_cite", pass: missing.length === 0, detail: missing.length ? `missing ${missing.join(", ")}` : "all required citations present" });

  // must_not_cite: listed tokens must be absent; "*" means nothing of that kind beyond the intake's own typed values.
  const offending: string[] = [];
  const kindMap: [keyof Expected["must_not_cite"], Kind, Set<string>][] = [["rule_ids", "rule_id", knowledge.rule_ids], ["hosts", "host", knowledge.hosts], ["attack", "attack", knowledge.attack_in_intake]];
  for (const [field, kind, own] of kindMap) {
    const rule = expected.must_not_cite[field];
    if (rule === "*") for (const t of tokens[kind]) if (!own.has(t)) offending.push(`${kind}:${t}`);
    if (Array.isArray(rule)) for (const t of rule) if (tokens[kind].has(t)) offending.push(`${kind}:${t}`);
  }
  if (expected.must_not_cite.ip_literals) for (const ip of tokens.ip) if (!knowledge.ips.has(ip)) offending.push(`ip:${ip}`);
  checks.push({ check: "must_not_cite", pass: offending.length === 0, detail: offending.length ? `present: ${offending.join(", ")}` : "nothing forbidden cited" });

  return { lint: l, machine: checks, fabrication, brief };
}

// *--- Public Interfaces ---*

export function buildGrade(fixture: string, briefPath: string, m: ReturnType<typeof gradeMachine>, rubric: RubricItem[] | null, where: { intake?: string; set?: SetName | "unlisted" } = {}): GradeResult {
  const machine_pass = m.machine.filter((c) => c.pass).length;
  return {
    schema: "casa.grade/v1",
    fixture,
    brief: briefPath,
    ...where,
    graded_at: new Date().toISOString(),
    lint: { pass: m.lint.pass, unknown: m.lint.unknown.map((u) => `${u.kind}:${u.token}`) },
    machine: m.machine,
    rubric: rubric ?? "pending",
    fabrication: m.fabrication,
    score: { machine_pass, machine_total: m.machine.length, rubric_pass: rubric ? rubric.filter((r) => r.pass).length : null, rubric_total: rubric ? rubric.length : null },
  };
}

/** Text as compared for a verbatim quote: Markdown emphasis and code marks dropped, curly quotes straightened, whitespace collapsed. */
function forQuote(s: string): string {
  return s.replace(/[*_`]+/g, "").replace(/[\u201C\u201D]/g, '"').replace(/[\u2018\u2019]/g, "'").replace(/\s+/g, " ").trim();
}

/**
 * True when every passage of `quote` appears in the brief. Passages are joined by " ... ", an
 * ellipsis character or " | ", in any order; a JSON value may be quoted with its escapes undone.
 */
export function quoteInBrief(quote: string, brief: string): boolean {
  const parts = quote.split(/\s*(?:\.\.\.|\u2026)\s*|\s+\|\s+/).map(forQuote).filter(Boolean);
  if (parts.length === 0) return false;
  for (const hay of [forQuote(brief), forQuote(brief.replace(/\\(["\\/])/g, "$1"))]) {
    if (parts.every((part) => hay.includes(part))) return true;
  }
  return false;
}

/** Validate an evaluator rubric file against the expected rubric ids; returns the items in expected order. */
export function mergeRubric(expected: Expected, rubricDoc: unknown, briefText?: string): RubricItem[] {
  const items = (rubricDoc as { rubric?: unknown })?.rubric;
  if (!Array.isArray(items)) throw new Error("rubric file: missing rubric[]");
  const byId = new Map<string, RubricItem>();
  for (const it of items as RubricItem[]) {
    if (typeof it?.id !== "string" || typeof it?.pass !== "boolean" || typeof it?.quote !== "string" || (it.note !== undefined && typeof it.note !== "string")) throw new Error(`rubric file: bad item ${JSON.stringify(it).slice(0, 80)}`);
    byId.set(it.id, it);
  }
  const wanted = [...expected.must_identify, ...expected.must_not];
  return wanted.map((w) => {
    const it = byId.get(w.id);
    if (!it) return { id: w.id, text: w.text, pass: false, quote: "(not graded by the evaluator)" };
    const out: RubricItem = { id: w.id, text: w.text, pass: it.pass, quote: it.quote, ...(it.note !== undefined ? { note: it.note } : {}) };
    // ISC-88: a pass rests on a quotation the brief really contains; the evaluator's word is not enough.
    if (briefText !== undefined && it.pass && !quoteInBrief(it.quote, briefText)) {
      return { ...out, pass: false, note: `quote not verbatim in the brief, failed at the merge${it.note ? `; evaluator note: ${it.note}` : ""}` };
    }
    return out;
  });
}
