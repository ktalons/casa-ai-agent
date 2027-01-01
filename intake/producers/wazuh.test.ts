// *****************************************************************************
// *Title: Wazuh Producer Tests*
// *Author: Kyle Versluis*
// *Description: Replay, redaction, secret handling and live-mode tests.*
// *****************************************************************************

// *--- Imports ---*

import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateIntake } from "../Validate.ts";
import { type Deps, type FetchFn, type FetchInit, main, redactIntake, scrubMessage } from "./wazuh.ts";

// *--- Configuration ---*

const ROOT = join(import.meta.dir, "..");
const RECORDING = join(ROOT, "raw", "brute-force-dc-chain.v2.alerts.jsonl");
const V2_FIXTURE = join(ROOT, "fixtures", "brute-force-dc-chain.v2.intake.json");
const SAMPLE = join(import.meta.dir, "fixtures", "lab-sample.alerts.jsonl");
const SAMPLE_END = ["--window-end", "2026-08-04T06:00:00Z"];
const NOW = Date.parse("2026-08-04T06:00:00Z");
const PW = "pw-canary-7f3a9c";
const USER = "indexer-reader";
const BASIC = Buffer.from(`${USER}:${PW}`).toString("base64");
const dir = mkdtempSync(join(tmpdir(), "wazuh-producer-"));

afterAll(() => rmSync(dir, { recursive: true, force: true }));

// *--- Helper Functions ---*

interface Ran { code: number; out: string; err: string }

async function run(argv: string[], over: Partial<Deps> = {}): Promise<Ran> {
  const out: string[] = [];
  const err: string[] = [];
  const deps: Deps = {
    fetch: async () => {
      throw new Error("the network is not available in tests");
    },
    env: {},
    now: () => NOW,
    stdout: (s) => out.push(s),
    stderr: (s) => err.push(s),
    ...over,
  };
  const code = await main(argv, deps);
  return { code, out: out.join(""), err: err.join("") };
}

const replay = (...extra: string[]) => run(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", ...extra]);
/** A detection as these tests read it: the named fields, and each Sysmon group as an open record. */
interface Detection {
  alert_id: string;
  rule_id: string;
  agent: string;
  src_ip: string | null;
  engine: unknown;
  suricata: unknown;
  sysmon: Record<string, Record<string, unknown>> | null;
}
/** One request the fake indexer received. */
type Call = { url: string; init: FetchInit };
/** A recorded indexer hit, as far as the fakes read it. */
type Hit = { _id: string; _source: { "@timestamp": string; rule: { level: number } } };

const detections = (r: Ran): Detection[] => JSON.parse(r.out).detections;

/** The detection with this alert ID; a missing one fails the test by name. */
function one(r: Ran, alertId: string): Detection {
  const found = detections(r).find((d) => d.alert_id === alertId);
  if (!found) throw new Error(`no detection ${alertId} in the output`);
  return found;
}

/** One Sysmon group of that detection; a missing one fails the test by name. */
function group(r: Ran, alertId: string, name: string): Record<string, unknown> {
  const found = one(r, alertId).sysmon?.[name];
  if (!found) throw new Error(`detection ${alertId} carries no ${name} group`);
  return found;
}

function allStrings(v: unknown, into: string[] = []): string[] {
  if (typeof v === "string") into.push(v);
  else if (Array.isArray(v)) for (const x of v) allStrings(x, into);
  else if (typeof v === "object" && v !== null) for (const x of Object.values(v)) allStrings(x, into);
  return into;
}

const PRIVATE_V4 = /(?<!\d)(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.\d{1,3}\.\d{1,3}(?!\d)/;

// The matched alerts of the sample, as an indexer would return them.
const sampleHits = readFileSync(SAMPLE, "utf8").trim().split("\n").map((l) => JSON.parse(l));
const served = sampleHits.filter((h, i, all) => h._source.rule.level >= 12 && all.findIndex((x) => x._id === h._id) === i);

function indexerFake(seen: Call[], status = 200): FetchFn {
  return async (url, init) => {
    seen.push({ url, init });
    if (status !== 200) return new Response("denied", { status });
    const body = JSON.parse(init.body);
    if (body.size === 0) {
      return Response.json({ aggregations: { agents: { value: 3 }, last: { value: Date.parse("2026-08-04T04:10:00.100Z") } } });
    }
    const days = new Map<number, number>();
    for (const h of served) {
      const k = Date.parse(`${h._source["@timestamp"].slice(0, 10)}T00:00:00Z`);
      days.set(k, (days.get(k) ?? 0) + 1);
    }
    const buckets = [...days].sort((a, b) => a[0] - b[0]).map(([key, doc_count]) => ({ key, doc_count }));
    const hits = [...served].sort((a, b) => (a._source["@timestamp"] < b._source["@timestamp"] ? 1 : -1)).slice(0, body.size);
    return Response.json({ hits: { total: { value: served.length }, hits }, aggregations: { per_day: { buckets } } });
  };
}

const liveEnv = { WAZUH_INDEXER_URL: "https://indexer.example:9200", WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: PW };

const OUTPUT_REFUSED = /^wazuh: the intake holds the indexer credentials( inside encoded text)?; nothing written\n$/;

/**
 * A rejected replay as the stderr check sees it. With the password in the environment the output
 * check can refuse first, so the validation message is taken from a run without the password and
 * put through the exported check with the secrets main would hold. The run with the password is
 * asserted as well: it fails, writes nothing, and prints that same text or, where the text was
 * changed, the output check's refusal.
 */
async function diagnosed(argv: string[], env: Record<string, string>): Promise<Ran> {
  const pass = env.WAZUH_INDEXER_PASS;
  const guarded = await run(argv, { env });
  const raw = await run(argv, { env: { ...env, WAZUH_INDEXER_PASS: "" } });
  const err = scrubMessage(raw.err, [pass, Buffer.from(`${env.WAZUH_INDEXER_USER ?? ""}:${pass}`).toString("base64")]) ?? "";
  const printed = guarded.err.replace(/^wazuh: the password is shorter than [^\n]*\n/, "");
  expect(guarded.code).toBe(1);
  expect(guarded.out).toBe("");
  // A message the stderr check leaves as it is must be printed by main, never refused in its place.
  if (err === raw.err || !OUTPUT_REFUSED.test(printed)) expect(printed).toBe(err);
  return { code: raw.code, out: raw.out, err };
}

// *--- Replay ---*

describe("replay mode", () => {
  test("replay", async () => {
    const r = await run(["--replay", RECORDING, "--stdout"]);
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(validateIntake(doc).errors).toEqual([]);
    expect(doc.schema).toBe("talonsoclab.soc-intake/v3");
    expect(doc.window).toEqual({ start: "2026-07-19T02:19:48Z", end: "2026-07-20T02:19:48Z", lookback_hours: 24 });
    expect(doc.counts).toEqual([{ date: "2026-07-19", matched: 0, included: 0 }, { date: "2026-07-20", matched: 4, included: 4 }]);
    expect(doc.pipeline).toEqual({ collector_ok: true, agents_reporting: 2, last_event_seen: "2026-07-20T02:19:47.418Z" });
    expect(doc.truncated).toBe(false);
  });

  test("parity", async () => {
    const r = await run(["--replay", RECORDING, "--stdout"]);
    const want = JSON.parse(readFileSync(V2_FIXTURE, "utf8")).detections.map((d: { alert_id: string }) => d.alert_id);
    expect(detections(r).map((d) => d.alert_id)).toEqual(want);
    expect(want).toHaveLength(4);
  });

  test("replay writes --out and says so on stderr only", async () => {
    const out = join(dir, "out.json");
    const r = await run(["--replay", RECORDING, "--out", out]);
    expect(r.code).toBe(0);
    expect(r.out).toBe("");
    expect(validateIntake(JSON.parse(readFileSync(out, "utf8"))).errors).toEqual([]);
  });

  test("the sysmon and suricata blocks validate and carry the mapped fields", async () => {
    const r = await replay();
    expect(r.code).toBe(0);
    expect(validateIntake(JSON.parse(r.out)).errors).toEqual([]);
    const proc = group(r, "1785800400.400004", "process_create");
    expect(proc.hashes).toEqual({ md5: "00112233445566778899aabbccddeeff", sha1: "aabbccddeeff00112233445566778899aabbccdd", sha256: "ab".repeat(32), imphash: null });
    expect(proc.process_id).toBe(4120);
    expect(proc.integrity_level).toBe("High");
    const net = one(r, "1785800500.500005");
    expect(group(r, "1785800500.500005", "network_connect").initiated).toBe(true);
    expect(net).toMatchObject({ src_ip: "10.20.30.41", src_port: 50123, dst_ip: "192.168.5.9", dst_port: 443, proto: "tcp" });
    expect(Object.keys(one(r, "1785800600.600006").sysmon ?? {})).toEqual(["file_create"]);
    expect(group(r, "1785800700.700007", "registry_value_set").event_type).toBe("SetValue");
    expect(group(r, "1785800800.800008", "dns_query").query_name).toBe("rare.example.net");
    const sur = one(r, "1785800900.900009");
    expect(sur.engine).toEqual({ name: "suricata", rule_id: "2024897", rev: 3 });
    expect(sur.sysmon).toBeNull();
    expect(sur.suricata).toMatchObject({ event_type: "alert", severity: 2, action: "allowed", flow_id: "1727463534105821", app_proto: "http", http_hostname: "update.example.net" });
    expect(sur).toMatchObject({ src_ip: "172.16.4.8", dst_port: 80, proto: "tcp" });
  });

  test("users, logon types and the event id come from the Windows fields", async () => {
    const r = await replay();
    expect(one(r, "1785800100.100001")).toMatchObject({ subject_user: "CORP-DC01$", target_user: "svc-sync", logon_type: 3, event_id: "4624", src_port: 49812, engine: { name: "wazuh", rule_id: "100215", rev: null } });
    expect(one(r, "1785800200.200002")).toMatchObject({ subject_user: null, target_user: "admin", logon_type: 10, src_port: null });
    // 4662 carries no logon type even when the field is present.
    expect(one(r, "1785800300.300003")).toMatchObject({ logon_type: null, subject_user: "svc-sync", target_user: null });
  });

  test("the include list admits a below-floor rule", async () => {
    const without = await replay();
    expect(detections(without).some((d) => d.rule_id === "100340")).toBe(false);
    const r = await replay("--include-rules", "100340");
    expect(validateIntake(JSON.parse(r.out)).errors).toEqual([]);
    const doc = JSON.parse(r.out);
    expect(doc.filter.include_rule_ids).toEqual(["100340"]);
    expect(doc.detections.find((d: { rule_id: string }) => d.rule_id === "100340").level).toBe(8);
    expect(doc.counts.find((c: { date: string }) => c.date === "2026-08-04")).toEqual({ date: "2026-08-04", matched: 8, included: 8 });
  });

  test("truncation and per-day counts with a small cap", async () => {
    const r = await replay("--cap", "3");
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(validateIntake(doc).errors).toEqual([]);
    expect(doc.truncated).toBe(true);
    expect(doc.detections.map((d: { alert_id: string }) => d.alert_id)).toEqual(["1785800100.100001", "1785800200.200002", "1785800300.300003"]);
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 2, included: 0 }, { date: "2026-08-04", matched: 7, included: 3 }]);
  });

  test("a group missing its required string leaves the sysmon block null", async () => {
    const file = join(dir, "no-image.jsonl");
    const hit = structuredClone(sampleHits.find((h) => h._id === "1785800500.500005"));
    delete hit._source.data.win.eventdata.image;
    writeFileSync(file, `${JSON.stringify(hit)}\n`);
    const r = await run(["--replay", file, "--stdout"]);
    expect(r.code).toBe(0);
    expect(detections(r)[0].sysmon).toBeNull();
    expect(validateIntake(JSON.parse(r.out)).errors).toEqual([]);
  });
});

// *--- Redaction ---*

describe("redaction", () => {
  test("redact addresses", async () => {
    const r = await replay("--redact");
    expect(r.code).toBe(0);
    expect(validateIntake(JSON.parse(r.out)).errors).toEqual([]);
    expect(r.out).not.toMatch(PRIVATE_V4);
    expect(r.out).not.toMatch(/fd12:|fe80:|%eth0/i);
    // One mapping per run, numbered in order of first sight, shared across fields.
    expect(one(r, "1785800100.100001").src_ip).toBe("192.0.2.1");
    expect(one(r, "1785800300.300003").src_ip).toBe("192.0.2.1");
    expect(group(r, "1785800400.400004", "process_create").command_line).toContain("\\\\192.0.2.1\\share");
    expect(one(r, "1785800500.500005")).toMatchObject({ src_ip: "192.0.2.2", dst_ip: "192.0.2.3" });
    expect(one(r, "1785800200.200002").src_ip).toBe("2001:db8::1");
    const results = group(r, "1785800800.800008", "dns_query").query_results;
    expect(results).toContain("::ffff:192.0.2.2;");
    expect(results).toContain("2001:db8::2;");
    expect(one(r, "1785800900.900009")).toMatchObject({ src_ip: "192.0.2.4", dst_ip: "192.0.2.5" });
  });

  test("redact sids", async () => {
    const r = await replay("--redact");
    expect(r.out).not.toContain("1111111111");
    expect(r.out).not.toContain("3333333333");
    // The RID after the three sub-authorities stays, and both copies share one number.
    expect(group(r, "1785800700.700007", "registry_value_set").target_object).toContain("HKU\\S-1-5-21-0-0-1-1105\\Software");
    expect(group(r, "1785800400.400004", "process_create").command_line).toContain("/user S-1-5-21-0-0-1-1105 ");
  });

  test("redact guids", async () => {
    const r = await replay("--redact");
    expect(r.out.toLowerCase()).not.toContain("a1b2c3d4");
    const proc = group(r, "1785800400.400004", "process_create");
    expect(proc.process_guid).toBe("{00000000-0001-6650-1c00-000000001d00}");
    expect(proc.parent_process_guid).toBe("{00000000-0001-6650-0a00-000000001a00}");
    // The same first field inside free text is zeroed too.
    expect(proc.command_line).toContain("--ctx {00000000-0001-6650-1c00-000000001d00}");
  });

  test("aliases replace whole tokens, case-insensitively", async () => {
    const r = await replay("--redact", "--alias", "corp-dc01=host-xray", "--alias", "CORP-WS07=host-bravo");
    expect(r.code).toBe(0);
    expect(r.out.toLowerCase()).not.toContain("corp-dc01");
    expect(r.out.toLowerCase()).not.toContain("corp-ws07");
    expect(detections(r)[0].agent).toBe("host-xray");
    expect(one(r, "1785800400.400004").agent).toBe("host-bravo");
    // A dot ends the token, so the alias also lands inside the dotted hostname.
    expect(r.out).toContain("host-bravo.corp-lab.example");
  });

  test("a bad alias is a usage error", async () => {
    expect((await replay("--alias", "corp-dc01=host-xray")).code).toBe(2);
    expect((await replay("--redact", "--alias", "corp-dc01=7host")).code).toBe(2);
    expect((await replay("--redact", "--alias", "corp-dc01=192.0.2.9")).code).toBe(2);
  });

  test("a private value redaction cannot place stops the run and writes nothing", async () => {
    const file = join(dir, "glued.jsonl");
    const out = join(dir, "glued.out.json");
    const hit = structuredClone(sampleHits[0]);
    hit._source.rule.description = "relay host:fd00::5 seen";
    writeFileSync(file, `${JSON.stringify(hit)}\n`);
    const r = await run(["--replay", file, "--redact", "--out", out]);
    expect(r.code).toBe(1);
    expect(r.err).toContain("detections[0].description");
    expect(r.err).not.toContain("fd00::5");
    expect(existsSync(out)).toBe(false);
  });
});

// *--- Live Mode ---*

describe("live mode", () => {
  test("no secret output", async () => {
    const check = (r: Ran, extra = "") => {
      for (const text of [r.out, r.err, extra]) {
        expect(text).not.toContain(PW);
        expect(text).not.toContain(BASIC);
      }
    };

    const denied: Call[] = [];
    const out401 = join(dir, "out-401.json");
    const r401 = await run(["--out", out401], { env: liveEnv, fetch: indexerFake(denied, 401) });
    expect(r401.code).toBe(1);
    expect(r401.err).toContain("401");
    expect(r401.err).toContain("indexer.example:9200");
    check(r401);
    expect(existsSync(out401)).toBe(false);

    const threw = await run([], { env: liveEnv, fetch: async () => { throw new Error(`connect failed with Basic ${BASIC} and ${PW}`); } });
    expect(threw.code).toBe(1);
    check(threw);

    const seen: Call[] = [];
    const outOk = join(dir, "out-ok.json");
    const ok = await run(["--out", outOk], { env: liveEnv, fetch: indexerFake(seen) });
    expect(ok.code).toBe(0);
    const written = readFileSync(outOk, "utf8");
    check(ok, written);
    expect(seen[0].init.headers.Authorization).toBe(`Basic ${BASIC}`);
    expect(seen[0].url).toBe("https://indexer.example:9200/wazuh-alerts-*/_search");
    const doc = JSON.parse(written);
    expect(validateIntake(doc).errors).toEqual([]);
    expect(doc.pipeline).toEqual({ collector_ok: true, agents_reporting: 3, last_event_seen: "2026-08-04T04:10:00.100Z" });
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 2, included: 2 }, { date: "2026-08-04", matched: 7, included: 7 }]);
    expect(doc.truncated).toBe(false);
  });

  test("the query follows the contract and the CA bundle goes to fetch", async () => {
    const ca = join(dir, "ca.pem");
    writeFileSync(ca, "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----\n");
    const seen: Call[] = [];
    const r = await run(["--ca-file", ca, "--min-level", "10", "--include-rules", "100340,100341", "--cap", "5"], { env: liveEnv, fetch: indexerFake(seen) });
    expect(r.code).toBe(0);
    expect(seen).toHaveLength(2);
    const q = JSON.parse(seen[0].init.body);
    // Twice the cap, so discarded hits can be replaced without a second query.
    expect(q.size).toBe(10);
    expect(q.track_total_hits).toBe(true);
    expect(q.sort).toEqual([{ "@timestamp": { order: "desc" } }, { _index: { order: "asc" } }, { _id: { order: "asc" } }]);
    const [range, should] = q.query.bool.filter;
    expect(range.range["@timestamp"].gte).toBe("2026-08-03T06:00:00Z");
    expect(should.bool.minimum_should_match).toBe(1);
    expect(should.bool.should).toEqual([{ range: { "rule.level": { gte: 10 } } }, { terms: { "rule.id": ["100340", "100341"] } }]);
    expect(q.aggs.per_day.date_histogram).toMatchObject({ calendar_interval: "day", time_zone: "UTC" });
    expect(seen[0].init.tls).toEqual({ rejectUnauthorized: true, ca: readFileSync(ca, "utf8") });
    expect(JSON.parse(seen[1].init.body).size).toBe(0);
  });

  test("a failed pipeline query leaves collector_ok false", async () => {
    const base = indexerFake([]);
    const r = await run([], { env: liveEnv, fetch: async (u, i) => (JSON.parse(i.body).size === 0 ? new Response("no", { status: 500 }) : base(u, i)) });
    expect(r.code).toBe(0);
    expect(JSON.parse(r.out).pipeline).toEqual({ collector_ok: false, agents_reporting: 0, last_event_seen: null });
    expect(r.err).not.toContain(PW);
  });

  test("https only", async () => {
    const seen: Call[] = [];
    const fetch = indexerFake(seen);
    const plain = await run([], { env: { ...liveEnv, WAZUH_INDEXER_URL: "http://indexer.example:9200" }, fetch });
    expect(plain.code).toBe(2);
    expect(plain.err).toContain("https");
    const userinfo = await run(["--url", "https://bob:pw-canary-userinfo@indexer.example:9200"], { env: liveEnv, fetch });
    expect(userinfo.code).toBe(2);
    expect(userinfo.err).not.toContain("pw-canary-userinfo");
    expect(userinfo.err).not.toContain("bob");
    expect(seen).toHaveLength(0);
  });

  test("no secret output: a password read from a file is scrubbed like one from the environment", async () => {
    // An error code that happens to spell the password is the narrowest path into stderr.
    const pw = "Filepw_canary";
    const file = join(dir, "pw-scrub.txt");
    writeFileSync(file, `${pw}\n`, { mode: 0o600 });
    const fetch: FetchFn = async () => {
      throw Object.assign(new Error("x"), { code: pw });
    };
    for (const [argv, env] of [[["--password-file", file], { ...liveEnv, WAZUH_INDEXER_PASS: undefined }], [[], { ...liveEnv, WAZUH_INDEXER_PASS: pw }]] as const) {
      const r = await run([...argv], { env, fetch });
      expect(r.code).toBe(1);
      expect(r.err).not.toContain(pw);
    }
  });

  test("stderr scrub: a warning printed during a live run hides both passwords", async () => {
    // The file's password is the one sent; the environment's is still this machine's secret.
    // An error code is letters and underscores only, so both passwords are.
    const filed = "Filepw_canary";
    const inEnv = "Envpw_canary";
    const file = join(dir, "pw-warning.txt");
    writeFileSync(file, `${filed}\n`, { mode: 0o600 });
    const base = indexerFake([]);
    for (const leaked of [filed, inEnv]) {
      const r = await run(["--password-file", file], {
        env: { ...liveEnv, WAZUH_INDEXER_PASS: inEnv },
        // An error code is the one part of a failed request that reaches the message.
        fetch: async (u, i) => {
          if (JSON.parse(i.body).size === 0) throw Object.assign(new Error("x"), { code: `E_${leaked}` });
          return base(u, i);
        },
      });
      expect(r.code).toBe(0);
      expect(r.err).toContain("pipeline query failed");
      expect(r.err).toContain("[redacted]");
      expect(r.err).not.toContain(leaked);
    }
  });

  test("password source", async () => {
    const seen: Call[] = [];
    const fetch = indexerFake(seen);
    for (const argv of [["--password", "hunter2-canary"], ["--pass", "hunter2-canary"], ["--password=hunter2-canary"], ["--pass=hunter2-canary"]]) {
      const r = await run(argv, { env: liveEnv, fetch });
      expect(r.code).toBe(2);
      expect(r.err).toContain("not accepted");
      expect(r.err).not.toContain("hunter2-canary");
      expect(r.out).not.toContain("hunter2-canary");
    }
    const none = await run([], { env: { ...liveEnv, WAZUH_INDEXER_PASS: undefined }, fetch });
    expect(none.code).toBe(2);
    expect(seen).toHaveLength(0);

    const file = join(dir, "pw.txt");
    writeFileSync(file, "filepw-canary\nsecond line ignored\n", { mode: 0o600 });
    const ok = await run(["--password-file", file], { env: { ...liveEnv, WAZUH_INDEXER_PASS: undefined }, fetch });
    expect(ok.code).toBe(0);
    expect(seen[0].init.headers.Authorization).toBe(`Basic ${Buffer.from(`${USER}:filepw-canary`).toString("base64")}`);
    expect(ok.err + ok.out).not.toContain("filepw-canary");
  });

  test("a credential inside alert data never reaches the output", async () => {
    const poisoned = structuredClone(served[0]);
    poisoned._source.rule.description = `leaked ${PW} here`;
    const fetch: FetchFn = async (_u, init) => {
      if (JSON.parse(init.body).size === 0) return Response.json({ aggregations: { agents: { value: 1 }, last: { value: NOW } } });
      return Response.json({ hits: { hits: [poisoned] }, aggregations: { per_day: { buckets: [{ key: Date.parse("2026-08-04T00:00:00Z"), doc_count: 1 }] } } });
    };
    const out = join(dir, "poisoned.json");
    const r = await run(["--out", out], { env: liveEnv, fetch });
    expect(r.code).toBe(1);
    expect(r.err).not.toContain(PW);
    expect(existsSync(out)).toBe(false);
  });

  test("live-only and replay-only flags are checked", async () => {
    expect((await run(["--window-end", "2026-08-04T25:00:00Z"], { env: liveEnv })).code).toBe(2);
    expect((await run(["--replay", SAMPLE, "--url", "https://indexer.example"])).code).toBe(2);
    expect((await run(["--replay", SAMPLE, "--out", "a", "--stdout"])).code).toBe(2);
    expect((await run(["--replay", SAMPLE, "--min-level", "17"])).code).toBe(2);
    expect((await run(["--replay", SAMPLE, "--lookback", "0h"])).code).toBe(2);
    expect((await run(["--replay", join(dir, "missing.jsonl")])).code).toBe(1);
  });
});

// *--- Review Findings (2026-11-16) ---*

/** A fake indexer over the given hits, counting every hit in its day bucket as a real index would. */
function fakeOver(hits: Hit[], seen: Call[] = []): FetchFn {
  return async (url, init) => {
    seen.push({ url, init });
    const body = JSON.parse(init.body);
    if (body.size === 0) return Response.json({ aggregations: { agents: { value: 3 }, last: { value: Date.parse("2026-08-04T04:10:00.100Z") } } });
    const days = new Map<number, number>();
    for (const h of hits) {
      const k = Date.parse(`${h._source["@timestamp"].slice(0, 10)}T00:00:00Z`);
      days.set(k, (days.get(k) ?? 0) + 1);
    }
    const buckets = [...days].sort((a, b) => a[0] - b[0]).map(([key, doc_count]) => ({ key, doc_count }));
    const sorted = [...hits].sort((a, b) => (a._source["@timestamp"] < b._source["@timestamp"] ? 1 : -1)).slice(0, body.size);
    return Response.json({ hits: { total: { value: hits.length }, hits: sorted }, aggregations: { per_day: { buckets } } });
  };
}

describe("review findings", () => {
  test("no secret output: a password with JSON-escaped characters inside alert text still blocks the output", async () => {
    const pw = "pw\"quote\\canary";
    const leaky = structuredClone(served);
    leaky[0]._source.rule.description = `login with ${pw} seen`;
    const out = join(dir, "out-escaped.json");
    const r = await run(["--out", out], { env: { ...liveEnv, WAZUH_INDEXER_PASS: pw }, fetch: fakeOver(leaky) });
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    for (const text of [r.out, r.err]) {
      expect(text).not.toContain(pw);
      expect(text).not.toContain(JSON.stringify(pw).slice(1, -1));
    }
  });

  test("live window: the window ends at the query upper bound even when the clock moves during the run", async () => {
    const seen: Call[] = [];
    let t = NOW;
    const r = await run([], { env: liveEnv, fetch: fakeOver(served, seen), now: () => (t += 1500) });
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    const lte = JSON.parse(seen[0].init.body).query.bool.filter[0].range["@timestamp"].lte;
    expect(doc.window.end).toBe(lte);
    expect(JSON.parse(seen[1].init.body).query.bool.filter[0].range["@timestamp"].lte).toBe(lte);
  });

  test("live counts: duplicates and unusable hits are not counted as matched, so no false truncation", async () => {
    const extra = structuredClone(served);
    const dup = structuredClone(served[0]);
    dup._id = `dup-of-${dup._id}`;
    const broken = structuredClone(served[0]);
    broken._id = broken._source.id = "broken-1";
    delete broken._source.rule.description;
    extra.push(dup, broken);
    const r = await run([], { env: liveEnv, fetch: fakeOver(extra) });
    expect(r.err).toContain("skipped 2");
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(validateIntake(doc).errors).toEqual([]);
    expect(doc.truncated).toBe(false);
    expect(doc.counts.reduce((n: number, c: { matched: number }) => n + c.matched, 0)).toBe(served.length);
  });

  test("live counts: with a cap, discarded hits are replaced so a truncated list is still exactly cap long", async () => {
    const extra = structuredClone(served);
    for (let i = 0; i < 2; i++) {
      const broken = structuredClone(served[i]);
      broken._id = broken._source.id = `broken-${i}`;
      delete broken._source.rule.description;
      extra.push(broken);
    }
    const seen: Call[] = [];
    const r = await run(["--cap", "3"], { env: liveEnv, fetch: fakeOver(extra, seen) });
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(validateIntake(doc).errors).toEqual([]);
    expect(doc.detections).toHaveLength(3);
    expect(doc.truncated).toBe(true);
    expect(JSON.parse(seen[0].init.body).size).toBeGreaterThan(3);
  });

  test("redact: a documentation IPv6 address already present in any spelling keeps its number", async () => {
    const at = join(dir, "doc6.jsonl");
    const lines = readFileSync(SAMPLE, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    lines[0]._source.rule.description += " peer 2001:0db8:0000:0000:0000:0000:0000:0001";
    writeFileSync(at, `${lines.map((l) => JSON.stringify(l)).join("\n")}\n`);
    const r = await run(["--replay", at, ...SAMPLE_END, "--stdout", "--redact"]);
    expect(r.code).toBe(0);
    const text = allStrings(JSON.parse(r.out)).join("\n");
    expect(text).toContain("2001:0db8:0000:0000:0000:0000:0000:0001");
    expect(text).not.toMatch(/2001:db8::1(?![0-9a-f])/i);
  });
});

// *--- Lab Windows ---*

type SortValues = [number, string, string];
type LabHit = Hit & {
  sort: SortValues;
  _source: { id: string; agent: { name: string }; rule: { id: string; description?: string } };
};

/** Builds a lab hit with separate source and indexer IDs so duplicates can span pages. */
function labHit(id: string, timestamp: string, agent = "corpws01", level = 12, index = "wazuh-alerts-4.x-2026.08.04"): LabHit {
  return {
    _id: id,
    sort: [Date.parse(timestamp), index, id],
    _source: { id, "@timestamp": timestamp, agent: { name: agent }, rule: { id: "100340", level, description: "Lab alert" } },
  };
}

/** Sorts by the indexer's cursor fields so equal timestamps behave like a live page. */
function compareSort(a: SortValues, b: SortValues): number {
  return b[0] - a[0] || a[1].localeCompare(b[1]) || a[2].localeCompare(b[2]);
}

/** Serves date and name filters to both searches, with buckets over all matched pages. */
function labIndexer(hits: LabHit[], seen: Call[]): FetchFn {
  return async (url, init) => {
    seen.push({ url, init });
    const body = JSON.parse(init.body) as {
      size: number; search_after?: SortValues; aggs?: unknown;
      query: { bool: { filter: {
        range?: { "@timestamp": { gte: string; lte: string } };
        terms?: { "agent.name": string[] };
        bool?: { should: [{ range: { "rule.level": { gte: number } } }] };
      }[] } };
    };
    const filters = body.query.bool.filter;
    const range = filters[0].range?.["@timestamp"];
    if (!range) throw new Error("missing query window");
    const names = filters.find((filter) => filter.terms)?.terms?.["agent.name"];
    const inWindow = hits.filter((hit) => hit.sort[0] >= Date.parse(range.gte) && hit.sort[0] <= Date.parse(range.lte)
      && (names === undefined || names.includes(hit._source.agent.name)));
    if (body.size === 0) {
      const agents = new Set(inWindow.map((hit) => hit._source.agent.name));
      const last = inWindow.reduce<number | null>((latest, hit) => Math.max(latest ?? hit.sort[0], hit.sort[0]), null);
      return Response.json({ aggregations: { agents: { value: agents.size }, last: { value: last } } });
    }
    const floor = filters.find((filter) => filter.bool)?.bool?.should[0].range["rule.level"].gte ?? 0;
    const matched = inWindow.filter((hit) => hit._source.rule.level >= floor);
    const days = new Map<number, number>();
    for (const hit of matched) {
      const day = Math.floor(hit.sort[0] / 86_400_000) * 86_400_000;
      days.set(day, (days.get(day) ?? 0) + 1);
    }
    const cursor = body.search_after;
    const page = matched.filter((hit) => cursor === undefined || compareSort(hit.sort, cursor) > 0)
      .sort((a, b) => compareSort(a.sort, b.sort)).slice(0, body.size);
    const buckets = [...days].map(([key, doc_count]) => ({ key, doc_count }));
    return Response.json({ hits: { total: { value: matched.length }, hits: page },
      ...(body.aggs !== undefined ? { aggregations: { per_day: { buckets } } } : {}) });
  };
}

describe("lab windows", () => {
  test("live window: a historical window uses exact bounds for detections and pipeline", async () => {
    const seen: Call[] = [];
    const hits = [
      labHit("too-early", "2026-08-03T23:30:00.250Z", "corpws03"),
      labHit("start", "2026-08-03T23:30:00.251Z"),
      labHit("end", "2026-08-04T05:30:00.250Z", "corpws02"),
      labHit("too-late", "2026-08-04T05:30:00.251Z", "corpws04"),
    ];
    const r = await run(["--window-end", "2026-08-04T01:30:00.250001-04:00", "--lookback", "6h"], { env: liveEnv, fetch: labIndexer(hits, seen) });
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    const start = "2026-08-03T23:30:00.250001Z", end = "2026-08-04T05:30:00.250001Z";
    expect(doc.window).toEqual({ start, end, lookback_hours: 6 });
    expect(doc.generated).toBe("2026-08-04T06:00:00Z");
    expect(detections(r).map((d) => d.alert_id)).toEqual(["end", "start"]);
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 1, included: 1 }, { date: "2026-08-04", matched: 1, included: 1 }]);
    expect(doc.pipeline).toEqual({ collector_ok: true, agents_reporting: 2, last_event_seen: "2026-08-04T05:30:00.250Z" });
    expect(seen).toHaveLength(2);
    for (const call of seen) expect(JSON.parse(call.init.body).query.bool.filter[0]).toEqual({
      range: { "@timestamp": { gte: "2026-08-03T23:30:00.251Z", lte: "2026-08-04T05:30:00.25Z" } },
    });
  });

  const agentHits = [
    labHit("selected", "2026-08-03T23:00:00Z"),
    labHit("case-differs", "2026-08-04T01:00:00Z", "corpWS01"),
    labHit("prefix-only", "2026-08-04T02:00:00Z", "corpws010"),
    labHit("below-floor", "2026-08-04T03:00:00Z", "corpws02", 5),
    labHit("unselected", "2026-08-04T04:00:00Z", "corpws03"),
  ];
  const agentFlags = ["--agent", "corpws01", "--agent=corpws02"];

  test("agent filter: live queries use exact names for detections and pipeline counts", async () => {
    const seen: Call[] = [];
    const r = await run(agentFlags, { env: liveEnv, fetch: labIndexer(agentHits, seen) });
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(detections(r).map((d) => d.alert_id)).toEqual(["selected"]);
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 1, included: 1 }, { date: "2026-08-04", matched: 0, included: 0 }]);
    expect(doc.pipeline).toEqual({ collector_ok: true, agents_reporting: 2, last_event_seen: "2026-08-04T03:00:00.000Z" });
    expect(seen).toHaveLength(2);
    for (const call of seen) expect(JSON.parse(call.init.body).query.bool.filter).toContainEqual({ terms: { "agent.name": ["corpws01", "corpws02"] } });
  });

  test("agent filter: replay counts and pipeline use the same exact names", async () => {
    const file = join(dir, "agent-filter.jsonl");
    writeFileSync(file, agentHits.map((hit) => JSON.stringify(hit)).join("\n"));
    const r = await run(["--replay", file, ...agentFlags]);
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(doc.window.end).toBe("2026-08-04T04:00:00Z");
    expect(detections(r).map((d) => d.alert_id)).toEqual(["selected"]);
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 1, included: 1 }, { date: "2026-08-04", matched: 0, included: 0 }]);
    expect(doc.pipeline).toEqual({ collector_ok: true, agents_reporting: 2, last_event_seen: "2026-08-04T03:00:00Z" });
  });

  test("agent filter: an empty name is a usage error in live mode and replay", async () => {
    const seen: Call[] = [];
    for (const argv of [["--agent", ""], ["--replay", SAMPLE, "--agent="]]) {
      const r = await run(argv, { env: liveEnv, fetch: labIndexer([], seen) });
      expect(r.code).toBe(2);
      expect(r.err).toContain("--agent needs a name");
    }
    expect(seen).toHaveLength(0);
  });

  test("live paging: finds usable alerts behind many discards and exhausts the matches", async () => {
    const seen: Call[] = [];
    const newer = "2026-08-04T04:00:00Z", older = "2026-08-03T22:00:00Z";
    const broken = Array.from({ length: 9 }, (_, i) => {
      const hit = labHit(`broken-${i}`, i < 7 ? newer : older);
      delete hit._source.rule.description;
      return hit;
    });
    broken[0]._source["@timestamp"] = "invalid";
    const first = labHit("first", "2026-08-04T03:00:00Z");
    const duplicate = labHit("duplicate", older);
    duplicate._source.id = first._source.id;
    const hits = [...broken, first, duplicate, labHit("last", "2026-08-03T21:00:00Z")];
    const r = await run(["--cap", "2"], { env: liveEnv, fetch: labIndexer(hits, seen) });
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(detections(r).map((d) => d.alert_id)).toEqual(["first", "last"]);
    expect(doc.truncated).toBe(false);
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 1, included: 1 }, { date: "2026-08-04", matched: 1, included: 1 }]);
    expect(r.err).toContain("skipped 10 hit(s)");
    expect(seen.map((call) => JSON.parse(call.init.body).size)).toEqual([4, 4, 4, 0]);
  });

  test("live paging: equal timestamps and index-local IDs survive a page boundary", async () => {
    const seen: Call[] = [];
    const timestamp = "2026-08-04T04:00:00Z";
    const a = labHit("a", timestamp);
    const b = labHit("b", timestamp);
    delete a._source.rule.description;
    delete b._source.rule.description;
    const c = labHit("a", timestamp, "corpws02", 12, "wazuh-alerts-4.x-2026.08.04-copy");
    c._source.id = "c";
    const r = await run(["--cap", "1"], { env: liveEnv, fetch: labIndexer([c, b, a], seen) });
    expect(r.code).toBe(0);
    expect(detections(r).map((d) => d.alert_id)).toEqual(["c"]);
    expect(JSON.parse(seen[1].init.body).search_after).toEqual(b.sort);
    expect(JSON.parse(r.out).truncated).toBe(false);
  });

  test("live paging: marks truncation when matches remain unread after the cap", async () => {
    const seen: Call[] = [];
    const timestamp = "2026-08-04T04:00:00Z";
    const firstPage = [labHit("a", timestamp), labHit("b", timestamp)];
    for (const hit of firstPage) delete hit._source.rule.description;
    const trailingDiscard = labHit("d", timestamp);
    delete trailingDiscard._source.rule.description;
    const hits = [...firstPage, labHit("c", timestamp), trailingDiscard, labHit("e", timestamp)];
    const r = await run(["--cap", "1"], { env: liveEnv, fetch: labIndexer(hits, seen) });
    expect(r.code).toBe(0);
    const doc = JSON.parse(r.out);
    expect(detections(r).map((d) => d.alert_id)).toEqual(["c"]);
    expect(doc.truncated).toBe(true);
    expect(doc.counts).toEqual([{ date: "2026-08-03", matched: 0, included: 0 }, { date: "2026-08-04", matched: 2, included: 1 }]);
    expect(seen.map((call) => JSON.parse(call.init.body).size)).toEqual([2, 2, 0]);
  });

  test("live paging: refuses at the 16-page bound when the indexer keeps returning discards", async () => {
    let pages = 0;
    const fetch: FetchFn = async (_url, init) => {
      const { size } = JSON.parse(init.body) as { size: number };
      if (size === 0 || pages === 17) throw new Error("unexpected search after the paging bound");
      const timestamp = "2026-08-04T04:00:00Z";
      const hits = Array.from({ length: size }, (_, i) => {
        const hit = labHit(`broken-${String(pages * size + i).padStart(3, "0")}`, timestamp);
        delete hit._source.rule.description;
        return hit;
      });
      pages++;
      return Response.json({ hits: { total: { value: 100_000 }, hits },
        aggregations: { per_day: { buckets: [{ key: Date.parse("2026-08-04T00:00:00Z"), doc_count: 100_000 }] } } });
    };
    const r = await run(["--cap", "1"], { env: liveEnv, fetch });
    expect(r.code).toBe(1);
    expect(r.err).toContain("16-page limit");
    expect(r.out).toBe("");
    expect(pages).toBe(16);
  });
});

// *--- Real TLS ---*

const HAS_OPENSSL = Bun.spawnSync(["openssl", "version"], { stdout: "ignore", stderr: "ignore" }).exitCode === 0;

/** A throwaway CA and a localhost certificate it signed, written under `at`. */
function makeCerts(at: string): void {
  const ssl = (...args: string[]) => {
    const r = Bun.spawnSync(["openssl", ...args], { cwd: at, stdout: "ignore", stderr: "pipe" });
    if (r.exitCode !== 0) throw new Error(`openssl ${args[0]} failed: ${r.stderr.toString()}`);
  };
  writeFileSync(join(at, "ext.cnf"), "subjectAltName=DNS:localhost\n");
  ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "1", "-subj", "/CN=casa-test-ca", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=keyCertSign");
  ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost");
  ssl("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "1", "-extfile", "ext.cnf");
}

test.skipIf(!HAS_OPENSSL)("tls verification: an unknown CA is refused and --ca-file makes the same server pass", async () => {
  const at = mkdtempSync(join(dir, "tls-"));
  makeCerts(at);
  const server = Bun.serve({
    port: 0,
    tls: { cert: Bun.file(join(at, "srv.pem")), key: Bun.file(join(at, "srv.key")) },
    fetch: async (req) => {
      const body = (await req.json()) as { size?: number };
      if (body.size === 0) return Response.json({ aggregations: { agents: { value: 1 }, last: { value: NOW } } });
      return Response.json({ hits: { hits: [] }, aggregations: { per_day: { buckets: [] } } });
    },
  });
  try {
    const env = { WAZUH_INDEXER_URL: `https://localhost:${server.port}`, WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: PW };
    const real: FetchFn = (u, i) => fetch(u, i as RequestInit);
    const refused = await run(["--stdout"], { env, fetch: real, now: () => Date.now() });
    expect(refused.code).toBe(1);
    expect(refused.err).toMatch(/failed \((?:UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|DEPTH_ZERO_SELF_SIGNED_CERT|[A-Z_]*CERT[A-Z_]*)\)/);
    // A process-wide override must not turn verification off for this tool. It runs in a child
    // process whose environment carries the override, so the test runner's own stays untouched.
    const script = join(at, "override.ts");
    writeFileSync(
      script,
      [
        `import { main } from ${JSON.stringify(join(import.meta.dir, "wazuh.ts"))};`,
        "const env = JSON.parse(process.argv[2]);",
        "process.exitCode = await main([\"--stdout\"], { fetch: (u, i) => fetch(u, i as RequestInit), env, now: () => Date.now(), stdout: () => {}, stderr: (s) => void process.stderr.write(s) });",
      ].join("\n"),
    );
    const child = Bun.spawn([process.execPath, script, JSON.stringify(env)], {
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", NODE_TLS_REJECT_UNAUTHORIZED: "0" },
      stdout: "ignore",
      stderr: "pipe",
    });
    const [childErr, childCode] = await Promise.all([new Response(child.stderr).text(), child.exited]);
    expect(childCode).toBe(1);
    expect(childErr).toMatch(/failed \((?:[A-Z_]*CERT[A-Z_]*|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/);
    const trusted = await run(["--stdout", "--ca-file", join(at, "ca.pem")], { env, fetch: real, now: () => Date.now() });
    expect(trusted.err).toContain("0 detection(s)");
    expect(trusted.code).toBe(0);
  } finally {
    server.stop(true);
  }
});

// *--- Review Findings, Round 2 ---*

describe("review findings, round 2", () => {
  test("live tls: every request verifies certificates, with or without a CA bundle", async () => {
    const seen: Call[] = [];
    const r = await run([], { env: liveEnv, fetch: indexerFake(seen) });
    expect(r.code).toBe(0);
    expect(seen).toHaveLength(2);
    for (const s of seen) expect(s.init.tls).toEqual({ rejectUnauthorized: true });
  });

  test("live tls: an environment that turns verification off is refused before any request", async () => {
    const seen: Call[] = [];
    const r = await run([], { env: { ...liveEnv, NODE_TLS_REJECT_UNAUTHORIZED: "0" }, fetch: indexerFake(seen) });
    expect(r.code).toBe(2);
    expect(r.err).toContain("--ca-file");
    expect(seen).toHaveLength(0);
  });

  test("live redirects: every request refuses to follow a redirect", async () => {
    const seen: Call[] = [];
    await run([], { env: liveEnv, fetch: indexerFake(seen) });
    expect(seen.length).toBeGreaterThan(0);
    for (const s of seen) expect(s.init.redirect).toBe("error");
  });

  test("stderr scrub: a password is also scrubbed in its JSON-escaped spelling", async () => {
    const pw = 'pw"quote\\canary';
    const delta = join(dir, "escaped-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "h", port: 1, proto: `x ${pw} y`, status: "new" }] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { WAZUH_INDEXER_PASS: pw });
    expect(r.code).toBe(1);
    expect(r.err).toContain("failed validation");
    expect(r.err).not.toContain(pw);
    expect(r.err).not.toContain(JSON.stringify(pw).slice(1, -1));
  });

  test("unknown flag: its text, which may hold the env password, never reaches stderr", async () => {
    const pw = "Zq7pass-canary-9";
    const flag = `--zz-${pw}`;
    const r = await run([flag, "value"], { env: { WAZUH_INDEXER_PASS: pw } });
    expect(r.code).toBe(2);
    expect(r.err).toContain("unknown flag");
    expect(r.err).not.toContain(pw);
    expect(r.err).not.toContain("--zz-");
  });

  test("short password: a password under 8 characters warns on stderr without printing it", async () => {
    const r = await run([], { env: { ...liveEnv, WAZUH_INDEXER_PASS: "Zq7#k" }, fetch: indexerFake([]) });
    expect(r.err).toContain("shorter than 8 characters");
    expect(r.err).not.toContain("Zq7#k");
    const long = await run([], { env: liveEnv, fetch: indexerFake([]) });
    expect(long.err).not.toContain("shorter than 8 characters");
  });

  test("replay skipped note: records whose timestamp cannot be parsed are counted", async () => {
    const file = join(dir, "bad-time.jsonl");
    const good = structuredClone(sampleHits[0]);
    const bad = structuredClone(sampleHits[1]);
    bad._source["@timestamp"] = "2026-08-04T25:99:00Z";
    writeFileSync(file, `${JSON.stringify(good)}\n${JSON.stringify(bad)}\n`);
    const r = await run(["--replay", file, "--stdout"]);
    expect(r.code).toBe(0);
    expect(r.err).toMatch(/skipped 1 record\(s\) whose timestamp cannot be parsed/);
  });
});

// *--- Redaction Parity With The Lab ---*

/** Replays one sample record whose description is `desc`, under --redact. */
async function redactOne(desc: string, extra: string[] = [], data?: object, deps?: Partial<Deps>): Promise<{ r: Ran; out: string; desc: string | null }> {
  const file = join(dir, `one-${Math.random().toString(36).slice(2)}.jsonl`);
  const out = join(dir, `${Math.random().toString(36).slice(2)}.out.json`);
  const hit = structuredClone(sampleHits[0]);
  hit._source.rule.description = desc;
  if (data !== undefined) hit._source.data = data;
  writeFileSync(file, `${JSON.stringify(hit)}\n`);
  const r = await run(["--replay", file, "--redact", "--out", out, ...extra], deps);
  return { r, out, desc: existsSync(out) ? JSON.parse(readFileSync(out, "utf8")).detections[0].description : null };
}

/** The ip6.arpa nibble name of a 128-bit value. */
const nibbleName = (v: bigint) => `${[...v.toString(16).padStart(32, "0")].reverse().join(".")}.ip6.arpa`;
const DOC6 = 0x20010db8n << 96n;

describe("redaction parity with the lab", () => {
  test("ip6.arpa: fe80::/10 and fc00::/7 nibble names take the nibble name of their alias", async () => {
    const fe80 = (0xfe80n << 112n) | 1n;
    const fd = (0xfd12n << 112n) | 0x5n;
    const { r, desc } = await redactOne(`link fe80::1 ptr ${nibbleName(fe80)} and ${nibbleName(fd)}`);
    expect(r.code).toBe(0);
    expect(desc).toBe(`link 2001:db8::1 ptr ${nibbleName(DOC6 + 1n)} and ${nibbleName(DOC6 + 2n)}`);
  });

  test("mapped and NAT64: a private embedded IPv4 takes its alias in hex, the prefix kept", async () => {
    // a01:203 is 10.1.2.3; c0a8:105 is 192.168.1.5.
    const { r, desc } = await redactOne("hosts 10.1.2.3, ::ffff:a01:203, 64:ff9b::c0a8:105 and ::ffff:808:808");
    expect(r.code).toBe(0);
    expect(desc).toBe("hosts 192.0.2.1, ::ffff:c000:201, 64:ff9b::c000:202 and ::ffff:808:808");
  });

  test("in-addr.arpa: a public reverse name is untouched, even when it starts like a private address", async () => {
    // 10.0.0.1.in-addr.arpa is the PTR name of the public 1.0.0.10.
    const { r, desc } = await redactOne("ptr 10.0.0.1.in-addr.arpa answered");
    expect(r.code).toBe(0);
    expect(desc).toBe("ptr 10.0.0.1.in-addr.arpa answered");
  });

  test("in-addr.arpa: plain and reverse names are numbered in the order they appear", async () => {
    const { r, desc } = await redactOne("10.9.9.9 asked for 5.1.168.192.in-addr.arpa");
    expect(r.code).toBe(0);
    expect(desc).toBe("192.0.2.1 asked for 2.2.0.192.in-addr.arpa");
  });

  test("reserved aliases: a documentation reverse name or mapped alias already present keeps its number", async () => {
    const { r, desc } = await redactOne("seen 1.2.0.192.in-addr.arpa and ::ffff:c000:202, then 10.9.9.9");
    expect(r.code).toBe(0);
    expect(desc).toBe("seen 1.2.0.192.in-addr.arpa and ::ffff:c000:202, then 192.0.2.3");
  });

  test("base64: a run that decodes to a private address or an unmapped SID refuses the run", async () => {
    const blobs = [
      Buffer.from("net use \\\\10.1.2.3\\share", "utf8").toString("base64"),
      Buffer.from("Invoke-Thing -Target 192.168.4.20", "utf16le").toString("base64"),
      Buffer.from("owner S-1-5-21-1111111111-2222222222-3333333333-500", "utf8").toString("base64"),
    ];
    for (const blob of blobs) {
      const { r, out } = await redactOne(`ran -enc ${blob} on host`);
      expect(r.code).toBe(1);
      expect(r.err).toContain("detections[0].description");
      expect(r.err).not.toContain(blob);
      expect(existsSync(out)).toBe(false);
    }
    const harmless = Buffer.from("hello from the lab, nothing private here", "utf8").toString("base64");
    const ok = await redactOne(`ran -enc ${harmless} on host`);
    expect(ok.r.code).toBe(0);
    expect(ok.desc).toContain(harmless);
  });
});

// *--- Redaction Depth ---*

/** Percent-escapes every byte, including ASCII that encodeURIComponent would leave alone. */
const percentBytes = (bytes: Uint8Array): string => Array.from(bytes, (byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");
const percent = (s: string): string => percentBytes(Buffer.from(s));
const base64 = (s: string): string => Buffer.from(s).toString("base64");
const wrapMime = (s: string): string => (s.match(/.{1,76}/g) ?? []).join("\r\n");
// Separate and joined runs reach nested base64 at several offsets.
const AMPLIFIED_BASE64 = `${"V".repeat(2_047)} ${"V".repeat(2_048)}`;

/** Applies base64 repeatedly to build fixtures at a specific encoding depth. */
function base64Layers(s: string, layers: number): string {
  for (let i = 0; i < layers; i++) s = base64(s);
  return s;
}

/** Builds script-like prose across the sizes used in the MIME and command probe. */
function commandProse(size: number, seed: number): string {
  const words = ["Invoke-Expression", "DownloadString", "System.Net.WebClient", "Start-Process", "ExecutionPolicy", "Bypass", "WindowStyle", "Hidden", "New-Object", "FromBase64String", "the", "and", "for", "http://files.example.org/update/installer.ps1", "Get-ChildItem", "Administrator"];
  let s = "";
  while (s.length < size) s += `${words[(seed + s.length) % words.length]} `;
  return s;
}

/** Wraps a payload in the UTF-16LE command format recorded for PowerShell -enc. */
function nestedCommand(payload: Uint8Array): string {
  const command = `[Convert]::FromBase64String('${Buffer.from(payload).toString("base64")}')`;
  return `powershell.exe -enc ${Buffer.from(command, "utf16le").toString("base64")}`;
}
const bigEndian = (s: string): Buffer => Buffer.from(s, "utf16le").swap16();
const PROCESS_GUID = "{789abcde-0001-6650-1c00-000000001d00}";
const PARENT_GUID = "{fedcba98-0002-6650-0a00-000000001a00}";
const GUID_DATA = {
  win: {
    system: { channel: "Microsoft-Windows-Sysmon/Operational", eventID: "1" },
    eventdata: { image: "C:\\Windows\\System32\\cmd.exe", processGuid: PROCESS_GUID, parentProcessGuid: PARENT_GUID },
  },
};

describe("redaction depth", () => {
  const sid = "S-1-5-21-1111111111-2222222222-3333333333-500";
  const v4 = "10.0.0.1";
  const v6 = "fd00::";
  const cases = [
    ["percent-encoded IPv4", v4, percent(v4)],
    ["percent-encoded SID", sid, percent(sid)],
    ["12-character base64 IPv4", v4, base64(v4)],
    ["8-character base64 IPv6", v6, base64(v6)],
    ["base64 split by spaces, tabs and newlines", v4, base64(`peer ${v4}`).replace(/(.{5})(.{4})/, "$1 \t$2\r\n")],
    ["76-column base64 block", v4, wrapMime(base64(`${"x".repeat(54)} ${v4} ${"x".repeat(60)}`))],
    ["UTF-16BE at the first byte", v4, bigEndian(`peer ${v4}`).toString("base64")],
    ["UTF-16BE at the second byte", v6, Buffer.concat([Buffer.of(1), bigEndian(`peer ${v6}`)]).toString("base64")],
    ["base64 of base64", v4, base64(base64(v4))],
    ["percent of base64 of percent", v6, percent(base64(percent(v6)))],
    ["base64 of percent of wrapped base64", sid, base64(percent((base64(sid).match(/.{1,17}/g) ?? []).join("\n")))],
    ["percent-encoded UTF-16LE", v4, percentBytes(Buffer.from(`peer ${v4}`, "utf16le"))],
    ["percent-encoded UTF-16BE at the second byte", v6, percentBytes(Buffer.concat([Buffer.of(1), bigEndian(`peer ${v6}`)]))],
    ["UTF-16LE with only its zero bytes percent-encoded", v4, Array.from(v4, (c) => `${c}%00`).join("")],
    ["percent-encoded UTF-16LE inside base64", sid, base64(percentBytes(Buffer.from(sid, "utf16le")))],
  ];
  test.each(cases)("redact depth: refuses %s", async (_name, value, encoded) => {
    const { r, out } = await redactOne(`payload: ${encoded}`);
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.out).toBe("");
    expect(r.err).toContain("detections[0].description");
    expect(r.err).not.toContain(value);
    expect(r.err).not.toContain(encoded);
  });

  // A base64 run can begin exactly where a percent-decoded span ends. In the raw text the escape's
  // digits glue to the run; only the decoded view shows it clean, so that view must read it.
  test.each([
    ["a double-encoded character", (run: string) => `user%2540${run}`],
    ["a double-encoded NUL", (run: string) => `x%2500${run}`],
    ["double-encoded brackets on both sides", (run: string) => `x%255B${run}%255D`],
    ["an escape, then a word glued to the run", (run: string) => `a%20xxx${run}%20b`],
  ])("redact depth: refuses base64 that starts where %s ends", async (_name, wrap) => {
    for (const [value, run] of [[v4, base64(v4)], [v4, base64(`${v4} logged on to the server`)], [sid, base64(sid)]]) {
      const { r, out } = await redactOne(wrap(run));
      expect([run, r.code]).toEqual([run, 1]);
      expect(existsSync(out)).toBe(false);
      expect(r.err).toContain("detections[0].description");
      expect(r.err).not.toContain(value);
    }
  });

  test.each([
    ["process GUID in percent-encoding", PROCESS_GUID, percent(PROCESS_GUID)],
    ["parent GUID in nested wrapped UTF-16BE base64", PARENT_GUID, (base64(bigEndian(PARENT_GUID).toString("base64")).match(/.{1,29}/g) ?? []).join(" \n")],
  ])("redact encoded guid: refuses %s", async (_name, guid, encoded) => {
    const { r, out } = await redactOne(`copied: ${encoded}`, [], GUID_DATA);
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.out).toBe("");
    expect(r.err).toContain("detections[0].description");
    expect(r.err).not.toContain(guid.slice(1, 9));
    expect(r.err).not.toContain(encoded);
  });

  test("redact guid shape: zeroes whole learned tokens and refuses encoded copies", async () => {
    const filename = "789abcde-corp01.log";
    const cases = [
      [PROCESS_GUID, "{00000000-0001-6650-1c00-000000001d00}"],
      ["{789abcde-00", "{00000000-00"],
      ["789abcde-", "00000000-"],
      [filename, "00000000-corp01.log"],
      ["id 789abcde end", "id 00000000 end"],
      ["id FEDCBA98 end", "id 00000000 end"],
      ["0123abcd-corp01.log", "0123abcd-corp01.log"],
      ["x789abcde", "x789abcde"],
      ["789abcde1", "789abcde1"],
    ];
    for (const [input, expected] of cases) {
      const { desc } = await redactOne(input, [], GUID_DATA);
      expect(desc).toBe(expected);
    }
    for (const input of [filename, "789abcde"]) {
      const encoded = base64(input);
      const { r, out } = await redactOne(encoded, [], GUID_DATA);
      expect(r.code).toBe(1);
      expect(existsSync(out)).toBe(false);
      expect(r.out).toBe("");
      expect(r.err).toContain("detections[0].description: a Sysmon GUID first field inside encoded text");
      expect(r.err).not.toContain("789abcde");
      expect(r.err).not.toContain(encoded);
    }
  });

  test("redact dotted tail: leaves global IPv6 and still aliases mapped and NAT64 tails", async () => {
    const global = "2001:db8:ffff:fd00:0:0:10.1.2.3";
    const { r, desc } = await redactOne(`[${global}] ::ffff:10.1.2.3 64:ff9b::10.1.2.3 ::ffff:a01:203 64:ff9b::a01:203 (${base64(global)})`);
    expect(r.code).toBe(0);
    expect(desc).toBe(`[${global}] ::ffff:192.0.2.1 64:ff9b::192.0.2.1 ::ffff:c000:201 64:ff9b::c000:201 (${base64(global)})`);
  });

  // Text after a label that reads as a global address can as well be numbers before a private
  // address, so only a whole run of hex and colons is kept as one.
  test("redact label: a global IPv6 address glued after a label is not read as one", async () => {
    const full = "2001:0db8:1111:2222:3333:4444:192.168.100.100";
    const { r, desc } = await redactOne("addr:2606:4700::10.1.2.3 src:2001:db8::10.1.2.3 peer was 2606:4700::10.1.2.3");
    expect(r.code).toBe(0);
    expect(desc).toBe("addr:2606:4700::192.0.2.1 src:2001:db8::192.0.2.1 peer was 2606:4700::10.1.2.3");
    expect((await redactOne("dc:2001:db8:1:2:3:4:10.2.3.4")).desc).toBe("dc:2001:db8:1:2:3:4:192.0.2.1");
    expect((await redactOne(`deadbeefcafe:${full}`)).desc).toBe("deadbeefcafe:2001:0db8:1111:2222:3333:4444:192.0.2.1");
    expect((await redactOne("abcd:2001:db8::10.1.2.3")).desc).toBe("abcd:2001:db8::192.0.2.1");
    for (const refused of ["addr:2001:db8:fd00::10.1.2.3", "addr:2a00:fd00::1 ok", `payload: (${base64("addr:2606:4700::10.1.2.3")});`, `(${base64(`deadbeefcafe:${full}`)})`]) {
      const { r: stopped, desc: written } = await redactOne(refused);
      expect(stopped.code).toBe(1);
      expect(written).toBeNull();
    }
    // A word glued with no colon leaves a whole run, which keeps the reading it had.
    const glued = "z2001:db8::10.1.2.3 x2001:4000::10.1.2.3";
    expect((await redactOne(glued)).desc).toBe(glued);
  });

  test.each([
    "tcp:3389:fd12:3456::7",
    "rdp:3389:fd12:3456::7 connected",
    "51514:3389:fd12:3456::7",
    "eth0:2222:fe80::1",
    "port:2049:fd00::5",
    "[tcp:3389:fd12:3456::7]:443",
    "tcp:3389:64:ff9b::a01:203",
    "conn tcp:2222:3389:fd12:3456::7 refused",
    "ts:2026:12:31:fe80::1 up",
    "tcp:3389:22:64:ff9b::a01:203",
    "tcp:3389:64:ff9b:1::a01:203",
    "tcp:3389::ffff:0:a00:5",
  ])("redact label: numbers and a private address after a label are not one global address (%s)", async (text) => {
    for (const desc of [text, `(${base64(text)})`, [...text].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("")]) {
      const { r, desc: written } = await redactOne(desc);
      expect(r.code).toBe(1);
      expect(written).toBeNull();
    }
  });

  test.each([
    ["tcp:3389:64:ff9b::10.1.2.3", "tcp:3389:64:ff9b::192.0.2.1"],
    ["tcp:3389::ffff:10.0.0.5", "tcp:3389::ffff:192.0.2.1"],
    ["tcp:3389:22::ffff:10.0.0.5", "tcp:3389:22::ffff:192.0.2.1"],
    ["tcp:3389:64:ff9b:1::10.1.2.3", "tcp:3389:64:ff9b:1::192.0.2.1"],
    ["tcp:3389::ffff:0:10.0.0.5", "tcp:3389::ffff:0:192.0.2.1"],
    ["nfs:2049::192.168.10.20 mounted", "nfs:2049::192.0.2.1 mounted"],
  ])("redact label: numbers before a private dotted address after a label leave it rewritten (%s)", async (text, expected) => {
    expect((await redactOne(text)).desc).toBe(expected);
    const encoded = await redactOne(`(${base64(text)})`);
    expect(encoded.r.code).toBe(1);
    expect(encoded.desc).toBeNull();
  });

  test("redact label: a whole global address is kept at its longest and not past a further dotted part", async () => {
    // 45 characters, the longest text of an IPv6 address with a dotted tail.
    const longest = "x 2001:0db8:0000:0000:0000:ffff:192.168.100.100 y";
    expect((await redactOne(longest)).desc).toBe(longest);
    // A dotted part that runs on is no tail of an address, so nothing vouches for it.
    const runOn = await redactOne("2001:64:face:0:0db8:db8:10.1.2.3.443..5");
    expect(runOn.r.code).toBe(1);
    expect(runOn.desc).toBeNull();
    // A whole global address that holds a mapped-looking part is not rewritten from inside.
    const whole = "64.2001:64:ff9b::a01:203";
    expect((await redactOne(whole)).desc).toBe(whole);
  });

  test("redact label: a mapped address in hex after a glued label is rewritten and the label kept", async () => {
    const { r, desc } = await redactOne("via:64:ff9b::ac1f:101: refused, src:::ffff:a01:203: refused");
    expect(r.code).toBe(0);
    expect(desc).toMatch(/^via:64:ff9b::c000:2[0-9a-f]{2}: refused, src:::ffff:c000:2[0-9a-f]{2}: refused$/);
  });

  test("redact label: a first group that is a private prefix is not dropped as a label", async () => {
    const { r, desc } = await redactOne("fd00:2001:db8:1:2:3:4:10.2.3.4: refused");
    expect(r.code).toBe(0);
    expect(desc).toBe("fd00:2001:db8:1:2:3:4:192.0.2.1: refused");
  });

  test("redact label: a private group in a glued label is not taken for a group of the address", async () => {
    for (const text of ["datafd00:2001:db8::1", "afd12:2001:db8::1 ok"]) {
      const { r } = await redactOne(text);
      expect(r.code).toBe(1);
      expect(r.err).toContain("a private IPv6 address run into the text before it");
    }
  });

  test("redact label: a private address after a glued label is still rewritten", async () => {
    const { r, desc } = await redactOne("addr:10.1.2.3 peer:::ffff:10.1.2.3 n:1:2::10.1.2.5");
    expect(r.code).toBe(0);
    expect(desc).toBe("addr:192.0.2.1 peer:::ffff:192.0.2.1 n:1:2::192.0.2.2");
    // A private IPv6 address glued to a label is not rewritten; the final check refuses it.
    for (const glued of ["src:fd12::10.1.2.4", "x:fe80::1", `payload: (${base64("addr:fd12::10.1.2.4")});`, `payload: (${base64("addr:10.1.2.3")});`]) {
      const { r: refused, out } = await redactOne(glued);
      expect(refused.code).toBe(1);
      expect(existsSync(out)).toBe(false);
    }
  });

  test("redact mapped: rewrites a hex mapped or NAT64 address that a colon follows", async () => {
    const { r, desc } = await redactOne("src ::ffff:a01:203: refused, via 64:ff9b::c0a8:105: and ::ffff:a01:203:");
    expect(r.code).toBe(0);
    expect(desc).toBe("src ::ffff:c000:201: refused, via 64:ff9b::c000:202: and ::ffff:c000:201:");
    // The ::ffff:0: form is not rewritten; the final check refuses it with or without the colon.
    for (const translated of ["src ::ffff:0:a01:203 refused", "src ::ffff:0:a01:203: refused"]) {
      const kept = await redactOne(translated);
      expect(kept.r.code).toBe(1);
      expect(kept.r.err).toContain("a private IPv4 address in an IPv4-mapped or NAT64 address; nothing written");
    }
    // The longer address that a hex digit after the colon makes is global, so it keeps its text.
    const longer = await redactOne("src ::ffff:a01:203:5 refused");
    expect(longer.r.code).toBe(0);
    expect(longer.desc).toBe("src ::ffff:a01:203:5 refused");
  });

  test("redact mapped: reads a closing double colon as a last group of zero", async () => {
    const { r, desc } = await redactOne("src 0:0:0:0:0:ffff:a01:: via 64:ff9b:0:0:0:0:c0a8:: and 2001:db8:0:0:0:ffff:a01::");
    expect(r.code).toBe(0);
    expect(desc).toBe("src ::ffff:c000:201 via 64:ff9b::c000:202 and 2001:db8:0:0:0:ffff:a01::");
    for (const address of ["0:0:0:0:0:ffff:a01::", "64:ff9b:0:0:0:0:a01::"]) {
      for (const text of [`payload: ${base64(`src ${address}`)};`, `policy ${(base64(address).match(/.{1,5}/g) ?? []).join("\n")}`]) {
        const refused = await redactOne(text);
        expect(refused.r.code).toBe(1);
        expect(refused.r.err).toContain("in an IPv4-mapped or NAT64 address inside encoded text; nothing written");
        expect(existsSync(refused.out)).toBe(false);
      }
    }
  });

  test.each(["::ffff:a01:203: refused", "64:ff9b::a01:203: refused"])("redact mapped: refuses base64 of %s", async (text) => {
    const { r, out } = await redactOne(`payload: ${base64(`src ${text}`)};`);
    expect(r.code).toBe(1);
    expect(r.err).toContain("a private IPv4 address in an IPv4-mapped or NAT64 address inside encoded text; nothing written");
    expect(existsSync(out)).toBe(false);
  });

  test("redact order: assigns IPv4 and IPv6 aliases by first sight across forms", async () => {
    const fd = (0xfd12n << 112n) | 5n;
    const { r, desc } = await redactOne(`::ffff:a01:203 64:ff9b::c0a8:105 10.9.9.9 8.7.6.10.in-addr.arpa ${nibbleName(fd)} fe80::1 fd12::5 10.1.2.3`);
    expect(r.code).toBe(0);
    expect(desc).toBe(`::ffff:c000:201 64:ff9b::c000:202 192.0.2.3 4.2.0.192.in-addr.arpa ${nibbleName(DOC6 + 1n)} 2001:db8::2 2001:db8::1 192.0.2.1`);
  });

  test.each([
    ["four base64 layers", base64Layers(v4, 4)],
    ["percent of base64 of percent of base64", percent(base64(percent(base64(v4))))],
    ["base64 of percent of base64 of percent", base64(percent(base64(percent(v4))))],
  ])("redact bounds: refuses a private value under %s", async (_name, encoded) => {
    const { r, out } = await redactOne(encoded);
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.out).toBe("");
    expect(r.err).toContain("detections[0].description: a private IPv4 address inside encoded text");
    expect(r.err).not.toContain(v4);
    expect(r.err).not.toContain(encoded);
  });

  test("redact bounds: refuses an oversized base64 run at its field path", async () => {
    const encoded = "ICAg".repeat(2 ** 19 + 1);
    const { r, out } = await redactOne(encoded);
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.err).toContain("detections[0].description: a base64 run exceeds the size limit");
  });

  test.each([
    ["three base64 layers over Expression", base64Layers("run the Expression now", 3)],
    ["three base64 layers over a URL with %20", base64Layers("get a.example/my%20doc.txt", 3)],
    ["four base64 layers over plain text", base64Layers("hello world", 4)],
    ["five base64 layers over plain text", base64Layers("hello world", 5)],
  ])("redact bounds: keeps %s", async (_name, encoded) => {
    const { r, desc } = await redactOne(encoded);
    expect(r.code).toBe(0);
    expect(desc).toBe(encoded);
  });

  test("redact bounds: keeps MIME-wrapped base64 of base64 prose across the probe sizes", () => {
    const detections = Array.from({ length: 120 }, (_, i) => ({ description: wrapMime(base64(wrapMime(base64(commandProse(300 + i * 30, i))))) }));
    expect(redactIntake({ detections }, [])).toEqual({ detections });
  });

  const command = (s: string): string => `powershell.exe -enc ${Buffer.from(s, "utf16le").toString("base64")}`;
  test.each([
    ["an encoded command holding wrapped inner base64 text", command(`$b = @'\n${wrapMime(base64(commandProse(1_100, 20)))}\n'@; Write-Output ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))`)],
    ["a percent-encoded command holding inner base64 text", encodeURIComponent(command(`Write-Output '${base64(commandProse(3_600, 10))}'`))],
  ])("redact bounds: keeps %s", async (_name, encoded) => {
    const { r, desc } = await redactOne(encoded);
    expect(r.code).toBe(0);
    expect(desc).toBe(encoded);
  });

  const script = 'Get-Process | Select-Object -First 5\nWrite-Output "https://inventory.example.com/status"\n'.repeat(3);
  const gzip = Bun.gzipSync(Uint8Array.from({ length: 256 }, (_, i) => i));
  const payloads: [string, (tail: string) => Uint8Array][] = [
    // A binary payload can carry a readable tail alongside the compressed bytes.
    ["gzip bytes", (tail) => Buffer.concat([gzip, Buffer.from(tail)])],
    ["UTF-8 script", (tail) => Buffer.from(script + tail, "utf8")],
    ["UTF-16LE script", (tail) => Buffer.from(script + tail, "utf16le")],
  ];
  test.each(payloads)("redact bounds: keeps a nested command with %s", async (_kind, payload) => {
    const encoded = nestedCommand(payload(""));
    const { r, desc } = await redactOne(encoded);
    expect(r.code).toBe(0);
    expect(desc === encoded).toBe(true);
  });

  test.each(payloads)("redact bounds: refuses a nested private value alongside %s", async (_kind, payload) => {
    for (const [secret, why] of [[v4, "a private IPv4 address"], [sid, "an account SID"]]) {
      const encoded = nestedCommand(payload(` ${secret}`));
      const { r, out } = await redactOne(encoded);
      expect(r.code).toBe(1);
      expect(r.err).toContain(`detections[0].description: ${why} inside encoded text`);
      expect(r.err).not.toContain(secret);
      expect(r.err).not.toContain(encoded);
      expect(r.out).toBe("");
      expect(existsSync(out)).toBe(false);
    }
  });

  test("redact bounds: amplified work passes by default and refuses under a lowered ceiling", async () => {
    const ok = await redactOne(AMPLIFIED_BASE64);
    expect(ok.r.code).toBe(0);
    expect(ok.desc).toBe(AMPLIFIED_BASE64);
    const { r, out } = await redactOne(AMPLIFIED_BASE64, [], undefined, { decodeWorkLimit: 25_000 });
    expect(r.code).toBe(1);
    expect(r.err).toContain("detections[0].description: encoded text exceeds the decoding work limit");
    expect(r.err).not.toContain(AMPLIFIED_BASE64);
    expect(r.out).toBe("");
    expect(existsSync(out)).toBe(false);
  });

  test("redact bounds: keeps at least 4 MB of ordinary Sysmon process-create text", () => {
    const line = [
      String.raw`Sysmon process create: Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe;`,
      String.raw`CommandLine: powershell.exe -NoProfile -File C:\ProgramData\Inventory\CollectProcessMetadata.ps1;`,
      String.raw`ParentImage: C:\Automation\ScheduledTasks\InventoryService.exe; User: LAB\operator;`,
      "Hashes: SHA1=d3486ae9136e7856bc42212385ea797094475802,MD5=efe260e4abc57a0551b9519fc5326ebc,",
      "SHA256=2c33cce9fe7e36a5a288c591f5cb0e562f99f83166c3cb63056df00d3bb2ac77,IMPHASH=db958301942cc9000a16752b73cefc01",
    ].join(" ");
    const detections = Array.from({ length: 8_500 }, (_, i) => ({ description: `${line}; ProcessId: ${1000 + i}` }));
    expect(detections.reduce((size, d) => size + Buffer.byteLength(d.description), 0)).toBeGreaterThanOrEqual(4_000_000);

    const start = performance.now();
    const out = redactIntake({ detections }, []).detections as typeof detections;
    const elapsed = performance.now() - start;
    expect(out).toHaveLength(detections.length);
    expect(out.every((d, i) => d.description === detections[i].description)).toBe(true);
    // The fixture took about 2.3 seconds locally. Allow headroom for slower CI jobs.
    expect(elapsed).toBeLessThan(4_500);
  });

  test("redact bounds: keeps ordinary text and a 1 MiB base64 run", async () => {
    const prose = "The collector recorded authentication failures before the administrator restarted the service.";
    const hash = "0123456789abcdef".repeat(8);
    const command = 'powershell.exe -NoProfile -Command Get-ChildItem "C:\\Windows\\System32\\config" | Select-Object -First 5';
    const desc = `${prose} ${hash} ${command} ${"ICAg".repeat(2 ** 18)}`;
    const start = performance.now();
    const ok = await redactOne(desc);
    const elapsed = performance.now() - start;
    expect(ok.r.code).toBe(0);
    expect(ok.desc === desc).toBe(true);
    // Allow headroom for the replay and output checks on slower machines.
    expect(elapsed).toBeLessThan(2_000);
    const inBounds = percent(base64(percent(prose)));
    const threeLayers = await redactOne(inBounds);
    expect(threeLayers.r.code).toBe(0);
    expect(threeLayers.desc).toBe(inBounds);
  });

  // Joining the parts of a split payload drops the whitespace, so a neighbouring word's decoded
  // bytes stand directly beside the value and can read as part of it.
  const wrap = (encoded: string, width: number, gap = "\n"): string => (encoded.match(new RegExp(`.{1,${width}}`, "g")) ?? []).join(gap);
  const unpadded = (bytes: string | Uint8Array): string => Buffer.from(bytes).toString("base64").replace(/=+$/, "");
  /** A private ip6.arpa name as UTF-16LE bytes, the last `count` of them percent-encoded. */
  const tailEncoded = (count: number): string => {
    const bytes = Buffer.from(nibbleName((0xfd12n << 112n) | 5n), "utf16le");
    return bytes.subarray(0, bytes.length - count).toString("latin1") + percentBytes(bytes.subarray(bytes.length - count));
  };
  /** The refusal for one description beside a learned Sysmon GUID, or null when it is written unchanged. */
  const refusal = (description: string): string | null => {
    let out: Record<string, unknown>;
    try {
      out = redactIntake({ detections: [{ description, sysmon: { process: { process_guid: PROCESS_GUID } } }] }, []);
    } catch (err) {
      return err instanceof Error ? err.message : String(err);
    }
    expect((out.detections as { description: string }[])[0].description === description).toBe(true);
    return null;
  };
  const IPV4 = /private IPv4 address.* inside encoded text; nothing written$/;
  const IPV6 = /private IPv6 address.* inside encoded text; nothing written$/;
  const SID_KIND = /an account SID inside encoded text; nothing written$/;
  const GUID_KIND = /a Sysmon GUID first field inside encoded text; nothing written$/;
  const PRIVATE_VALUES: [RegExp, string][] = [
    [IPV4, "10.0.0.1"],
    [IPV4, "10.10.10.120"],
    [IPV4, "192.168.100.100"],
    [IPV4, "172.16.5.4"],
    [IPV4, "100.64.0.9"],
    [IPV4, "169.254.1.1"],
    [IPV4, "120.10.10.10.in-addr.arpa"],
    [IPV4, "::ffff:10.1.2.100"],
    [IPV4, "::ffff:a01:203"],
    [IPV4, "64:ff9b::a01:2034"],
    [IPV6, nibbleName((0xfd12n << 112n) | 5n)],
    [IPV6, "fd00::"],
    [IPV6, "fe80::1:2345"],
    [SID_KIND, sid],
    [GUID_KIND, "789abcde"],
  ];
  const BESIDE: ((payload: string) => string)[] = [
    (payload) => `policy ${payload}`,
    (payload) => `tool ${payload}`,
    (payload) => `blocked by firewall policy ${payload}`,
    (payload) => `and daisy ${payload}`,
    (payload) => `${payload} Network connection`,
    (payload) => `${payload} Access denied`,
    (payload) => `data window ${payload} Message from host`,
    (payload) => `port 1 ${payload} 99 event`,
  ];

  test("redact junction: refuses every split of a private value beside words", () => {
    const wrong: string[] = [];
    let tried = 0;
    for (const [kind, value] of PRIVATE_VALUES) {
      for (const encoded of [base64(value), unpadded(value), unpadded(` ${value}`), unpadded(`at ${value} `)]) {
        const payloads = Array.from({ length: encoded.length - 1 }, (_, at) => `${encoded.slice(0, at + 1)}\n${encoded.slice(at + 1)}`);
        for (let width = 3; width <= 9; width++) payloads.push(wrap(encoded, width, width % 2 ? "\r\n" : " \t"));
        for (const payload of payloads) {
          for (const beside of BESIDE) {
            const desc = beside(payload);
            const why = refusal(desc);
            tried++;
            if (why === null || !kind.test(why) || why.includes(value)) wrong.push(`${JSON.stringify(desc)} -> ${why}`);
          }
        }
      }
    }
    expect(tried).toBeGreaterThan(15_000);
    expect(wrong).toEqual([]);
  });

  // Each form was written unchanged by an earlier reading that tried to tell a value from the text beside it.
  const md5 = "efe260e4abc57a0551b9519fc5326ebc";
  test.each<[string, RegExp, string]>([
    ["a word that decodes to a digit before the value", IPV4, "and daisy MTAuM\nC4wLjE="],
    ["a longer number run into the value", IPV4, "and daisy MTAuM\nTAuMT\nAuMTI\nw Network connection"],
    ["encoded text that ends in a digit", IPV4, "cG9ydCAx MTAuM\nC4wLjE"],
    ["encoded text that ends in a digit and a dot", IPV4, "fn5zdGVwIDEu MTAuM\nC4wLjE"],
    ["a numbered item before a 172.16 address", IPV4, "fn5pdGVtIDMu MTcyL\njE2LjUuNA"],
    ["a global IPv6 prefix before the value", IPV4, "fm5ldCAyMDAxOmRiODo6 MTAuM\nC4wLjE"],
    ["a payload cut one character into a group", IPV4, "MTAuMTAu\nMTAuMTIwO Access denied"],
    ["a cut payload split off a multiple of four", IPV4, "MTAuMT\nAuMTAuMTIwO Access denied"],
    ["a cut 172.17 address on three lines", IPV4, "YWJj\r\nMTcyLjE3LjE1Ni4\r\n3O\nDewey"],
    ["a reverse-lookup suffix after the value", IPV4, `${wrap(unpadded(" 10.0.0.1"), 5)} ${base64(".in-addr.arpa")}`],
    ["digits that make the reverse name invalid", IPV4, "IDEw\nLjAu\nMC45 OTkuaW4tYWRkci5hcnBh"],
    ["a digest before a learned GUID field", GUID_KIND, `${unpadded(md5.slice(0, 30))} ${wrap(base64("789abcde"), 5)}`],
    ["UTF-16LE under percent-encoding after a word", IPV4, `ARCADIA ${wrap(base64(percentBytes(Buffer.from("10.0.0.1", "utf16le"))), 6)}`],
    ["UTF-16BE under percent-encoding before a word", IPV4, `${wrap(base64(percentBytes(bigEndian("10.10.10.120"))), 9)} ADIABATIC`],
    ["the same run seen unsplit earlier in the text", IPV4, "policyMTAuMC4wLjE=!policy MTAuMC\n4wLjE="],
    ["the same split run twice", IPV4, "policyMTAuMC\n4wLjE . policy MTAuMC\n4wLjE"],
  ])("redact junction: refuses %s", (_name, kind, desc) => {
    expect(refusal(desc)).toMatch(kind);
  });

  // A neighbour can decode to bytes that end in "%", which turns the value's first characters into an escape.
  test.each<[string, RegExp, string]>([
    ["an IPv4 address with an encoded dot", IPV4, `tool ${wrap(base64("10%2e0.0.1"), 6)}`],
    ["an IPv6 prefix with encoded colons", IPV6, `tool ${wrap(base64("fd00%3a%3a"), 6)}`],
    ["a value whose first character joins the neighbour's escape", IPV4, `${base64("~%a")} ${wrap(base64("10%2e0.0.1"), 6)}`],
    ["UTF-16 with only its zero bytes encoded", IPV4, `${base64("~%a")} ${wrap(base64(Array.from("10.0.0.1", (c) => `${c}%00`).join("")), 7)}`],
    ["base64 with an encoded pad", IPV6, `tool ${wrap(base64(`${base64("kfd00::1").replaceAll("=", "%3D")}`), 6)}`],
    ["a UTF-16 nibble name with its zero bytes encoded", IPV6, `${base64("~%a")} ${wrap(base64(Array.from(nibbleName((0xfd12n << 112n) | 5n), (c) => `${c}%00`).join("")), 60)}`],
    ["a nibble name with encoded dots", IPV6, `${base64("~%a")} ${wrap(base64(nibbleName((0xfd12n << 112n) | 5n).replaceAll(".", "%2e")), 60)}`],
    ["a learned GUID field with an encoded digit", GUID_KIND, `tool ${wrap(base64("78%39abcde-0001"), 6)}`],
    ["a neighbour that is itself base64", IPV4, `${base64("AAAAAl")} ${wrap(base64(base64("10%2e0.0.1")), 6)}`],
    ["a base64 neighbour before a payload wrapped at both layers", IPV4, `${base64("AAAAAl")} ${wrap(base64(wrap(base64("10%2e0.0.1"), 6)), 6)}`],
    ["a UTF-16 nibble name whose last 56 bytes are encoded, after UTF-16 text", IPV6, `${Buffer.from("xxxx%a", "utf16le").toString("base64")} ${wrap(base64(tailEncoded(56)), 23)}`],
    ["a UTF-16 nibble name whose last 55 bytes are encoded, one layer down", IPV6, `${base64(base64("1234567%a"))} ${wrap(base64(base64(tailEncoded(55))), 23)}`],
    ["a nibble name encoded after its first character", IPV6, `${base64("~%a")} ${wrap(base64(`5${percent(nibbleName((0xfd12n << 112n) | 5n).slice(1))}`), 60)}`],
    ["a value with digits glued after it", IPV4, `tool ${wrap(base64("10%2e0.0.1999"), 6)}`],
    ["a UTF-16 GUID field with every byte after its first encoded", GUID_KIND, `${base64("~%a")} ${wrap(base64(`7${percentBytes(Buffer.from("789abcde", "utf16le").subarray(1))}`), 6)}`],
    ["a NAT64 address in hex with encoded colons", IPV4, `tool ${wrap(base64("64%3aff9b%3a%3aa01%3a203"), 6)}`],
    ["a UTF-16 nibble name with every byte after its first encoded", IPV6, `${base64("~%a")} ${wrap(base64(`5${percentBytes(Buffer.from(nibbleName((0xfd12n << 112n) | 5n), "utf16le").subarray(1))}`), 6)}`],
    ["the same joined text with its gaps elsewhere", IPV4, "toolMTAlMm\nUwLjAuMQ== . tool MTAlMm\nUwLjAuMQ=="],
    ["a payload that starts one character into a group", IPV4, `taJ ${wrap(base64("a10%2e0.0.1").slice(1), 6)}`],
  ])("redact junction: refuses %s after a stray percent sign", (_name, kind, desc) => {
    expect(refusal(desc)).toMatch(kind);
  });

  test("redact junction: refuses a split credential whose first characters join a stray percent sign", async () => {
    const password = "c0ffee-canary-91";
    const hits = structuredClone(served);
    const encoded = `tool ${wrap(base64(password.replaceAll("-", "%2d")), 6)}`;
    hits[0]._source.rule.description = encoded;
    const out = join(dir, "straddled-credential.json");
    const r = await run(["--redact", "--out", out], { env: { ...liveEnv, WAZUH_INDEXER_PASS: password }, fetch: fakeOver(hits) });
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.out).toBe("");
    expect(r.err).toContain("the intake holds the indexer credentials");
    for (const value of [password, encoded]) expect(r.err).not.toContain(value);
  });

  test.each([
    ["a long password in UTF-8", (password: string) => `tool ${wrap(base64(`c0${percent(password.slice(2))}`), 6)}`],
    ["a long password after a percent sign and one hex digit", (password: string) => `${base64("~%a")} ${wrap(base64(password.replaceAll("q", "%71")), 6)}`],
    ["a long password in UTF-16", (password: string) => {
      const bytes = Buffer.from(password, "utf16le");
      return `${base64("~%a")} ${wrap(Buffer.concat([bytes.subarray(0, 1), Buffer.from(percentBytes(bytes.subarray(1)))]).toString("base64"), 6)}`;
    }],
  ])("redact junction: refuses %s whose first characters join a stray percent sign", async (_name, encode) => {
    const password = `c0${"q".repeat(140)}`;
    const hits = structuredClone(served);
    hits[0]._source.rule.description = encode(password);
    const out = join(dir, "long-credential.json");
    const r = await run(["--redact", "--out", out], { env: { ...liveEnv, WAZUH_INDEXER_PASS: password }, fetch: fakeOver(hits) });
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.err).toContain("the intake holds the indexer credentials");
  });

  test("redact junction: a long password does not make harmless escaped text cost more", async () => {
    // Every escape here ends in the password's first character, and none begins the password.
    const password = `a${"q".repeat(999)}`;
    const hits = structuredClone(served);
    const desc = `tool ${wrap(base64("%2a".repeat(5000)), 76)}`;
    hits[0]._source.rule.description = desc;
    const r = await run(["--redact", "--stdout"], { env: { ...liveEnv, WAZUH_INDEXER_PASS: password }, fetch: fakeOver(hits), decodeWorkLimit: 300 * desc.length });
    expect(r.code).toBe(0);
    expect(r.out).toContain(JSON.stringify(desc).slice(1, -1));
  });

  test("redact junction: the search for a credential after a percent sign is linear, charged and exact", async () => {
    const live = async (password: string, desc: string, decodeWorkLimit?: number) => {
      const hits = structuredClone(served);
      hits[0]._source.rule.description = desc;
      return run(["--redact", "--stdout"], { env: { ...liveEnv, WAZUH_INDEXER_PASS: password }, fetch: fakeOver(hits), decodeWorkLimit });
    };
    // Each escape is followed by text that repeats 6,000 characters of the password and then differs.
    const repeated = `tool ${wrap(base64("%61".repeat(10000)), 76)}`;
    const kept = await live(`61${"a".repeat(6000)}c`, repeated, 300 * repeated.length);
    expect(kept.code).toBe(0);
    expect(kept.out).toContain(JSON.stringify(repeated).slice(1, -1));
    // A password that can begin at an escape costs the search, and one that cannot costs nothing more.
    const small = `tool ${wrap(base64("%61".repeat(400)), 76)}`;
    const least = async (password: string): Promise<number> => {
      let [low, high] = [0, 1024 * small.length];
      while (high - low > 1) {
        const mid = (low + high) >> 1;
        if ((await live(password, small, mid)).code === 0) high = mid;
        else low = mid;
      }
      return high;
    };
    expect(await least("61zzzz-canary")).toBeGreaterThan(await least("zzzzzz-canary"));
    // Text that shares all but the last character with the password is not the password.
    expect((await live("c0ffee-canary-91", `tool ${wrap(base64("c0ffee%2dcanary%2d92"), 6)}`)).code).toBe(0);
    // A credential of any length is found, with every character after its first two encoded.
    const long = `c0${"q".repeat(6000)}`;
    const refused = await live(long, `${base64("~%a")} ${wrap(base64(long.replaceAll("q", "%71")), 6)}`);
    expect(refused.code).toBe(1);
    expect(refused.out).toBe("");
    expect(refused.err).toContain("the indexer credentials inside encoded text");
  });

  // The rest of a credential counts only directly after an escape whose digits begin it, and
  // every place it occurs is tried, overlapping ones included.
  test.each([
    ["the rest of the credential with no escape before it", "c0ffee-canary-91", "x ffee%2dcanary-91 %41 y", 0],
    ["the rest of the credential after an escape with other digits", "c0ffee-canary-91", "%41ffee%2dcanary-91", 0],
    ["the credential after an earlier copy of its rest", "c0ffee-canary-91", "x ffee%2dcanary-91 %c0ffee%2dcanary-91", 1],
    ["the credential where its rest overlaps an earlier copy", "62xbxb", "x%62xb%78b", 1],
    ["the credential where its rest begins inside a failed match", "78xxy", "%78x%78y", 1],
    ["the credential with an escape in upper-case hex", "4d-canary-0099", "x%4d%2Dcanary-0099", 1],
    ["the credential whose first digits are upper case", "4D-canary-0099", "x%4D%2dcanary-0099", 1],
    ["an escape whose digits differ from the credential's in case", "4d-canary-0099", "x%4D%2dcanary-0099", 0],
    ["a credential with a character outside ASCII after its first digits", "4d\u00e9-canary-0099", "x%4d\u00e9%2dcanary-0099", 1],
  ])("redact junction: after a percent sign, %s", async (_name, password, text, code) => {
    const hits = structuredClone(served);
    hits[0]._source.rule.description = `tool ${wrap(base64(text), 6)}`;
    const r = await run(["--redact", "--stdout"], { env: { ...liveEnv, WAZUH_INDEXER_PASS: password }, fetch: fakeOver(hits) });
    expect(r.code).toBe(code);
    if (code) expect(r.err).toContain("the indexer credentials inside encoded text");
  });

  test("redact junction: every spelling of the credential is searched for after a percent sign", async () => {
    // The password holds a quote, so its JSON spelling differs from it and is a second spelling.
    const rest = [...'\\"ffee-canary-91'].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("");
    const hits = structuredClone(served);
    hits[0]._source.rule.description = `tool ${wrap(base64(`x%c0${rest}`), 20)}`;
    const r = await run(["--redact", "--stdout"], { env: { ...liveEnv, WAZUH_INDEXER_PASS: 'c0"ffee-canary-91' }, fetch: fakeOver(hits) });
    expect(r.code).toBe(1);
    expect(r.err).toContain("the indexer credentials inside encoded text");
  });

  // Each is refused through one alternative of a pattern that no other test reached.
  test.each([
    ["a link-local IPv4 address in mapped hex", "x1 OjpmZmZmOmE5\nZmU6MTAx MTEx"],
    ["a shared-range IPv4 address in mapped hex", "x1 OjpmZmZmOjY0\nNDA6MTAx MTEx"],
    ["a reverse-lookup name after a stray percent sign", "eiVh NyUyZTAlMmUwJTJlMTAlMmVpbi1hZGRyJTJlYXJw\nYQ"],
    ["the same name with its hyphen encoded", "eiVh NyUyZTAlMmUwJTJlMTAlMmVpbiUyZGFkZHIlMmVh\ncnBh"],
  ])("redact junction: refuses %s", async (_name, desc) => {
    const { r, desc: written } = await redactOne(desc);
    expect(r.code).toBe(1);
    expect(written).toBeNull();
  });

  // Each form is found only by the check with no boundary rules, in one view of the joined text.
  test.each([
    ["a GUID first field with an encoded character, in the percent-decoded text", GUID_KIND, "YWI Nzg5JTYx\nYmNkZWFi"],
    ["a GUID first field as UTF-16 with its zero bytes encoded", GUID_KIND, wrap(base64(Array.from("ab789abcdeab", (c) => `${c}%00`).join("")), 6)],
    ["a translated mapped address with text glued around it", IPV4, `9 ${wrap(base64("::ffff:0:a01:203ab"), 12)}`],
    ["a mapped high group before a double colon with text glued around it", IPV4, wrap(base64("9::ffff:a01::9z"), 5)],
  ])("redact junction: refuses %s", (_name, kind, desc) => {
    expect(refusal(desc)).toMatch(kind);
  });

  test("redact junction: keeps wrapped and split base64 that holds nothing private-looking", () => {
    const texts = [
      "peer 203.0.113.7 answered from 2001:db8::1 on port 443",
      "sha1 d3486ae9136e7856bc42212385ea797094475802 oid 1.3.6.1.4.1.311.21.20 version 4.14.9",
      "7.113.0.203.in-addr.arpa and 198.51.100.64 and 192.0.2.10 and 100.63.255.255 and 172.32.0.1",
      "Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 Chrome/119.0.6045.160",
      `${md5} ::ffff:c000:207 64:ff9b::c633:6407 2001:db8:fb00:1:2:3:4:5`,
    ];
    const refused: string[] = [];
    let tried = 0;
    for (const text of texts) {
      for (const encoded of [base64(text), unpadded(Buffer.from(text, "utf16le")), base64(base64(text)), base64(percent(text))]) {
        for (let width = 4; width <= 76; width += width < 20 ? 1 : 7) {
          for (const beside of BESIDE) {
            const why = refusal(beside(wrap(encoded, width, "\r\n")));
            tried++;
            if (why !== null) refused.push(`${text} at ${width}: ${why}`);
          }
        }
      }
    }
    expect(tried).toBeGreaterThan(3_000);
    expect(refused).toEqual([]);
    // Read whole, an unsplit run still follows the boundary rules of plain text.
    for (const whole of ["x 110.0.0.1", "2001:db8:ffff:fd00:0:0:10.1.2.3", "build 5.10.0.0.1"]) expect(refusal(`payload: ${base64(whole)}`)).toBeNull();
  });

  // Ruling of 2026-12-30: a private-looking piece inside split base64 is refused, public or not.
  test.each<[string, RegExp, string]>([
    ["a public address that ends like a private one", /looks like a private IPv4 address inside encoded text/, "policy eCAx\nMTAuMC\n4wLjE= event"],
    ["an unsplit run beside a word", /looks like a private IPv4 address inside encoded text/, `policy ${base64("x 110.0.0.1")}`],
    ["a browser version", /looks like a private IPv4 address inside encoded text/, wrap(base64("Mozilla/5.0 Chrome/110.0.0.0 Safari/537.36"), 20)],
    ["a global IPv6 address with a private-looking group", /looks like a private IPv6 address inside encoded text/, `policy ${base64("from 2001:db8:fd00:1:2:3:4:5")}`],
    ["a global IPv6 address with a private dotted tail", IPV4, `policy ${base64("2001:db8:ffff:fd00:0:0:10.1.2.3")}`],
    ["a public reverse name that starts like a private one", /looks like a private IPv4 address inside encoded text/, wrap(base64("ptr 10.0.0.1.in-addr.arpa"), 12)],
    ["a mapped address inside a longer run of groups", /looks like a private IPv4 address in an IPv4-mapped or NAT64 address inside encoded text/, wrap(base64("2001:db8:0:ffff:a01:203:1:2"), 12)],
  ])("redact junction: refuses %s inside split base64", (_name, kind, desc) => {
    expect(refusal(desc)).toMatch(kind);
  });

  test("redact junction: without --redact a split payload costs exactly the work it did", async () => {
    const hit = structuredClone(served[0]) as unknown as { _source: { rule: { description: string } } };
    hit._source.rule.description = "blocked by firewall policy MTkyLjE\n2OC4xLjEw Message from host";
    const live = (decodeWorkLimit: number): Promise<Ran> => run(["--stdout"], { env: liveEnv, decodeWorkLimit, fetch: fakeOver([hit as unknown as Hit]) });
    // 6,436 is the measured cost of this alert before joined runs were read without boundary rules.
    expect((await live(6_436)).code).toBe(0);
    const under = await live(6_435);
    expect(under.code).toBe(1);
    expect(under.err).toContain("encoded text exceeds the decoding work limit");
  });

  test("redact junction: reading again after a stray percent sign is charged to the shared ceiling", async () => {
    const prose = "The collector recorded authentication failures before the administrator restarted the service.";
    const desc = `body ${wrap(base64(percent(prose)), 76)} end`;
    // 39,879 is the measured cost of this record; the same record cost 32,130 before joined runs were read this way.
    const ok = await redactOne(desc, [], undefined, { decodeWorkLimit: 39_879 });
    expect(ok.r.code).toBe(0);
    expect(ok.desc).toBe(desc);
    const { r, out } = await redactOne(desc, [], undefined, { decodeWorkLimit: 39_878 });
    expect(r.code).toBe(1);
    expect(r.err).toContain("encoded text exceeds the decoding work limit");
    expect(existsSync(out)).toBe(false);
  });

  test("redact junction: percent-heavy text is written at every wrap width", () => {
    const prose = "The collector recorded authentication failures before the administrator restarted the service.";
    const escaped = percent(`${prose} `.repeat(380));
    for (const width of [76, 40, 24, 8, 4]) expect(refusal(wrap(base64(escaped), width))).toBeNull();
    // Wrapped base64 of wrapped base64 of fully escaped lines once ended on the work limit.
    const lines = Array.from({ length: 75 }, (_, i) => `application inventory information collected successfully ${i}\n`).join("");
    expect(refusal(wrap(base64(wrap(base64(percent(lines)), 76)), 76))).toBeNull();
    // Three layers with one line break each, or a word before each, over escaped UTF-16 text.
    const once = (text: string): string => { const encoded = base64(text); return `${encoded.slice(0, 76)}\n${encoded.slice(76)}`; };
    const wide = percentBytes(Buffer.from(lines, "utf16le"));
    expect(refusal(once(once(once(wide))))).toBeNull();
    expect(refusal(`body ${base64(`body ${base64(`body ${base64(wide)}`)}`)}`)).toBeNull();
    // Escaped text that still decodes after one layer: base64 text, and prose escaped twice.
    expect(refusal(wrap(base64(percent(base64(prose.repeat(300)))), 76))).toBeNull();
    expect(refusal(wrap(base64(percent(percent(prose.repeat(40)))), 76))).toBeNull();
  });

  test("redact junction: escaped prose in split base64 stays under 300 work units per character", async () => {
    const prose = "The collector recorded authentication failures before the administrator restarted the service.";
    for (const width of [76, 8]) {
      const desc = wrap(base64(percent(`${prose} `.repeat(60))), width);
      const { r } = await redactOne(desc, [], undefined, { decodeWorkLimit: 300 * desc.length });
      expect(r.code).toBe(0);
    }
  });

  test("redact junction: a run kept when it stands alone is read again when it comes back joined", () => {
    const run = base64("x 110.0.0.1");
    const [head, tail] = [run.slice(0, 8), run.slice(8)];
    expect(refusal(`(${run})`)).toBeNull();
    expect(refusal(`(${run}) then: ${head} ${tail}`)).toMatch(IPV4);
    expect(refusal(`${head} ${tail} then: (${run})`)).toMatch(IPV4);
  });

  test("redact junction: a dense block of one-character lines stays fast", () => {
    const dense = Array.from({ length: 2 }, (_, i) => `${"M\nC\n4\n6\n".repeat(62_499)}AAAA${i}!!!`).join("");
    expect(dense.length).toBeGreaterThanOrEqual(1_000_000);
    const start = performance.now();
    const why = refusal(dense);
    const elapsed = performance.now() - start;
    expect(why).toBeNull();
    // About 85 ms before joined runs were read without boundary rules.
    expect(elapsed).toBeLessThan(1_000);
  });
});

// *--- Encoded Credentials ---*

describe("encoded indexer credentials", () => {
  test.each([
    ["percent-encoded password", percent(PW)],
    ["UTF-8 base64 password", base64(PW)],
    ["UTF-16LE base64 password", Buffer.from(PW, "utf16le").toString("base64")],
    ["UTF-16BE base64 password", bigEndian(PW).toString("base64")],
    ["whitespace-split Basic token", (BASIC.match(/.{1,9}/g) ?? []).join(" \t\n")],
    ["nested encoded Basic token", base64(percent(base64(BASIC)))],
  ])("encoded credential: refuses %s without printing it", async (_name, encoded) => {
    const hits = structuredClone(served);
    hits[0]._source.rule.description = `login with ${encoded}`;
    const out = join(dir, `credential-${Math.random().toString(36).slice(2)}.json`);
    const r = await run(["--out", out], { env: liveEnv, fetch: fakeOver(hits) });
    expect(r.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(r.out).toBe("");
    expect(r.err).toContain("holds the indexer credentials");
    for (const value of [PW, BASIC, encoded]) expect(r.err).not.toContain(value);
  });

  test("live depth: writes four layers of plain text and refuses three layers of the password", async () => {
    const hits = structuredClone(served);
    const harmless = base64Layers("hello world", 4);
    hits[0]._source.rule.description = harmless;
    const ok = join(dir, "live-depth-ok.json");
    const accepted = await run(["--out", ok], { env: liveEnv, fetch: fakeOver(hits) });
    expect(accepted.code).toBe(0);
    expect(readFileSync(ok, "utf8")).toContain(harmless);

    const encoded = base64Layers(PW, 3);
    hits[0]._source.rule.description = encoded;
    const refused = join(dir, "live-depth-refused.json");
    const blocked = await run(["--out", refused], { env: liveEnv, fetch: fakeOver(hits) });
    expect(blocked.code).toBe(1);
    expect(existsSync(refused)).toBe(false);
    expect(blocked.out).toBe("");
    expect(blocked.err).toContain("the intake holds the indexer credentials");
    for (const value of [PW, BASIC, encoded]) expect(blocked.err).not.toContain(value);
  });

  test("redact bounds: the live credential check continues past oversized base64", async () => {
    const hits = structuredClone(served);
    const oversized = "ICAg".repeat(2 ** 19 + 1);
    hits[0]._source.rule.description = oversized;
    const out = join(dir, "live-oversized-ok.json");
    const accepted = await run(["--out", out], { env: liveEnv, fetch: fakeOver(hits) });
    expect(accepted.code).toBe(0);
    expect(existsSync(out)).toBe(true);

    hits[0]._source.rule.description = `${oversized}; ${base64(PW)}`;
    const blocked = await run(["--stdout"], { env: liveEnv, fetch: fakeOver(hits) });
    expect(blocked.code).toBe(1);
    expect(blocked.out).toBe("");
    expect(blocked.err).toContain("the intake holds the indexer credentials");
    for (const value of [PW, BASIC, base64(PW)]) expect(blocked.err).not.toContain(value);
  });

  test("redact bounds: the live credential check shares the ceiling across alerts", async () => {
    const hits = structuredClone(served.slice(0, 2));
    expect(hits).toHaveLength(2);
    for (const hit of hits) hit._source.rule.description = AMPLIFIED_BASE64;
    // One amplified description costs about 690,000 units, leaving room for the alert fields.
    const deps = { env: liveEnv, decodeWorkLimit: 1_000_000 };
    for (const hit of hits) {
      const accepted = await run(["--stdout"], { ...deps, fetch: fakeOver([hit]) });
      expect(accepted.code).toBe(0);
      expect(accepted.out).toContain(AMPLIFIED_BASE64);
    }
    const out = join(dir, "live-work-refused.json");
    const blocked = await run(["--out", out], { ...deps, fetch: fakeOver(hits) });
    expect(blocked.code).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(blocked.out).toBe("");
    expect(blocked.err).toContain("encoded text exceeds the decoding work limit; nothing written");
    expect(blocked.err).not.toContain(AMPLIFIED_BASE64);
  });

  test("encoded credential: a validation diagnostic suppresses a nested password spelling", async () => {
    const encoded = percent(base64(PW));
    const delta = join(dir, "encoded-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: encoded, status: "new" }] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], liveEnv);
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).not.toContain(PW);
    expect(r.err).not.toContain(base64(PW));
    expect(r.err).not.toContain(encoded);
  });

  test.each([
    ["a line feed", "\n"],
    ["a carriage return and line feed", "\r\n"],
    ["a tab", "\t"],
  ])("encoded credential: a validation diagnostic suppresses base64 split by %s", async (_name, gap) => {
    const token = base64(`${liveEnv.WAZUH_INDEXER_USER}:${PW}`);
    const split = (text: string): string => (text.match(/.{1,6}/g) ?? []).join(gap);
    // The diagnostic quotes the value as JSON, so the gap arrives as a backslash and a letter.
    for (const encoded of [split(base64(PW)), split(base64(token)), split(PW), `corp${gap}${split(base64(PW))}`, `abc${gap}${base64(PW)}`, `a${gap}${base64(PW)}`]) {
      const delta = join(dir, "split-delta.json");
      writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: encoded, status: "new" }] }));
      const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], liveEnv);
      expect(r.code).toBe(1);
      expect(r.out).toBe("");
      expect(r.err).toBe("wazuh: [redacted]\n");
    }
  });

  test.each(["\n", "\t", "\r\n"])("encoded credential: a validation diagnostic suppresses a password split after its own backslash (%j)", async (gap) => {
    const password = "alpha\\beta98";
    const delta = join(dir, "backslash-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: `alpha\\${gap}beta98`, status: "new" }] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: password });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toBe("wazuh: [redacted]\n");
  });

  // The validator prints a pattern failure and an unexpected key raw, not as JSON.
  test.each(["\n", " ", "\x7f", "\u0085", "\u200b", "\ufe0f", "\u034f", "\u3164", "\u2800", "\u{e0100}", "\u0301", "\u0600", "\ue000"])("encoded credential: a value printed raw does not carry a split password (%j)", async (gap) => {
    for (const [password, split] of [["alpha\\beta98-canary", `alpha\\${gap}beta98-canary`], ["alpha\\beta98-canary", `alpha\\be${gap}ta98-canary`], ["pw-canary-7f3a9c", `pw-${gap}canary-7f3a9c`]]) {
      const change = { host: "corp01", port: 1, proto: "tcp", status: "new" };
      for (const body of [{ markdown: "", baseline: split, changes: [change] }, { markdown: "", baseline: null, changes: [{ ...change, [split]: 1 }] }, { markdown: "", baseline: null, changes: [{ ...change, status: split }] }]) {
        const delta = join(dir, "raw-delta.json");
        writeFileSync(delta, JSON.stringify(body));
        const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: password });
        expect(r.code).toBe(1);
        expect(r.out).toBe("");
        expect(r.err).toBe("wazuh: [redacted]\n");
      }
    }
  });

  // One rejected value in a recon delta, placed where the validator quotes it as JSON (status,
  // proto) or prints it raw (baseline, an unexpected key).
  const rejected = async (password: string, where: string, value: string): Promise<string> => {
    const change: Record<string, unknown> = { host: "corp01", port: 1, proto: "tcp", status: "new" };
    if (where === "key") change[value] = 1;
    else if (where !== "baseline") change[where] = value;
    const delta = join(dir, "rejected-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: where === "baseline" ? value : null, changes: [change] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: password });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    return r.err;
  };
  const ASTRAL = "zz\u{1f600}-canary-9";
  const HALVES = "zz\ud83d\n\ude00-canary-9";
  // The England flag: one visible character above U+FFFF and six tag characters, which are not printed.
  const FLAG = "zz\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}-canary-9";
  const every = (text: string, n: number, gap: string): string => (text.match(new RegExp(`[\\s\\S]{1,${n}}`, "g")) ?? []).join(gap);
  const wide = (text: string): string => Buffer.from(text, "utf16le").toString("base64");

  // A break inside a character above U+FFFF leaves its two UTF-16 halves apart.
  test.each([
    ["quoted as JSON", ASTRAL, "status", HALVES],
    ["printed raw", ASTRAL, "baseline", HALVES],
    ["an unexpected key", ASTRAL, "key", HALVES],
    ["a no-break space between the halves", ASTRAL, "baseline", "zz\ud83d\u00a0\ude00-canary-9"],
    ["base64 of the UTF-16 bytes", ASTRAL, "baseline", Buffer.from(HALVES, "utf16le").toString("base64")],
    ["base64 of the UTF-16 bytes, split", ASTRAL, "status", (Buffer.from(HALVES, "utf16le").toString("base64").match(/.{1,8}/g) ?? []).join("\u00a0")],
    ["cut every three units", ASTRAL, "status", (ASTRAL.match(/[\s\S]{1,3}/g) ?? []).join("\n")],
    ["a password of such characters only", "\u{1f600}\u{1f601}\u{1f602}\u{1f603}", "status", "\u{1f600}\ud83d\n\ude01\u{1f602}\u{1f603}"],
    ["a break between two whole ones", "\u{1f600}\u{1f601}\u{1f602}\u{1f603}", "status", "\u{1f600}\u{1f601}\n\u{1f602}\u{1f603}"],
    ["a break inside one and a lone half elsewhere", ASTRAL, "status", "zz\ud83d\n\ude00-can\ud83dary-9"],
    ["a break inside one, in base64 of the UTF-16 bytes with a lone half elsewhere", ASTRAL, "baseline", Buffer.from("zz\ud83d\u00a0\ude00-can\ude00ary-9", "utf16le").toString("base64")],
    // An unprinted character above U+FFFF is removed once a break inside it is mended.
    ["a flag cut every three units, in base64 of the UTF-16 bytes", FLAG, "baseline", wide(every(FLAG, 3, "\n"))],
    ["a flag cut every three units by a no-break space, quoted", FLAG, "status", wide(every(FLAG, 3, "\u00a0"))],
    ["a flag cut every three units, percent-encoded UTF-16 bytes", FLAG, "key", [...Buffer.from(every(FLAG, 3, "\n"), "utf16le")].map((b) => `%${b.toString(16).padStart(2, "0")}`).join("")],
    ["a flag cut every three units, as it stands", FLAG, "status", every(FLAG, 3, "\n")],
    ["a flag with one break inside a tag character", FLAG, "baseline", wide(FLAG.replace("\u{e0067}", "\udb40\n\udc67"))],
    ["an ideograph and its variation selector, each broken", "\u{20bb7}\u{e0100}\u91ce canary-9", "baseline", wide(every("\u{20bb7}\u{e0100}\u91ce canary-9", 1, "\n"))],
    ["a visible and a private-use character, each broken", "zz\u{1f600}\u{f0001} canary", "baseline", wide(every("zz\u{1f600}\u{f0001} canary", 1, "\n"))],
    ["a whole character and two lone halves elsewhere", ASTRAL, "status", "zz\u{1f600}-ca\ud83d\n\ude00nary-9"],
    ["a break inside the character and one inside a percent escape", ASTRAL, "status", "zz\ud83d\n\ude00-can%6\n1ry-9"],
    ["a break inside the character and two lone first halves, in base64", ASTRAL, "baseline", wide("zz\ud83d\n\ude00-c\ud83da\ud83dnary-9")],
    // Two lone halves round a break are read as separators too, as they were before.
    ["two lone halves as the split", "pw-canary-7f3a9c", "status", "pw-ca\ud83d\n\ude00nary-7f3a9c"],
    ["two lone halves as the split, printed raw", "pw-canary-7f3a9c", "key", "pw-ca\ud83d\u200b\ude00nary-7f3a9c"],
    ["two lone halves as the split, in base64", "pw-canary-7f3a9c", "baseline", Buffer.from("pw-ca\ud83d\n\ude00nary-7f3a9c", "utf16le").toString("base64")],
    ["base64 split by two lone halves round a break", "pw-canary-7f3a9c", "baseline", (base64("pw-canary-7f3a9c").match(/.{1,8}/g) ?? []).join("\ud83d\n\ude00")],
    ["one lone half as the split", "pw-canary-7f3a9c", "status", "pw-ca\ud83dnary-7f3a9c"],
    ["one lone second half as the split", "pw-canary-7f3a9c", "key", "pw-ca\ude00nary-7f3a9c"],
    ["an unassigned character as the split", "pw-canary-7f3a9c", "status", "pw-ca\u0378nary-7f3a9c"],
  ])("encoded credential: a break inside a character above U+FFFF does not carry the password (%s)", async (_name, password, where, value) => {
    expect(await rejected(password, where, value)).toBe("wazuh: [redacted]\n");
  });

  test("encoded credential: a harmless value beside a password with a character above U+FFFF is printed", async () => {
    for (const value of ["plain \u{1f600} text", "zz\ud83d-canary", "\ude00-canary-9 alone"]) expect(await rejected(ASTRAL, "baseline", value)).toContain("root.recon_delta.baseline");
  });

  // Each reading of the message is needed by one of these: as it stands or with its JSON quoting
  // undone, and each of those with its unprinted characters kept or removed.
  test.each([
    ["quoted base64 split by a form feed", "pw-canary-7f3a9c", "status", (base64("pw-canary-7f3a9c").match(/.{1,8}/g) ?? []).join("\f")],
    ["quoted base64 split by NUL", "pw-canary-7f3a9c", "proto", (base64("pw-canary-7f3a9c").match(/.{1,8}/g) ?? []).join("\0")],
    ["a quoted line feed inside a percent escape", "pw-canary-7f3a9c", "status", "%70%77%2d%63%61%6\ne%61%72%79%2d%37%66%33%61%39%63"],
    ["a raw line feed inside a percent escape, beside the password's backslash", "alpha\\beta98-canary", "key", "alpha\\be%7\n4a98-canary"],
    ["a raw stray percent sign, then a space", "c0\\beta-canary", "key", "5% c0\\beta%2dcanary"],
    ["a quoted stray percent sign, a space and a line feed", "c0be-canary-1", "status", "5% c0\nbe%2dcanary-1"],
    ["base64 of a spaced password with a line feed for a space", "correct horse battery", "baseline", base64("correct horse\nbattery")],
    ["base64 of the password's JSON spelling, split", 'say "hi there', "baseline", base64('say \\"hi\nthere')],
    ["a quoted escape character as the split", "pw-canary-7f3a9c", "status", "pw-ca\x1bnary-7f3a9c"],
    ["an upper-case \\u escape written out", "pw-canary-7f3a9c", "key", "pw-ca\\u000Anary-7f3a9c"],
    ["a backslash before a raw line feed", "pw-canary-7f3a9c", "baseline", "pw-ca\\\nnary-7f3a9c"],
    // The three readings of text that holds a half. Each row needs one of them, or one part of it.
    ["a broken tag inside a broken emoji, beside a whole break", ASTRAL, "status", "zz\ud83d\n\ude00-ca\ud83d\udb40\n\udc67\ude00nary-9"],
    ["the same in decoded UTF-16 text", ASTRAL, "baseline", wide("zz\ud83d\n\ude00-ca\ud83d\udb40\n\udc67\ude00nary-9")],
    ["an unassigned character above U+FFFF, broken", "zz\u{1f600}\u{e0080} canary", "baseline", wide(every("zz\u{1f600}\u{e0080} canary", 1, "\n"))],
    ["a combining mark above U+FFFF, broken", "zz\u{1f600}\u{1e000} canary", "baseline", wide(every("zz\u{1f600}\u{1e000} canary", 1, "\n"))],
    ["a password of invisible characters above U+FFFF, each broken", "\u{e0067}".repeat(4), "baseline", wide(every("\u{e0067}".repeat(4), 1, "\n"))],
    ["a percent sign before a broken tag, and a broken escape", "c0be-canary-1", "baseline", "5%\udb40\n\udc67c0be%2\ndcanary-1"],
    ["a percent sign before a broken tag, and a lone half inside an escape", "c0be-canary-1", "baseline", "5%\udb40\n\udc67c0be%\ud83d2dcanary-1"],
    ["a lone half, and a broken emoji that is not the password's", "pw-canary-7f3a9c", "status", "pw-\ud83dca\ud83d\n\ude00nary-7f3a9c"],
    ["an unassigned character that is not ignorable, broken", "zz\u{1f600}\u{40000} canary", "baseline", wide(every("zz\u{1f600}\u{40000} canary", 1, "\n"))],
    ["a format character above U+FFFF, broken", "zz\u{1f600}\u{110bd} canary", "baseline", wide(every("zz\u{1f600}\u{110bd} canary", 1, "\n"))],
    ["the password's own percent sign before a broken tag", "c0%41x-canary", "baseline", "c%0\nA0%\udb40\n\udc6741x-canary"],
  ])("encoded credential: every reading of a diagnostic is needed (%s)", async (_name, password, where, value) => {
    expect(await rejected(password, where, value)).toBe("wazuh: [redacted]\n");
  });

  test("encoded credential: harmless nested base64 in a diagnostic is read within its work ceiling and printed", async () => {
    const prose = "The agent on the file server reported a login failure for the service account at noon. ".repeat(3200);
    expect(await rejected("pw-canary-7f3a9c", "baseline", base64(base64(prose)))).toContain("root.recon_delta.baseline");
  });

  test("the serialized intake is checked for a credential that spans JSON syntax", async () => {
    // The password is the end of one value, the syntax after it and the start of the next key.
    const r = await run(["--stdout", "--source", "pw-canary"], { env: { ...liveEnv, WAZUH_INDEXER_PASS: 'pw-canary",\n  "consumer' }, fetch: fakeOver(served) });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toContain("the intake holds the indexer credentials");
  });

  test("encoded credential: a password of unprinted characters only does not empty every diagnostic", async () => {
    expect(await rejected("\u00a0".repeat(8), "baseline", "harmless value")).toContain("root.recon_delta.baseline");
  });

  // The scrub fails closed: a password counts with its own blanks removed, so a message that
  // holds its other characters in a row is replaced too, and never left empty for that.
  test.each([
    ["abc def ghi", "abcdefghi", true],
    ["abc def ghi", "abc d\nef ghi", true],
    ["correct horse battery", "correct horse\nbattery", true],
    ["correct horse battery", "correct\thorse\u00a0battery", true],
    ["correct horse battery", "correct horse", false],
    ["a       ", "harmless value", true],
    ["m a t c h", "harmless value", true],
    ["pw-canary-7f3a9c", "pw-ca%0Anary-7f3a9c", true],
    ["pw-canary-7f3a9c", base64("pw-ca\nnary-7f3a9c"), true],
    ["pw-canary-7f3a9c", base64("pw-ca\u200bnary-7f3a9c"), true],
    ["redacted", "harmless value", false],
    // Removing the blanks first would glue the word to the run, so the message is also read as it stands.
    ["pw-canary-7f3a9c", `tool ${base64("pw-canary-7f3a9c")}`, true],
    ["ab7f-canary-0099", `tool ${base64("ab%37%66%2d%63%61%6e%61%72%79%2d%30%30%39%39")}`, true],
    // A password of blanks only has no other characters to look for, so it is looked for as it is.
    ["\u00a0\u00a0\u00a0\u00a0", base64("a\u00a0\u00a0\u00a0\u00a0b"), true],
  ])("encoded credential: a password of %j and a rejected value of %j", async (password, baseline, hidden) => {
    const delta = join(dir, "spaced-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline, changes: [] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: password });
    expect(r.code).toBe(1);
    if (hidden) expect(r.err).toBe("wazuh: [redacted]\n");
    else expect(r.err).toContain("root.recon_delta.baseline");
  });

  // An encoding of the password cut by a character the reader does not join across, or by a
  // break inside a percent escape, is mended before it is decoded.
  test.each(["\u00a0", "\f", "\v", "\0", "\x7f", "\u0085", "\u200b", "\u2028", "\u3000", "\ufeff", "\ufe0f", "\u3164"])("encoded credential: an encoding of the password split by %j is not printed", async (gap) => {
    const password = "pw-canary-7f3a9c";
    const percent = [...password].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("");
    const cut = (s: string, n: number): string => (s.match(new RegExp(`.{1,${n}}`, "gs")) ?? []).join(gap);
    const token = base64(`${liveEnv.WAZUH_INDEXER_USER}:${password}`);
    const values = [cut(base64(password), 8), cut(base64(Buffer.from(password, "utf16le").toString("latin1")), 5), cut(percent, 20), cut(percent, 16), cut(base64(percent), 7), cut(base64(base64(password)), 9), cut(token, 6)];
    for (const [i, value] of values.entries()) {
      const delta = join(dir, `split-${i}.json`);
      writeFileSync(delta, JSON.stringify({ markdown: "", baseline: value, changes: [] }));
      const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: password });
      expect(r.code).toBe(1);
      expect(r.err).toBe("wazuh: [redacted]\n");
    }
  });

  test("encoded credential: an ordinary break inside a percent escape of the password is not printed", async () => {
    const password = "pw-canary-7f3a9c";
    const percent = [...password].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("");
    for (const gap of ["\n", "\t", "\r", " "]) for (const at of [16, 17]) {
      const delta = join(dir, "escape-break.json");
      writeFileSync(delta, JSON.stringify({ markdown: "", baseline: percent.slice(0, at) + gap + percent.slice(at), changes: [] }));
      const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: password });
      expect(r.err).toBe("wazuh: [redacted]\n");
    }
  });

  test("encoded credential: a base64 run too long to decode is not printed", async () => {
    const delta = join(dir, "oversized-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: base64(`${"x".repeat(1_572_867)}pw-canary-7f3a9c`), changes: [] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: "pw-canary-7f3a9c" });
    expect(r.code).toBe(1);
    expect(r.err).toBe("wazuh: [redacted]\n");
  });

  test("encoded credential: main prints nothing when the replacement line holds the password", async () => {
    // The output check does not read a password split by a zero-width space, so this one reaches
    // the stderr check through main, which must print neither the message nor the replacement.
    const delta = join(dir, "silent-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: "tcp", status: "red\u200bacted" }] }));
    const r = await run(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { env: { ...liveEnv, WAZUH_INDEXER_PASS: "redacted" } });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toBe("");
  });

  test("encoded credential: nothing is printed when the replacement line itself holds the password", async () => {
    const delta = join(dir, "fallback-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: "was redacted", changes: [] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], { ...liveEnv, WAZUH_INDEXER_PASS: "redacted" });
    expect(r.code).toBe(1);
    expect(r.err).toBe("");
  });

  test("encoded credential: a validation diagnostic with escaped line breaks and no credential is printed", async () => {
    const delta = join(dir, "plain-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: "first\nsecond\tthird", status: "new" }] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], liveEnv);
    expect(r.code).toBe(1);
    expect(r.err).toContain(String.raw`first\nsecond\tthird`);
  });
});

// *--- Replay Credential Check ---*

describe("replay credential check", () => {
  const TOKEN = Buffer.from(`${USER}:${PW}`).toString("base64");
  const env = { WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: PW };
  const recording = (description: string): string => {
    const file = join(dir, `replay-credential-${Math.random().toString(36).slice(2)}.jsonl`);
    const hit = { _id: "a1", _source: { "@timestamp": "2026-08-04T04:10:00.100Z", id: "a1", rule: { level: 13, id: "100", description, mitre: {}, groups: ["g"] }, agent: { name: "corp01" }, data: {} } };
    writeFileSync(file, `${JSON.stringify(hit)}\n`);
    return file;
  };

  test.each([
    ["the password in a description", `login failed for the service account with ${PW}`, []],
    ["the password in a description, under --redact", `login failed for the service account with ${PW}`, ["--redact"]],
    ["the Basic token in a description", `header Authorization: Basic ${TOKEN}`, []],
    ["base64 of the password in a description", `payload ${base64(PW)}`, []],
    ["base64 of the password in a description, under --redact", `payload ${base64(PW)}`, ["--redact"]],
    ["the password as the source name", "an ordinary alert", ["--source", PW]],
    ["the Basic token as the source name, under --redact", "an ordinary alert", ["--redact", "--source", TOKEN]],
  ])("replay credential: a replay refuses output that holds the credentials (%s)", async (_name, description, extra) => {
    const out = join(dir, "replay-credential-out.json");
    rmSync(out, { force: true });
    const argv = ["--replay", recording(description), ...SAMPLE_END, ...extra];
    const r = await run([...argv, "--stdout"], { env });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toMatch(OUTPUT_REFUSED);
    expect((await run([...argv, "--out", out], { env })).code).toBe(1);
    expect(existsSync(out)).toBe(false);
  });

  test("replay credential: every output check runs in replay", async () => {
    const delta = join(dir, "replay-credential-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [] }));
    const held = ["--replay", recording(`login with ${PW}`), ...SAMPLE_END, "--stdout"];
    // A password that only the check on the serialized output finds: it spans JSON syntax.
    const span = 'pw-canary",\n  "consumer';
    for (const [argv, over] of [
      [held, { WAZUH_INDEXER_PASS: PW }],
      [[...held, "--recon-delta", delta], env],
      [["--replay", recording("login with Zq7#k"), ...SAMPLE_END, "--stdout"], { ...env, WAZUH_INDEXER_PASS: "Zq7#k" }],
      [["--replay", recording("plain"), ...SAMPLE_END, "--stdout", "--source", "pw-canary"], { ...env, WAZUH_INDEXER_PASS: span }],
      [["--replay", recording(base64(base64(base64(base64(TOKEN))))), ...SAMPLE_END, "--stdout"], env],
    ] as [string[], Record<string, string>][]) {
      const r = await run(argv, { env: over });
      expect(r.code).toBe(1);
      expect(r.out).toBe("");
      expect(r.err.replace(/^wazuh: the password is shorter than [^\n]*\n/, "")).toMatch(OUTPUT_REFUSED);
    }
  });

  test("stderr scrub: the Basic token is found where the password is one layer too deep", async () => {
    const deep = base64(base64(base64(base64(TOKEN))));
    const delta = join(dir, "token-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: `${deep.slice(0, 9)}\u200b${deep.slice(9)}`, status: "new" }] }));
    const r = await diagnosed(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", "--recon-delta", delta], env);
    expect(r.err).toBe("wazuh: [redacted]\n");
  });

  test("stderr scrub: a live run hides the token of a password read from a file", async () => {
    const filed = "Filepw-canary-5d1e";
    const file = join(dir, "pw-token.txt");
    writeFileSync(file, `${filed}\n`, { mode: 0o600 });
    const deep = base64(base64(base64(base64(base64(`${USER}:${filed}`)))));
    const delta = join(dir, "file-token-delta.json");
    writeFileSync(delta, JSON.stringify({ markdown: "", baseline: null, changes: [{ host: "corp01", port: 1, proto: `${deep.slice(0, 9)}\u200b${deep.slice(9)}`, status: "new" }] }));
    const r = await run(["--password-file", file, "--stdout", "--recon-delta", delta], { env: { ...liveEnv, WAZUH_INDEXER_PASS: undefined }, fetch: indexerFake([]) });
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toBe("wazuh: [redacted]\n");
  });

  test("stderr scrub: a usage error is scrubbed like any other message", async () => {
    const r = await run(["--stdout"], { env: { ...env, WAZUH_INDEXER_PASS: "live mode" } });
    expect(r.code).toBe(2);
    expect(r.err).not.toContain("live mode");
  });

  test("replay credential: a short password is warned about before the recording is read", async () => {
    const r = await run(["--replay", join(dir, "no-such-recording.jsonl"), "--stdout"], { env: { WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: "zq9!" } });
    expect(r.code).toBe(1);
    expect(r.err).toContain("shorter than 8 characters");
  });

  test("replay credential: a replay without the password in the environment is unchanged", async () => {
    const file = recording(`login failed for the service account with ${PW}`);
    for (const extra of [[], ["--redact"]]) {
      const bare = await run(["--replay", file, ...SAMPLE_END, "--stdout", ...extra], { env: {} });
      expect(bare.code).toBe(0);
      expect(bare.out).toContain(PW);
      const empty = await run(["--replay", file, ...SAMPLE_END, "--stdout", ...extra], { env: { WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: "" } });
      expect(empty).toEqual(bare);
    }
  });

  test("replay credential: a harmless recording is written the same with an unrelated password set", async () => {
    for (const extra of [[], ["--redact"]]) {
      const bare = await run(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", ...extra], { env: {} });
      const set = await run(["--replay", SAMPLE, ...SAMPLE_END, "--stdout", ...extra], { env: { WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: "an-unrelated-long-password-41c7" } });
      expect(bare.code).toBe(0);
      expect(set).toEqual(bare);
    }
  });

  test("replay credential: a short password in the environment prints the live warning", async () => {
    const r = await run(["--replay", SAMPLE, ...SAMPLE_END, "--stdout"], { env: { WAZUH_INDEXER_USER: USER, WAZUH_INDEXER_PASS: "zq9!" } });
    expect(r.err).toContain("shorter than 8 characters");
    const long = await run(["--replay", SAMPLE, ...SAMPLE_END, "--stdout"], { env });
    expect(long.err).not.toContain("shorter than 8 characters");
  });
});
