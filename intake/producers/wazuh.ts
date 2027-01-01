#!/usr/bin/env bun
// *****************************************************************************
// *Title: Wazuh Intake Producer*
// *Author: Kyle Versluis*
// *Description: Turns Wazuh indexer alerts into a soc-intake/v3 artifact.*
// *****************************************************************************

/**
 * Usage:
 *   bun intake/producers/wazuh.ts --replay alerts.jsonl [--out intake.json | --stdout]
 *   WAZUH_INDEXER_URL=... WAZUH_INDEXER_USER=... WAZUH_INDEXER_PASS=... \
 *     bun intake/producers/wazuh.ts [--out intake.json]
 *
 * Exit codes: 0 success, 1 run failure, 2 bad usage. Messages go to stderr; the
 * intake goes to --out or stdout. Live mode never accepts a password flag.
 */

// *--- Imports ---*

import { readFileSync, statSync, writeFileSync } from "node:fs";
import { TextDecoder } from "node:util";
import { validateIntake } from "../Validate.ts";
import { instantMicros, utcDate, windowDays } from "../lib/semantic.ts";

// *--- Configuration ---*

const SCHEMA = "talonsoclab.soc-intake/v3";
const CONSUMER = "casa-ai-agent (github.com/ktalons/casa-ai-agent)";
const NOTE = "Deterministic intake. Reasoning happens in CASA, not here.";
const INDEX = "wazuh-alerts-*";
const REQUEST_TIMEOUT_MS = 30_000;
// The indexer caps each page at this size by default (index.max_result_window).
const MAX_RESULT_WINDOW = 10_000;
// This allows up to 32 times the detection cap in hits while bounding repeated searches.
const MAX_LIVE_PAGES = 16;
// Below this length a password is likely to occur in ordinary alert text.
const MIN_PASSWORD_LENGTH = 8;
// 2001:db8::/32 and 192.0.2.0/24, the documentation ranges aliases are drawn from.
const DOC6_BASE = 0x20010db8n << 96n;
const DOC4_BASE = 0xc0000200;
// Eight base64 characters can hold a short private address such as fd00::.
const BLOB_MIN = 8;
// Two MiB admits large command payloads while bounding a single base64 decode allocation.
const BLOB_MAX = 2 * 1024 * 1024;
// Four layers cover mixed percent and base64 wrappers while bounding recursion.
const DECODE_DEPTH = 4;
// How much text is read again after a "%", counted in characters and escapes. The longest value
// is an ip6.arpa name of 72 characters. Every value but a GUID first field, which has eight, has a
// dot or a colon in its first five, so text without one in its first ten is read no further.
// UTF-16 text takes twice the count.
const VALUE_UNITS = 76;
const VALUE_HEAD_UNITS = 10;
// 1024 units per code unit leave headroom for overlapping decoded views across the intake.
const DECODE_WORK_PER_CHAR = 1024;
// The 16 Mi-unit floor gives short intakes room for unusually dense encodings.
const DECODE_WORK_FLOOR = 2 ** 24;
const SYSMON_GROUP: Record<string, string> = { "1": "process_create", "3": "network_connect", "11": "file_create", "13": "registry_value_set", "22": "dns_query" };
const LOGON_EVENTS = new Set(["4624", "4625", "4634"]);
const SURICATA_EVENTS = new Set(["alert", "anomaly", "dns", "http", "tls", "flow", "fileinfo", "ssh", "smb"]);
const VALUE_FLAGS = new Set(["--replay", "--out", "--min-level", "--include-rules", "--cap", "--lookback", "--window-end", "--agent", "--alias", "--recon-delta", "--source", "--url", "--password-file", "--ca-file"]);
const BOOL_FLAGS = new Set(["--stdout", "--redact"]);
const USAGE = `usage: bun intake/producers/wazuh.ts [--replay <file.jsonl|file.json>] [options]
  --out <path> | --stdout   where the intake goes (default: stdout)
  --min-level <n>           level floor, 0 to 16 (default 12)
  --include-rules <a,b>     rule IDs admitted below the floor
  --cap <n>                 most detections kept (default 200)
  --lookback <24h|3d>       window length (default 24h)
  --window-end <instant>    ISO 8601 window end (default: now live, newest alert in replay, rounded up)
  --agent <name>            exact agent.name in live mode and replay (repeatable)
  --redact                  rewrite private addresses, SIDs and GUIDs
  --alias <host>=<alias>    replace a literal under --redact (repeatable)
  --recon-delta <file.json> {markdown, baseline, changes}
  --source <name>           source field (default wazuh)
live mode (no --replay):
  At most ${MAX_LIVE_PAGES} alert pages. The run fails if more pages are needed.
  --url <https url> | WAZUH_INDEXER_URL
  WAZUH_INDEXER_USER, and the password from WAZUH_INDEXER_PASS or --password-file <path>
  --ca-file <path> | WAZUH_INDEXER_CA`;

// Private ranges, one source for every form they take.
const V4_PRIVATE = String.raw`(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.\d{1,3}\.\d{1,3}`;
const V6_PRIVATE = "(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2})";
// A digit or digit-dot before, or a digit or dot-digit after, means it is not an address.
const DOTTED = String.raw`\d{1,3}(?:\.\d{1,3}){3}`;
const V4_ANY = String.raw`(?<!\d)(?<!\d\.)(?:(?<ptr4>${DOTTED})(?<arpa4>\.in-addr\.arpa)|(?<plain4>${V4_PRIVATE}))(?!\d)(?!\.\d)`;
const V4_PORTED = new RegExp(String.raw`(?<!\d)(?<!\d\.)(${V4_PRIVATE})(?!\d)`, "g");
const V4_ARPA = /(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})\.in-addr\.arpa/gi;
const IS_V4_PRIVATE = new RegExp(`^${V4_PRIVATE}$`);
const V6_ADDR = String.raw`(?<![0-9a-f:])(?<plain6>${V6_PRIVATE}:(?=[0-9a-f:])[0-9a-f:]*(?:${DOTTED})?)(?:%[A-Za-z0-9_~-]+)?(?![0-9a-f:]|\.\d)`;
const V6_PRIVATE_ADDR = new RegExp(V6_ADDR, "i");
const V6_GLUED = new RegExp(`(?<=[0-9a-f:])${V6_PRIVATE}:(?=[0-9a-f:])`, "i");
const V6_PRIVATE_LAST = new RegExp(`${V6_PRIVATE}$`, "i");
const HEX_COLONS = /[0-9a-f:]+(?:\.\d{1,3}){0,3}/gi;
// Take a dotted tail with its prefix so a global IPv6 address can be kept whole.
const V6_DOTTED = String.raw`(?<![0-9a-f:])(?<prefix6>[0-9a-f:]{0,38}:)(?<tail4>${DOTTED})(?!\d|\.\d|\.in-addr\.arpa)`;
// A full ip6.arpa nibble name: 32 nibbles, lowest first.
const ARPA6 = /(?<ptr6>(?:[0-9a-f]\.){32})(?<arpa6>ip6\.arpa)/gi;
// A ::ffff: (mapped) or 64:ff9b:: (NAT64) address ending in hex; the value decides which. Each open
// stretch is capped at 39 characters, the longest IPv6 text, so a long run fails fast.
// A colon after the last group ends the address unless a hex digit or a second colon follows it.
const V6_MAPPED = String.raw`(?<![0-9a-f:])(?<mapped6>[0-9a-f:]{0,39}:(?:ffff|ff9b:[0-9a-f:]{0,39}):[0-9a-f]{1,4}:(?:[0-9a-f]{1,4}|:))(?:%[A-Za-z0-9_~-]+)?(?![0-9a-f]|:[0-9a-f:]|\.\d)`;
// One pass keeps numbering in text order across equivalent spellings.
const ADDRESSES = new RegExp([V6_ADDR, V6_DOTTED, V6_MAPPED, ARPA6.source, V4_ANY].join("|"), "gi");
// The last 32 bits of a ::ffff: or ::ffff:0: form, and of any form under 64:ff9b:, in hex or dotted.
// A closing "::" stands for a last group of zero.
const V4_IN_MAPPED = /:ffff:(?:0{1,4}:)?(?:([0-9a-f]{1,4}):([0-9a-f]{1,4}|:)|(\d{1,3}(?:\.\d{1,3}){3}))(?![0-9a-f]|:[0-9a-f:]|\.\d)/gi;
const V4_IN_NAT64 = /64:ff9b:[0-9a-f:]{0,39}?:(?:([0-9a-f]{1,4}):([0-9a-f]{1,4}|:)|(\d{1,3}(?:\.\d{1,3}){3}))(?![0-9a-f]|:[0-9a-f:]|\.\d)/gi;
const BLOB_BLOCK = /[A-Za-z0-9+/= \t\r\n]+/g;
const BLOB = /[A-Za-z0-9+/]+={0,2}/g;
const BLOB_SPACE = /[ \t\r\n]+/g;
const PERCENT_RUN = /(?:%[0-9a-f]{2})+/gi;
const ESCAPE = /%[0-9a-f]{2}/gi;
// What a private address, reverse name or GUID field can hold: hex digits, dots, colons, hyphens,
// the letters of "in-addr.arpa" and "ip6.arpa", and the zero bytes of UTF-16, raw or percent-encoded.
const valueRun = (units: number): RegExp => new RegExp(String.raw`(?:[0-9a-f.:\-inrp\0]|%(?:00|2[de]|3[0-9a]|[46][1-69e]|[57][02])){1,${units}}`, "iy");
const VALUE_HEAD = [valueRun(VALUE_HEAD_UNITS), valueRun(2 * VALUE_HEAD_UNITS)];
const VALUE_RUN = [valueRun(VALUE_UNITS), valueRun(2 * VALUE_UNITS)];
const VALUE_MARK = /[.:]|%2e|%3a/i;
// Private-looking pieces with no rule about the text beside them. A dot or colon bounds every part
// but the last, so only the last is left open.
const OCTET = String.raw`(?:25[0-5]|2[0-4]\d|[01]?\d?\d)`;
const V4_PIECE = new RegExp(String.raw`(?:10\.${OCTET}|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.${OCTET}\.\d`);
const V4_ARPA_PIECE = /\d\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa/gi;
const V6_PIECE = new RegExp(`${V6_PRIVATE}:[0-9a-f:]`, "i");
// The high 16 bits of a private IPv4 address as one hex group, after a mapped or NAT64 prefix.
const V4_HIGH_GROUP = "(?:0?a[0-9a-f]{2}|ac1[0-9a-f]|c0a8|64[4-7][0-9a-f]|a9fe)";
const MAPPED_PIECE = new RegExp(`(?::ffff:(?:0{1,4}:)?|64:ff9b:(?:[0-9a-f]{0,4}:){0,6}?)${V4_HIGH_GROUP}:[0-9a-f:]`, "i");
const UTF16_BE = new TextDecoder("utf-16be", { ignoreBOM: true });
const SID = /(S-1-5-21-)(\d+)-(\d+)-(\d+)(?!\d)/gi;
const GUID_FIRST = /(?<![0-9a-z])[0-9a-f]{8}(?![0-9a-z])/gi;
const GUID_TYPED = /^\{([0-9a-f]{8})(?=-[0-9a-f]{4}-)/i;
// An alias begins and ends with a letter g to z, so text beside it never reads as part of an address.
const ALIAS_EDGES = /^[g-z](?:.*[g-z])?$/i;
const SAFE_TOKEN = /^[^\s=]{1,128}$/;
const SAFE_ALIAS = /^[A-Za-z0-9._-]{1,128}$/;

// *--- Types ---*

type Obj = Record<string, unknown>;
export type FetchInit = {
  method: string;
  headers: Record<string, string>;
  body: string;
  signal: AbortSignal;
  redirect: "error";
  tls: { rejectUnauthorized: true; ca?: string };
};
export type FetchFn = (url: string, init: FetchInit) => Promise<Response>;

export interface Deps {
  fetch: FetchFn;
  env: Record<string, string | undefined>;
  now: () => number;
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  // Tests can lower the default ceiling without adding a CLI option.
  decodeWorkLimit?: number;
}

export interface Options {
  replay?: string;
  out?: string;
  minLevel: number;
  include: string[];
  cap: number;
  lookbackHours: number;
  windowEnd?: bigint;
  agents: Set<string>;
  redact: boolean;
  aliases: [string, string][];
  reconDelta?: string;
  source: string;
  url?: string;
  passwordFile?: string;
  caFile?: string;
}

interface Rec {
  id: string | null;
  ts: string;
  micros: bigint;
  src: Obj;
  level: number | null;
  ruleId: string | null;
  agent: string | null;
  description: string | null;
}

interface Det { micros: bigint; det: Obj }
interface Pipeline { collector_ok: boolean; agents_reporting: number; last_event_seen: string | null }
interface Recon { markdown: string; baseline: string | null; changes: unknown[] }

class UsageError extends Error {}
class RunError extends Error {}

// *--- Helper Functions ---*

const obj = (v: unknown): Obj | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : null);

function at(v: unknown, ...path: string[]): unknown {
  let cur = v;
  for (const k of path) {
    const o = obj(cur);
    if (!o) return undefined;
    cur = o[k];
  }
  return cur;
}

/** A non-empty string, or null: numbers and booleans become text, "-" and blanks mean null. */
function text(v: unknown): string | null {
  const s = typeof v === "number" || typeof v === "boolean" ? String(v) : v;
  if (typeof s !== "string") return null;
  const t = s.trim();
  return t === "" || t === "-" ? null : s;
}

/** A strict non-negative integer from a number or a string of digits. */
function int(v: unknown): number | null {
  if (typeof v === "number") return Number.isSafeInteger(v) && v >= 0 ? v : null;
  return typeof v === "string" && /^\d{1,15}$/.test(v) ? Number(v) : null;
}

const port = (v: unknown): number | null => {
  const n = int(v);
  return n !== null && n <= 65535 ? n : null;
};
const pid = int;

function bool(v: unknown): boolean | null {
  if (typeof v === "boolean") return v;
  const s = text(v)?.toLowerCase();
  return s === "true" ? true : s === "false" ? false : null;
}

function guid(v: unknown): string | null {
  const s = text(v)?.trim();
  if (!s) return null;
  const bare = s.replace(/^\{|\}$/g, "");
  return /^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$/.test(bare) ? `{${bare}}` : null;
}

function pick<T>(cands: unknown[], conv: (v: unknown) => T | null): T | null {
  for (const c of cands) {
    const r = conv(c);
    if (r !== null) return r;
  }
  return null;
}

function strList(v: unknown): string[] {
  const items = Array.isArray(v) ? v : v === undefined ? [] : [v];
  return items.map(text).filter((s): s is string => s !== null);
}

/** Wazuh writes +0000; the schema wants +00:00. Digits beyond microseconds are cut. */
function normalizeInstant(s: string): string {
  return s.replace(/([+-]\d{2})(\d{2})$/, "$1:$2").replace(/(\.\d{6})\d+/, "$1");
}

/** Formats UTC instants with a nonnegative fractional part even before the epoch. */
function fmtMicros(m: bigint): string {
  const fraction = (m % 1_000_000n + 1_000_000n) % 1_000_000n;
  const base = new Date(Number((m - fraction) / 1000n)).toISOString().slice(0, 19);
  const frac = fraction.toString().padStart(6, "0").replace(/0+$/, "");
  return `${base}${frac ? `.${frac}` : ""}Z`;
}

const ceilSecond = (m: bigint): bigint => ((m + 999_999n) / 1_000_000n) * 1_000_000n;
const floorMillisecond = (m: bigint): bigint => m - (m % 1000n + 1000n) % 1000n;
const hostOf = (u: URL): string => u.host;

function errCode(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && /^[A-Za-z_]{1,40}$/.test(code)) return code;
  return e instanceof Error && /^[A-Za-z]{1,40}$/.test(e.name) ? e.name : "error";
}

// *--- Field Mapping ---*

function parseRecord(hit: unknown): Rec | null {
  const h = obj(hit);
  if (!h) return null;
  const src = obj(h._source) ?? h;
  const raw = text(src["@timestamp"]) ?? text(src.timestamp);
  if (raw === null) return null;
  const ts = normalizeInstant(raw);
  const micros = instantMicros(ts);
  if (micros === null) return null;
  const level = int(at(src, "rule", "level"));
  return {
    id: text(src.id) ?? text(h._id),
    ts,
    micros,
    src,
    level: level !== null && level <= 16 ? level : null,
    ruleId: text(at(src, "rule", "id")),
    agent: text(at(src, "agent", "name")),
    description: text(at(src, "rule", "description")),
  };
}

/** A record with every field a detection needs. */
type UsableRec = Rec & { id: string; level: number; ruleId: string; agent: string; description: string };

const usable = (r: Rec): r is UsableRec => r.id !== null && r.level !== null && r.ruleId !== null && r.agent !== null && r.description !== null;

function hashes(v: unknown): Obj | null {
  const s = text(v);
  if (s === null) return null;
  const out: Obj = { md5: null, sha1: null, sha256: null, imphash: null };
  const want: Record<string, [string, number]> = { MD5: ["md5", 32], SHA1: ["sha1", 40], SHA256: ["sha256", 64], IMPHASH: ["imphash", 32] };
  for (const part of s.split(",")) {
    const i = part.indexOf("=");
    const spec = i < 0 ? undefined : want[part.slice(0, i).trim().toUpperCase()];
    const val = part.slice(i + 1).trim().toLowerCase();
    if (spec && new RegExp(`^[0-9a-f]{${spec[1]}}$`).test(val)) out[spec[0]] = val;
  }
  return out;
}

/** The one Sysmon group for the event, or null when the channel or a required field is missing. */
function sysmonBlock(ed: Obj, channel: string | null, eventId: string | null): Obj | null {
  if (!channel || !/sysmon/i.test(channel) || eventId === null || !Object.hasOwn(SYSMON_GROUP, eventId)) return null;
  const image = text(ed.image);
  if (image === null) return null;
  const base = { image, process_id: pid(ed.processId), process_guid: guid(ed.processGuid), user: text(ed.user) };
  switch (eventId) {
    case "1":
      return {
        process_create: {
          image, command_line: text(ed.commandLine), parent_image: text(ed.parentImage), parent_command_line: text(ed.parentCommandLine),
          process_id: base.process_id, parent_process_id: pid(ed.parentProcessId), process_guid: base.process_guid,
          parent_process_guid: guid(ed.parentProcessGuid), user: base.user, integrity_level: text(ed.integrityLevel),
          current_directory: text(ed.currentDirectory), hashes: hashes(ed.hashes),
        },
      };
    case "3":
      return { network_connect: { ...base, initiated: bool(ed.initiated), source_hostname: text(ed.sourceHostname), destination_hostname: text(ed.destinationHostname) } };
    case "11": {
      const target = text(ed.targetFilename);
      return target === null ? null : { file_create: { ...base, target_filename: target } };
    }
    case "13": {
      const target = text(ed.targetObject);
      return target === null ? null : { registry_value_set: { ...base, event_type: text(ed.eventType), target_object: target, details: text(ed.details) } };
    }
    default: {
      const name = text(ed.queryName);
      return name === null ? null : { dns_query: { ...base, query_name: name, query_status: text(ed.queryStatus), query_results: text(ed.queryResults) } };
    }
  }
}

function suricataBlock(data: Obj): Obj | null {
  const eventType = text(data.event_type);
  if (eventType === null || !SURICATA_EVENTS.has(eventType)) return null;
  const sev = int(at(data, "alert", "severity"));
  const action = text(at(data, "alert", "action"));
  const flow = data.flow_id;
  return {
    event_type: eventType,
    signature: text(at(data, "alert", "signature")),
    category: text(at(data, "alert", "category")),
    severity: sev !== null && sev >= 1 && sev <= 4 ? sev : null,
    action: action === "allowed" || action === "blocked" ? action : null,
    // A JSON number past 2^53 has already lost digits, so only a digit string or a safe integer is kept.
    flow_id: typeof flow === "string" ? (/^\d{1,20}$/.test(flow) ? flow : null) : typeof flow === "number" && Number.isSafeInteger(flow) && flow >= 0 ? String(flow) : null,
    app_proto: text(data.app_proto),
    http_hostname: text(at(data, "http", "hostname")),
    http_url: text(at(data, "http", "url")),
    http_user_agent: text(at(data, "http", "http_user_agent")),
    tls_sni: text(at(data, "tls", "sni")),
    dns_rrname: text(at(data, "dns", "rrname")),
  };
}

/** Maps one usable record to a v3 detection. */
export function toDetection(r: Rec): Obj {
  const data = obj(at(r.src, "data")) ?? {};
  const ed = obj(at(data, "win", "eventdata")) ?? {};
  const rawId = text(at(data, "win", "system", "eventID"));
  const eventId = rawId !== null && /^\d{1,5}$/.test(rawId) ? rawId : null;
  const sigId = text(at(data, "alert", "signature_id"));
  const suricataEngine = sigId !== null && text(data.event_type) === "alert";
  const engine = suricataEngine
    ? { name: "suricata", rule_id: sigId, rev: int(at(data, "alert", "rev")) }
    : { name: "wazuh", rule_id: r.ruleId, rev: null };
  const proto = pick([data.proto, ed.protocol], (v) => {
    const p = text(v)?.toLowerCase();
    return p !== undefined && /^[a-z0-9-]{1,16}$/.test(p) ? p : null;
  });
  const logon = eventId !== null && LOGON_EVENTS.has(eventId) ? int(ed.logonType) : null;
  return {
    level: r.level,
    description: r.description,
    rule_id: r.ruleId,
    agent: r.agent,
    mitre: strList(at(r.src, "rule", "mitre", "id")).filter((m) => /^T\d{4}(\.\d{3})?$/.test(m)),
    timestamp: r.ts,
    alert_id: r.id,
    tactic: strList(at(r.src, "rule", "mitre", "tactic")),
    groups: strList(at(r.src, "rule", "groups")),
    engine,
    src_ip: pick([data.srcip, data.src_ip, ed.ipAddress, ed.sourceIp], text),
    src_port: pick([data.srcport, data.src_port, ed.ipPort, ed.sourcePort], port),
    dst_ip: pick([data.dstip, data.dest_ip, ed.destinationIp], text),
    dst_port: pick([data.dstport, data.dest_port, ed.destinationPort], port),
    proto,
    subject_user: pick([ed.subjectUserName, data.srcuser], text),
    target_user: pick([ed.targetUserName, data.dstuser], text),
    logon_type: logon !== null && logon <= 13 ? logon : null,
    event_id: eventId,
    sysmon: suricataEngine ? null : sysmonBlock(ed, text(at(data, "win", "system", "channel")), eventId),
    suricata: suricataBlock(data),
  };
}

// *--- Options ---*

function numFlag(flag: string, v: string, min: number, max: number): number {
  if (!/^\d{1,5}$/.test(v) || Number(v) < min || Number(v) > max) throw new UsageError(`${flag} needs a whole number from ${min} to ${max}`);
  return Number(v);
}

/** Parses argv into Options; throws UsageError. Neither a flag name nor its value is ever echoed. */
export function parseArgs(argv: string[]): Options {
  const o: Options = { minLevel: 12, include: [], cap: 200, lookbackHours: 24, agents: new Set(), redact: false, aliases: [], source: "wazuh" };
  let stdout = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const eq = arg.indexOf("=");
    const name = arg.startsWith("--") && eq > 0 ? arg.slice(0, eq) : arg;
    if (name === "--password" || name === "--pass") throw new UsageError("the --password flag is not accepted: set WAZUH_INDEXER_PASS or use --password-file <path>");
    if (name === "--help" || name === "-h") throw new UsageError(USAGE);
    if (BOOL_FLAGS.has(name) && eq < 0) {
      if (name === "--stdout") stdout = true;
      else o.redact = true;
      continue;
    }
    if (!VALUE_FLAGS.has(name)) throw new UsageError(name.startsWith("--") ? "unknown flag" : "unexpected argument");
    let value: string | undefined;
    if (name !== arg) value = arg.slice(eq + 1);
    else {
      value = argv[++i];
      if (value === undefined || value.startsWith("--")) throw new UsageError(`${name} needs a value`);
    }
    switch (name) {
      case "--replay": o.replay = value; break;
      case "--out": o.out = value; break;
      case "--min-level": o.minLevel = numFlag(name, value, 0, 16); break;
      case "--cap": o.cap = numFlag(name, value, 1, MAX_RESULT_WINDOW); break;
      case "--agent": if (value.trim() === "") throw new UsageError("--agent needs a name"); o.agents.add(value); break;
      case "--source": if (value.trim() === "") throw new UsageError("--source needs a name"); o.source = value; break;
      case "--recon-delta": o.reconDelta = value; break;
      case "--url": o.url = value; break;
      case "--password-file": o.passwordFile = value; break;
      case "--ca-file": o.caFile = value; break;
      case "--include-rules": {
        const ids = value.split(",").map((s) => s.trim());
        if (ids.some((s) => s === "")) throw new UsageError("--include-rules needs a comma list of rule IDs");
        o.include = [...new Set(ids)];
        break;
      }
      case "--lookback": {
        const m = /^(\d{1,4})([hd])$/.exec(value);
        const hours = m ? Number(m[1]) * (m[2] === "d" ? 24 : 1) : 0;
        if (hours < 1 || hours > 8760) throw new UsageError("--lookback needs 1h to 8760h, written like 24h or 3d");
        o.lookbackHours = hours;
        break;
      }
      case "--window-end": {
        const m = instantMicros(value);
        if (m === null) throw new UsageError("--window-end needs an ISO 8601 instant");
        o.windowEnd = m;
        break;
      }
      case "--alias": {
        const parts = value.split("=");
        if (parts.length !== 2 || !SAFE_TOKEN.test(parts[0]) || !SAFE_ALIAS.test(parts[1])) throw new UsageError("--alias needs host=alias, the alias holding letters, digits, dot, dash or underscore");
        o.aliases.push([parts[0], parts[1]]);
        break;
      }
    }
  }
  if (stdout && o.out !== undefined) throw new UsageError("--out and --stdout cannot be combined");
  if (o.aliases.length && !o.redact) throw new UsageError("--alias needs --redact");
  if (o.replay !== undefined && (o.url !== undefined || o.passwordFile !== undefined || o.caFile !== undefined)) throw new UsageError("--url, --password-file and --ca-file apply to live mode only");
  checkAliases(o.aliases);
  return o;
}

function checkAliases(aliases: [string, string][]): void {
  const probe = makeRedactor([], new Set(), emptyTaken());
  aliases.forEach(([from, to], i) => {
    if (!ALIAS_EDGES.test(to)) throw new UsageError(`--alias #${i + 1}: the alias must begin and end with a letter g to z`);
    if (probe(to) !== to || to.search(SID) !== -1 || /(?<![0-9a-z])[0-9a-f]{8}(?=-)/i.test(to)) throw new UsageError(`--alias #${i + 1}: the alias looks like an address, SID or GUID`);
    aliases.forEach(([f2, t2], j) => {
      if (j === i) return;
      if (f2.toLowerCase() === from.toLowerCase() || t2.toLowerCase() === to.toLowerCase()) throw new UsageError(`--alias #${i + 1} repeats a source or an alias of --alias #${j + 1}`);
    });
    if (aliases.some(([f]) => to.toLowerCase().includes(f.toLowerCase()))) throw new UsageError(`--alias #${i + 1}: the alias holds an alias source`);
  });
}

// *--- Redaction ---*

interface Taken { v4: Set<number>; v6: Set<number>; sid: Set<number> }
const emptyTaken = (): Taken => ({ v4: new Set(), v6: new Set(), sid: new Set() });

function alloc(taken: Set<number>, max: number, what: string): number {
  for (let n = 1; n <= max; n++) {
    if (!taken.has(n)) {
      taken.add(n);
      return n;
    }
  }
  throw new RunError(`more than ${max} distinct ${what}, and an alias is never reused`);
}

function v4Value(d: string): number | null {
  const o = d.split(".").map(Number);
  return o.length === 4 && o.every((x) => x <= 255) ? o[0] * 16_777_216 + o[1] * 65536 + o[2] * 256 + o[3] : null;
}

/** The 128-bit value of an IPv6 address written without a zone, or null. */
function v6Value(t: string): bigint | null {
  let s = t.toLowerCase();
  const q = /(?<=:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (q) {
    const o = q.slice(1).map(Number);
    if (o.some((x) => x > 255)) return null;
    s = `${s.slice(0, q.index)}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parts = halves.map((h) => (h === "" ? [] : h.split(":")));
  const given = parts.flat();
  if (!given.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const gap = 8 - given.length;
  if (halves.length === 1 ? gap !== 0 : gap < 1) return null;
  const groups = halves.length === 1 ? given : [...parts[0], ...Array<string>(gap).fill("0"), ...parts[1]];
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(Number.parseInt(g, 16)), 0n);
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const v4Text = (n: number): string => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
const reversed = (dotted: string): string => dotted.split(".").reverse().join(".");
const isMapped = (v: bigint): boolean => v >> 32n === 0xffffn;
const isGlobal = (v: bigint): boolean => v >> 125n === 1n;
// The NAT64 well-known prefix 64:ff9b::/96 carries an IPv4 address in its last 32 bits.
const isNat64 = (v: bigint): boolean => v >> 32n === 0x64ff9bn << 64n;
const isV6Private = (v: bigint): boolean => new RegExp(`^${V6_PRIVATE}$`, "i").test((v >> 112n).toString(16).padStart(4, "0"));
const nibbles = (v: bigint): string => [...v.toString(16).padStart(32, "0")].reverse().join(".");
const fromNibbles = (name: string): bigint => BigInt(`0x${[...name.replaceAll(".", "")].reverse().join("")}`);
/** The embedded IPv4 of a mapped or NAT64 value when it is private, as a number, else null. */
function embeddedPrivate(v: bigint): number | null {
  if (!isMapped(v) && !isNat64(v)) return null;
  const n = Number(v & 0xffffffffn);
  return IS_V4_PRIVATE.test(v4Text(n)) ? n : null;
}

/** One mapping per run: aliases, SIDs, GUID first fields, then private addresses, in that order. */
function makeRedactor(aliases: [string, string][], guidPrefixes: Set<string>, taken: Taken): (s: string) => string {
  const literals = aliases.map(([from, to]): [RegExp, string] => [new RegExp(`(?<![A-Za-z0-9_-])${escapeRe(from)}(?![A-Za-z0-9_-])`, "gi"), to]);
  const v4 = new Map<number, number>();
  const v6 = new Map<string, number>();
  const sids = new Map<string, number>();
  const alias4 = (value: number): number => {
    let alias = v4.get(value);
    if (alias === undefined) {
      alias = alloc(taken.v4, 254, "private IPv4 addresses");
      v4.set(value, alias);
    }
    return alias;
  };
  const alias6 = (key: string): number => {
    let alias = v6.get(key);
    if (alias === undefined) {
      alias = alloc(taken.v6, 0xffff, "private IPv6 addresses");
      v6.set(key, alias);
    }
    return alias;
  };
  // The alias value of a private address given as a number, or null when it is not private.
  // A mapped or NAT64 address keeps its prefix and its embedded IPv4 address takes its plain alias.
  const aliasOf = (v: bigint): bigint | null => {
    const inner = embeddedPrivate(v);
    if (inner !== null) return (v & ~0xffffffffn) | BigInt(DOC4_BASE + alias4(inner));
    if (isMapped(v) || isNat64(v)) return null;
    return isV6Private(v) ? DOC6_BASE + BigInt(alias6(v.toString())) : null;
  };
  /** Keeps the input address form where it carries a prefix or reverse-lookup suffix. */
  const rewriteAddress = (m: RegExpMatchArray): string => {
    if (m.groups === undefined) return m[0];
    const { plain6, prefix6, tail4, mapped6, ptr6, arpa6, plain4, ptr4, arpa4 } = m.groups;
    if (plain6 !== undefined) {
      // A trailing single colon can be sentence punctuation.
      const tail = /[^:]:$/.test(plain6) ? ":" : "";
      const body = tail ? plain6.slice(0, -1) : plain6;
      const value = v6Value(body);
      const key = value === null ? `text:${body.toLowerCase()}` : value.toString();
      return `2001:db8::${alias6(key).toString(16)}${tail}`;
    }
    if (tail4 !== undefined) {
      const v = v6Value(m[0]);
      if (v !== null && isGlobal(v)) return m[0];
      const n = v4Value(tail4);
      return n !== null && IS_V4_PRIVATE.test(tail4) ? `${prefix6}192.0.2.${alias4(n)}` : m[0];
    }
    if (mapped6 !== undefined) {
      const text = m.input ?? m[0];
      const at = m.index ?? 0;
      const end = at + mapped6.length;
      // A glued label stays as it is, and the address after it is rewritten.
      for (const from of addressStarts(text, at, end)) {
        const v = v6Value(text.slice(from, end));
        if (v === null || (!isMapped(v) && !isNat64(v))) continue;
        const out = aliasOf(v);
        if (out === null) return m[0];
        // A zone index is not part of the address, so it is not written back.
        return `${text.slice(at, from)}${isNat64(out) ? "64:ff9b::" : "::ffff:"}${((out >> 16n) & 0xffffn).toString(16)}:${(out & 0xffffn).toString(16)}`;
      }
      return m[0];
    }
    if (ptr6 !== undefined) {
      const out = aliasOf(fromNibbles(ptr6));
      return out === null ? m[0] : `${nibbles(out)}.${arpa6}`;
    }
    const v4 = ptr4 === undefined ? plain4 : reversed(ptr4);
    const n = v4Value(v4);
    if (n === null || !IS_V4_PRIVATE.test(v4)) return m[0];
    const alias = alias4(n);
    return ptr4 === undefined ? `192.0.2.${alias}` : `${alias}.2.0.192${arpa4}`;
  };
  return (s) => {
    let t = s;
    for (const [re, to] of literals) t = t.replace(re, () => to);
    t = t.replace(SID, (m, head: string, a: string, b: string, c: string) => {
      if (a === "0" && b === "0") return m;
      const key = [a, b, c].map((x) => x.replace(/^0+(?=\d)/, "")).join("-");
      if (!sids.has(key)) sids.set(key, alloc(taken.sid, Number.MAX_SAFE_INTEGER, "account SIDs"));
      return `${head}0-0-${sids.get(key)}`;
    });
    if (guidPrefixes.size) t = t.replace(GUID_FIRST, (m) => guidPrefixes.has(m.toLowerCase()) ? "00000000" : m);
    const parts: string[] = [];
    let end = 0;
    for (const m of t.matchAll(ADDRESSES)) {
      parts.push(t.slice(end, m.index), rewriteAddress(m));
      end = m.index + m[0].length;
    }
    return parts.length ? parts.join("") + t.slice(end) : t;
  };
}

function mapStrings(v: unknown, f: (s: string) => string): unknown {
  if (typeof v === "string") return f(v);
  if (Array.isArray(v)) return v.map((x) => mapStrings(x, f));
  const o = obj(v);
  return o ? Object.fromEntries(Object.entries(o).map(([k, x]) => [k, mapStrings(x, f)])) : v;
}

/**
 * Skips a label glued before an address, as in `src:` or `addr:`: a first group that ends a
 * longer word, and a single leading colon. Neither can be part of the address.
 */
function afterLabel(s: string, at: number, end: number): number {
  let a = at;
  if (a > 0 && /[g-z_]/i.test(s[a - 1])) {
    const colon = s.indexOf(":", a);
    if (colon >= 0 && colon < end) a = colon;
  }
  return s[a] === ":" && s[a + 1] !== ":" ? a + 1 : a;
}

/** Reads hex-and-colon text as an IPv6 address when it is no longer than one. */
const v6At = (s: string, from: number, end: number): bigint | null => end - from <= 45 ? v6Value(s.slice(from, end)) : null;

/**
 * Where a mapped address to rewrite can begin in hex-and-colon text: at its start, after a glued
 * label, and, when the whole text is no address, after a first group, which is then a label as
 * in `dc:`. Used only to rewrite, never to keep text as it is.
 * SECURITY: a first group that ends in a private prefix is never dropped as a label.
 */
function addressStarts(s: string, at: number, end: number): number[] {
  const starts = [at];
  const labelled = afterLabel(s, at, end);
  if (labelled !== at) starts.push(labelled);
  const colon = s.indexOf(":", at);
  if (colon > at && colon + 1 < end && v6At(s, at, end) === null && !V6_PRIVATE_LAST.test(s.slice(at, colon))) starts.push(colon + 1);
  return starts;
}

/** Checks the whole IPv6 address before classifying an embedded IPv4 spelling. */
function inGlobal(s: string, at: number, end: number): boolean {
  if (s[end] === "." && /\d/.test(s[end + 1] ?? "")) return false;
  let a = at;
  while (a > 0 && /[0-9a-f:]/i.test(s[a - 1])) {
    if (end - a >= 45) return false;
    a--;
  }
  const v = v6Value(s.slice(a, end));
  return v !== null && isGlobal(v);
}

/** Explains which kind of private value remains without quoting it. */
function plainLeftover(s: string, guidPrefixes: Set<string>): string | null {
  // SECURITY: a decoded GUID first field can stand alone without punctuation.
  if (guidPrefixes.size) {
    for (const [first] of s.matchAll(GUID_FIRST)) if (guidPrefixes.has(first.toLowerCase())) return "a Sysmon GUID first field";
  }
  // The address and SID patterns require punctuation that most decoded views lack.
  if (!/[.:-]/.test(s)) return null;
  for (const m of s.matchAll(V4_ARPA)) {
    const fwd = reversed(m[1]);
    if (v4Value(fwd) !== null && IS_V4_PRIVATE.test(fwd)) return "a private IPv4 address in a reverse-lookup name";
  }
  for (const m of s.matchAll(ARPA6)) {
    const v = fromNibbles(m[1]);
    if (embeddedPrivate(v) !== null || (!isMapped(v) && !isNat64(v) && isV6Private(v))) return "a private IPv6 address in a reverse-lookup name";
  }
  for (const re of [V4_IN_MAPPED, V4_IN_NAT64]) {
    for (const m of s.matchAll(re)) {
      const n = m[3] === undefined ? Number.parseInt(m[1], 16) * 65536 + (m[2] === ":" ? 0 : Number.parseInt(m[2], 16)) : v4Value(m[3]);
      if (n !== null && IS_V4_PRIVATE.test(v4Text(n)) && !inGlobal(s, m.index, m.index + m[0].length)) return "a private IPv4 address in an IPv4-mapped or NAT64 address";
    }
  }
  // A reverse name of a public address may start like a private one; it is not an address.
  const masked = s.replace(V4_ARPA, (m) => " ".repeat(m.length));
  for (const m of masked.matchAll(V4_PORTED)) {
    if (v4Value(m[1]) !== null && !inGlobal(masked, m.index, m.index + m[0].length)) return "a private IPv4 address";
  }
  for (const m of s.matchAll(SID)) if (!(m[2] === "0" && m[3] === "0")) return "an account SID";
  if (V6_PRIVATE_ADDR.test(s)) return "a private IPv6 address";
  for (const [run] of s.matchAll(HEX_COLONS)) {
    if (!V6_GLUED.test(run)) continue;
    const v = run.length <= 45 ? v6Value(run) : null;
    // Inside a global (2000::/3) address the group is only a group.
    // SECURITY: only a whole run vouches. Text after a label that reads as a global address can
    // as well be numbers before a private address, so it is never vouched for.
    if (v === null || !isGlobal(v)) return "a private IPv6 address run into the text before it";
  }
  return null;
}

/**
 * Finds private-looking pieces wherever they sit, with no rule about the text beside them.
 * SECURITY: joining a split base64 payload puts a neighbouring word's decoded bytes directly beside
 * the value, and those bytes cannot be told from the value's own digits, so the boundary rules of
 * plainLeftover do not hold in text decoded from a joined run.
 */
function loosePieces(guidPrefixes: Set<string>): StringCheck {
  const guid = guidPrefixes.size ? new RegExp([...guidPrefixes].join("|"), "i") : null;
  return (s) => {
    if (guid?.test(s)) return "text that holds a Sysmon GUID first field";
    if (!/[.:]/.test(s)) return null;
    if (V4_PIECE.test(s)) return "text that looks like a private IPv4 address";
    for (const m of s.matchAll(V4_ARPA_PIECE)) {
      const fwd = `${m[3]}.${m[2]}.${m[1]}.0`;
      if (v4Value(fwd) !== null && IS_V4_PRIVATE.test(fwd)) return "text that looks like a private IPv4 address in a reverse-lookup name";
    }
    if (MAPPED_PIECE.test(s)) return "text that looks like a private IPv4 address in an IPv4-mapped or NAT64 address";
    if (V6_PIECE.test(s)) return "text that looks like a private IPv6 address";
    return null;
  };
}

// *--- Encoded Output Checks ---*

type StringCheck = (s: string) => string | null;
type Span = [start: number, end: number];
// How a view is read. "strict": under the boundary rules of plain text. "loose": decoded from a
// base64 run joined across whitespace, or from such text, so the loose check reads it too.
type Reading = "strict" | "loose";

/**
 * Keeps individual runs and joined runs because an encoded block can sit inside prose. With
 * `spanning`, the flag marks a joined run that crosses whitespace.
 */
function* base64Runs(s: string, changed: Span[] | undefined, spanning: boolean): Generator<[run: string, joined: boolean]> {
  let next = 0;
  const overlaps = (start: number, end: number): boolean => {
    if (!changed) return true;
    // Touching counts: a run that starts where a decoded span ends was glued to that span's
    // escape digits in the raw text, so this view is the only one that shows it whole.
    while (next < changed.length && changed[next][1] < start) next++;
    return next < changed.length && changed[next][0] <= end;
  };
  for (const block of s.matchAll(BLOB_BLOCK)) {
    const raw = block[0].trim();
    const index = block.index + block[0].length - block[0].trimStart().length;
    const joined = raw.replace(BLOB_SPACE, "");
    // A percent-decoded view should only add a layer to blocks touched by that decoding.
    const readJoined = joined.length < raw.length && overlaps(index, index + raw.length);
    for (const part of raw.matchAll(BLOB)) {
      const start = index + part.index;
      if (part[0].length >= BLOB_MIN && overlaps(start, start + part[0].length)) yield [part[0], false];
    }
    if (!readJoined) continue;
    // Where each whitespace gap falls in the joined text; the last entry is its end.
    const gaps: number[] = [];
    if (spanning) {
      let at = 0;
      for (const piece of raw.split(BLOB_SPACE)) {
        at += piece.length;
        gaps.push(at);
      }
    }
    let gap = 0;
    for (const run of joined.matchAll(BLOB)) {
      if (run[0].length < BLOB_MIN) continue;
      while (gap < gaps.length && gaps[gap] <= run.index) gap++;
      yield [run[0], gap < gaps.length && gaps[gap] < run.index + run[0].length];
    }
  }
}

/** Turns a string with percent runs into bytes: literal text as UTF-8, each run as its raw bytes. */
function percentBytes(s: string): Buffer {
  const parts: Buffer[] = [];
  let last = 0;
  for (const match of s.matchAll(PERCENT_RUN)) {
    const index = match.index ?? 0;
    parts.push(Buffer.from(s.slice(last, index), "utf8"), Buffer.from(match[0].replaceAll("%", ""), "hex"));
    last = index + match[0].length;
  }
  parts.push(Buffer.from(s.slice(last), "utf8"));
  return Buffer.concat(parts);
}

/**
 * The bytes of text with its percent escapes decoded, and for each offset that directly follows
 * a decoded escape, where that escape's two hex digits stand in the text.
 */
function decodedEscapes(s: string): { bytes: Buffer; digits: Map<number, number> } {
  const parts: Buffer[] = [];
  const digits = new Map<number, number>();
  let last = 0;
  let size = 0;
  for (const m of s.matchAll(ESCAPE)) {
    const plain = Buffer.from(s.slice(last, m.index), "utf8");
    parts.push(plain, Buffer.from([Number.parseInt(m[0].slice(1), 16)]));
    size += plain.length + 1;
    digits.set(size, m.index + 1);
    last = m.index + 3;
  }
  parts.push(Buffer.from(s.slice(last), "utf8"));
  return { bytes: Buffer.concat(parts), digits };
}

/** The border table of a byte pattern, so a search for it reads each byte of the text once. */
function borders(pattern: Buffer): Int32Array {
  const table = new Int32Array(pattern.length);
  for (let i = 1, k = 0; i < pattern.length; i++) {
    while (k > 0 && pattern[i] !== pattern[k]) k = table[k - 1];
    if (pattern[i] === pattern[k]) k++;
    table[i] = k;
  }
  return table;
}

/** Calls `hit` with each offset where the pattern begins in the bytes, until one returns true. */
function someMatch(bytes: Buffer, pattern: Buffer, table: Int32Array, hit: (at: number) => boolean): boolean {
  for (let i = 0, k = 0; i < bytes.length; i++) {
    while (k > 0 && bytes[i] !== pattern[k]) k = table[k - 1];
    if (bytes[i] === pattern[k]) k++;
    if (k < pattern.length) continue;
    if (hit(i + 1 - k)) return true;
    k = table[k - 1];
  }
  return false;
}

/** The text a sticky pattern matches from one position, or none. */
function startingAt(re: RegExp, s: string, from: number): string {
  re.lastIndex = from;
  return re.exec(s)?.[0] ?? "";
}

/** Reads each text representation at both UTF-16 byte alignments. */
function* decodings(bytes: Buffer): Generator<string> {
  yield bytes.toString("utf8");
  for (let alignment = 0; alignment < 2; alignment++) {
    const aligned = bytes.subarray(alignment, bytes.length - ((bytes.length - alignment) & 1));
    yield aligned.toString("utf16le");
    yield UTF16_BE.decode(aligned);
  }
}

/** Counts the original text that contributes to the ceiling, including object keys. */
function textLength(v: unknown): number {
  if (typeof v === "string") return v.length;
  if (Array.isArray(v)) return v.reduce<number>((length, x) => length + textLength(x), 0);
  const o = obj(v);
  let length = 0;
  if (o) {
    for (const [key, x] of Object.entries(o)) length += key.length + textLength(x);
  }
  return length;
}

/** Sets a floor for small intakes and lets tests lower the resulting ceiling. */
function decodingCeiling(length: number, lowerLimit?: number): number {
  const work = Math.max(DECODE_WORK_FLOOR, DECODE_WORK_PER_CHAR * length);
  return lowerLimit !== undefined && Number.isSafeInteger(lowerLimit) ? Math.min(work, lowerLimit) : work;
}

/**
 * Shares one work ceiling across every original string and its decoded views. With `pieces`, text
 * decoded from a base64 run joined across whitespace, and every view decoded from that text, is
 * also read by `pieces`, and `literals` are the exact strings `check` refuses. Without `pieces`,
 * the reads and the work charged are unchanged.
 */
function encodedReader(check: StringCheck, remaining: number, refuseOversized: boolean, pieces?: StringCheck, literals: string[] = []): StringCheck {
  const workLimit = "encoded text exceeds the decoding work limit";
  /** Takes units from the work ceiling. True once more than the ceiling is spent. */
  const spent = (units: number): boolean => {
    remaining -= units;
    return remaining < 0;
  };
  // A literal can begin at an escape's first hex digit or at its second, and as UTF-16LE at its
  // second. What follows the escape is then the rest of the literal.
  const isHex = (b: number): boolean => (b >= 0x30 && b <= 0x39) || ((b | 0x20) >= 0x61 && (b | 0x20) <= 0x66);
  const tails = [...new Set(literals)].flatMap((text) => {
    const narrow = Buffer.from(text, "utf8");
    return ([[narrow, 2], [narrow, 1], [Buffer.from(text, "utf16le"), 1]] as const)
      .filter(([bytes, lead]) => bytes.length > lead && bytes.subarray(0, lead).every(isHex))
      .map(([bytes, lead]) => ({ text, lead: bytes.subarray(0, lead), rest: bytes.subarray(lead), table: borders(bytes.subarray(lead)) }));
  });
  /** Reads text that starts clean after a "%" as it stands. It is not decoded again. */
  const reread = (s: string): string | null => {
    if (!pieces) return null;
    // SECURITY: charge for both scans before running them.
    if (spent(2 * s.length)) return workLimit;
    const found = check(s) ?? pieces(s);
    return found ? `${found} inside encoded text` : null;
  };
  /** Checks the last decoded view as plain text to end the walk after four encodings. */
  const visit = (s: string, depth: number, changed?: Span[], reading: Reading = "strict"): string | null => {
    const loose = reading !== "strict";
    // SECURITY: charge for each view before scanning it to bound aggregate work.
    if (spent(s.length)) return workLimit;
    const found = check(s);
    if (found) return depth === 0 ? found : `${found} inside encoded text`;
    if (loose && pieces) {
      // SECURITY: the second scan of a loose view is charged like the first.
      if (spent(s.length)) return workLimit;
      const piece = pieces(s);
      if (piece) return `${piece} inside encoded text`;
    }
    if (depth === DECODE_DEPTH) return null;

    if (/%[0-9a-f]{2}/i.test(s)) {
      // SECURITY: charge for replacing percent runs and recording spans before visiting the result.
      if (spent(s.length)) return workLimit;
      const spans: Span[] = [];
      let removed = 0;
      const decoded = s.replace(PERCENT_RUN, (run: string, index: number) => {
        const plain = Buffer.from(run.replaceAll("%", ""), "hex").toString("utf8");
        spans.push([index - removed, index - removed + plain.length]);
        removed += run.length - plain.length;
        return plain;
      });
      const problem = visit(decoded, depth + 1, spans, reading);
      if (problem) return problem;

      // SECURITY: read the percent-decoded bytes as UTF-16 too, so wide text cannot pass as bytes.
      if (spent(s.length)) return workLimit;
      const bytes = percentBytes(s);
      let first = true;
      for (const view of decodings(bytes)) {
        if (first) {
          first = false; // The UTF-8 view was visited above with its spans.
          continue;
        }
        if (!view) continue;
        const wide = visit(view, depth + 1, undefined, reading);
        if (wide) return wide;
      }

      if (loose) {
        // SECURITY: a neighbour's bytes can end in "%" or "%" and a hex digit, which turns the
        // first characters of a value into an escape. Read each escape once more as its two
        // characters followed by the text after it. Only the start of that text differs from
        // what the views above show: as bytes, and as UTF-16LE from the second character when
        // a zero byte follows it. Every other UTF-16 pairing is already in those views. So a
        // new hit starts at one of the two characters, and the text read ends at the first
        // character no address, name or GUID field can hold. A literal has any characters and
        // any length, so the rest of it is searched for in the decoded bytes, and a match
        // counts where it directly follows an escape whose digits begin the literal.
        if (tails.length && s.includes("%")) {
          const { bytes, digits } = decodedEscapes(s);
          for (const tail of digits.size ? tails : []) {
            // SECURITY: the search reads each byte once whatever the literal repeats, and that work is charged.
            if (spent(bytes.length)) return workLimit;
            const begins = (at: number): boolean => {
              const from = digits.get(at);
              return from !== undefined && tail.lead.every((b, i) => s.charCodeAt(from + 2 - tail.lead.length + i) === b);
            };
            const found = someMatch(bytes, tail.rest, tail.table, begins) ? check(tail.text) : null;
            if (found) return `${found} inside encoded text`;
          }
        }
        for (const hit of s.matchAll(ESCAPE)) {
          const from = hit.index + 1;
          // SECURITY: both matches below stop after a fixed count, and the text kept is charged.
          if (spent(8)) return workLimit;
          const zero = s.charCodeAt(from + 2) === 0 || s.startsWith("%00", from + 2);
          const head = startingAt(VALUE_HEAD[zero ? 1 : 0], s, from);
          if (head.length < 6) continue;
          const raw = VALUE_MARK.test(head) ? startingAt(VALUE_RUN[zero ? 1 : 0], s, from) : head;
          if (spent(raw.length)) return workLimit;
          const kept = percentBytes(raw);
          const wide = zero ? kept.subarray(1, kept.length - ((kept.length - 1) & 1)).toString("utf16le") : "";
          const again = reread(kept.toString("utf8")) ?? (wide ? reread(wide) : null);
          if (again) return again;
        }
      }
    }

    // A run read under the boundary rules is read again when it comes back joined across whitespace.
    const seen = new Map<string, boolean>();
    for (const [run, joined] of base64Runs(s, changed, pieces !== undefined)) {
      const next: Reading = loose ? reading : joined ? "loose" : "strict";
      const before = seen.get(run);
      if (before === true || (before === false && next === "strict")) continue;
      seen.set(run, next !== "strict");
      // SECURITY: cap decode allocation. Only redaction and diagnostic scrubbing require coverage of every run.
      if (run.length > BLOB_MAX) {
        if (refuseOversized) return "a base64 run exceeds the size limit";
        continue;
      }
      // A run may start in adjacent text, shifting the base64 groups by up to three characters.
      for (let offset = 0; offset < 4; offset++) {
        // SECURITY: charge for the byte decode and five text conversions before allocating them.
        if (spent(3 * (run.length - offset))) return workLimit;
        const bytes = Buffer.from(run.slice(offset), "base64");
        for (const decoded of decodings(bytes)) {
          if (!decoded) continue;
          const problem = visit(decoded, depth + 1, undefined, next);
          if (problem) return problem;
        }
      }
    }
    return null;
  };
  return (root) => visit(root, 0);
}

/** Locates the first refused string without putting a rejected key in its path. */
function findString(v: unknown, path: string, check: StringCheck): { path: string; why: string } | null {
  if (typeof v === "string") {
    const why = check(v);
    return why ? { path, why } : null;
  }
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) {
      const r = findString(x, `${path}[${i}]`, check);
      if (r) return r;
    }
    return null;
  }
  const o = obj(v);
  if (o) {
    for (const [k, x] of Object.entries(o)) {
      const why = check(k);
      if (why) return { path: `${path || "intake"} (object key)`, why };
      const r = findString(x, path ? `${path}.${k}` : k, check);
      if (r) return r;
    }
  }
  return null;
}

/** Rewrites plain text with one mapping and keeps the GUID prefixes for the output check. */
function rewriteIntake(doc: Obj, aliases: [string, string][]): { out: Obj; prefixes: Set<string> } {
  const json = JSON.stringify(doc);
  const taken = emptyTaken();
  for (const m of json.matchAll(/(?<![\d.])192\.0\.2\.(\d{1,3})(?![\d.])/g)) taken.v4.add(Number(m[1]));
  for (const m of json.matchAll(/(?<![\d.])(\d{1,3})\.2\.0\.192\.in-addr\.arpa/gi)) taken.v4.add(Number(m[1]));
  // Reserve a documentation value wherever it sits: a plain or mapped address, or a nibble name.
  const reserve6 = (v: bigint | null): void => {
    if (v === null) return;
    if (v > DOC6_BASE && v - DOC6_BASE <= 0xffffn) taken.v6.add(Number(v - DOC6_BASE));
    const low = Number(v & 0xffffffffn);
    if ((isMapped(v) || isNat64(v)) && low >>> 8 === DOC4_BASE >>> 8) taken.v4.add(low & 255);
  };
  for (const m of json.matchAll(ARPA6)) reserve6(fromNibbles(m[1]));
  // Reserve by value, so an expanded or zero-padded spelling of 2001:db8::n keeps its number too.
  for (const m of json.matchAll(/[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}/gi)) reserve6(v6Value(m[0]));
  for (const m of json.matchAll(/S-1-5-21-0-0-(\d+)(?!\d)/gi)) taken.sid.add(Number(m[1]));
  // SECURITY: learn prefixes from typed Sysmon GUID fields so free text cannot teach them.
  const prefixes = new Set<string>();
  for (const d of (doc.detections as Obj[]) ?? []) {
    for (const group of Object.values(obj(d.sysmon) ?? {})) {
      for (const f of ["process_guid", "parent_process_guid"]) {
        const m = GUID_TYPED.exec(String(obj(group)?.[f] ?? ""));
        if (m && m[1] !== "00000000") prefixes.add(m[1].toLowerCase());
      }
    }
  }
  const out = mapStrings(doc, makeRedactor(aliases, prefixes, taken)) as Obj;
  return { out, prefixes };
}

/** Applies the requested rewrite and checks every output string and key under one ceiling. */
function prepareIntake(doc: Obj, aliases: [string, string][] | null, spellings: string[], workLimit?: number): Obj {
  if (!aliases && !spellings.length) return doc;
  const redacted = aliases && rewriteIntake(doc, aliases);
  const out = redacted?.out ?? doc;
  const ceiling = decodingCeiling(textLength(out), workLimit);
  // SECURITY: encoded private values need a refusal because the rewriter only changes plain text.
  const check = (s: string): string | null => checkCredential(s, spellings) ?? (redacted ? plainLeftover(s, redacted.prefixes) : null);
  const bad = findString(out, "", encodedReader(check, ceiling, redacted !== null, redacted ? loosePieces(redacted.prefixes) : undefined, spellings));
  if (bad) {
    const at = redacted && !bad.why.startsWith(CREDENTIAL_FOUND) ? `redaction refused at ${bad.path}: ` : "";
    throw new RunError(`${at}${bad.why}; nothing written`);
  }
  return out;
}

/** Rewrites private values in an intake and refuses output with any remaining private values. */
export function redactIntake(doc: Obj, aliases: [string, string][]): Obj {
  return prepareIntake(doc, aliases, []);
}

// *--- Core Logic ---*

function loadHits(file: string): unknown[] {
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch (err) {
    throw new RunError(`cannot read the replay file (${errCode(err)})`);
  }
  if (file.endsWith(".jsonl")) {
    return raw.split("\n").flatMap((line, i) => {
      if (line.trim() === "") return [];
      try {
        return [JSON.parse(line)];
      } catch {
        throw new RunError(`replay file line ${i + 1} is not valid JSON`);
      }
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new RunError("the replay file is not valid JSON");
  }
  const hits = Array.isArray(parsed) ? parsed : at(parsed, "hits", "hits");
  if (!Array.isArray(hits)) throw new RunError("the replay JSON is neither an array of hits nor a _search response");
  return hits;
}

function loadRecon(file: string | undefined): Recon {
  if (file === undefined) return { markdown: "", baseline: null, changes: [] };
  let v: unknown;
  try {
    v = JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    throw new RunError(`cannot read --recon-delta (${errCode(err)})`);
  }
  const o = obj(v);
  if (!o || typeof o.markdown !== "string" || !(typeof o.baseline === "string" || o.baseline === null) || !Array.isArray(o.changes)) {
    throw new RunError("--recon-delta must be an object {markdown: string, baseline: string|null, changes: array}");
  }
  return { markdown: o.markdown, baseline: o.baseline as string | null, changes: o.changes };
}

function assemble(o: Options, w: { start: bigint; end: bigint; generated: bigint }, dets: Det[], matched: Map<string, number>, totalMatched: number, pipeline: Pipeline): Obj {
  const included = new Map<string, number>();
  for (const d of dets) {
    const day = utcDate(d.micros);
    included.set(day, (included.get(day) ?? 0) + 1);
  }
  return {
    schema: SCHEMA,
    generated: fmtMicros(w.generated),
    source: o.source,
    consumer: CONSUMER,
    window: { start: fmtMicros(w.start), end: fmtMicros(w.end), lookback_hours: o.lookbackHours },
    filter: { min_level: o.minLevel, include_rule_ids: o.include, cap: o.cap, order: "newest_first" },
    truncated: totalMatched > dets.length,
    counts: windowDays(w.start, w.end).map((date) => ({ date, matched: matched.get(date) ?? 0, included: included.get(date) ?? 0 })),
    pipeline,
    detections: dets.map((d) => d.det),
    recon_delta: loadRecon(o.reconDelta),
    note: NOTE,
  };
}

/** Newest first, ties kept in input order, cut at the cap. */
function newestFirst(recs: Rec[], cap: number): Det[] {
  return recs
    .map((r, i) => ({ r, i }))
    .sort((a, b) => (a.r.micros === b.r.micros ? a.i - b.i : a.r.micros > b.r.micros ? -1 : 1))
    .slice(0, cap)
    .map(({ r }) => ({ micros: r.micros, det: toDetection(r) }));
}

function replay(o: Options, file: string, deps: Deps): Obj {
  const parsed = loadHits(file).map(parseRecord);
  const recs = parsed.filter((r): r is Rec => r !== null);
  const unparsed = parsed.length - recs.length;
  let end = o.windowEnd;
  if (end === undefined) {
    if (recs.length === 0) throw new RunError("the replay file holds no record with a usable timestamp; pass --window-end");
    end = ceilSecond(recs.reduce((m, r) => (r.micros > m ? r.micros : m), 0n));
  }
  const start = end - BigInt(o.lookbackHours) * 3_600_000_000n;
  const inWin = recs.filter((r) => {
    if (r.micros < start || r.micros > end) return false;
    if (o.agents.size === 0) return true;
    const name = at(r.src, "agent", "name");
    return typeof name === "string" && o.agents.has(name);
  });
  const include = new Set(o.include);
  const seen = new Set<string>();
  const matched: Rec[] = [];
  let skipped = 0;
  for (const r of inWin) {
    if (!usable(r)) {
      skipped++;
      continue;
    }
    if (!(r.level >= o.minLevel || include.has(r.ruleId)) || seen.has(r.id)) continue;
    seen.add(r.id);
    matched.push(r);
  }
  if (unparsed) deps.stderr(`wazuh: skipped ${unparsed} record(s) whose timestamp cannot be parsed\n`);
  if (skipped) deps.stderr(`wazuh: skipped ${skipped} record(s) in the window with no level, rule ID, description, agent or alert ID\n`);
  const perDay = new Map<string, number>();
  for (const r of matched) perDay.set(utcDate(r.micros), (perDay.get(utcDate(r.micros)) ?? 0) + 1);
  const agents = new Set(inWin.map((r) => r.agent).filter((a): a is string => a !== null));
  const newest = inWin.reduce<Rec | null>((m, r) => (m === null || r.micros > m.micros ? r : m), null);
  const pipeline = { collector_ok: true, agents_reporting: agents.size, last_event_seen: newest?.ts ?? null };
  return assemble(o, { start, end, generated: end }, newestFirst(matched, o.cap), perDay, matched.length, pipeline);
}

// *--- Live Mode ---*

interface Live { base: URL; auth: string; ca?: string; secrets: string[] }

// SECURITY: the output check refuses any intake holding the password, so a short one refuses often.
function warnShortPassword(pass: string, deps: Deps): void {
  if (pass.length < MIN_PASSWORD_LENGTH) deps.stderr(`wazuh: the password is shorter than ${MIN_PASSWORD_LENGTH} characters; a short password matches ordinary text, so the output check may refuse runs\n`);
}

/** Checks every refusal before any request goes out. */
function liveConfig(o: Options, deps: Deps): Live {
  const rawUrl = o.url ?? deps.env.WAZUH_INDEXER_URL;
  if (!rawUrl) throw new UsageError("live mode needs --url or WAZUH_INDEXER_URL (or --replay)");
  let base: URL;
  try {
    base = new URL(rawUrl);
  } catch {
    throw new UsageError("the indexer URL is not a valid URL");
  }
  // SECURITY: Basic credentials only ever travel over TLS, and never inside the URL.
  if (base.protocol !== "https:") throw new UsageError("the indexer URL must use https");
  if (base.username !== "" || base.password !== "") throw new UsageError("the indexer URL must not carry credentials");
  // SECURITY: the requests pin verification on, but a disabled-verification environment is refused outright.
  if (deps.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") throw new UsageError("certificate verification is turned off in this environment (NODE_TLS_REJECT_UNAUTHORIZED); unset it and pass --ca-file <path> to trust the indexer's CA");
  const user = deps.env.WAZUH_INDEXER_USER;
  if (!user) throw new UsageError("live mode needs WAZUH_INDEXER_USER");
  let pass = deps.env.WAZUH_INDEXER_PASS;
  if (o.passwordFile !== undefined) {
    try {
      pass = readFileSync(o.passwordFile, "utf8").split("\n")[0].replace(/\r$/, "");
      if ((statSync(o.passwordFile).mode & 0o077) !== 0) deps.stderr("wazuh: the password file is readable by group or others\n");
    } catch (err) {
      throw new UsageError(`cannot read the password file (${errCode(err)})`);
    }
  }
  if (!pass) throw new UsageError("live mode needs a password: set WAZUH_INDEXER_PASS or use --password-file <path>");
  warnShortPassword(pass, deps);
  const caPath = o.caFile ?? deps.env.WAZUH_INDEXER_CA;
  let ca: string | undefined;
  if (caPath) {
    try {
      ca = readFileSync(caPath, "utf8");
    } catch (err) {
      throw new UsageError(`cannot read the CA bundle (${errCode(err)})`);
    }
  }
  const token = Buffer.from(`${user}:${pass}`).toString("base64");
  if (!base.pathname.endsWith("/")) base.pathname += "/";
  return { base, auth: `Basic ${token}`, ca, secrets: [pass, token] };
}

async function search(live: Live, deps: Deps, body: unknown): Promise<unknown> {
  const url = new URL(`${INDEX}/_search`, live.base);
  const host = hostOf(url);
  let res: Response;
  try {
    res = await deps.fetch(url.href, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: live.auth },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      // SECURITY: a redirect would carry the Basic credentials to a host nobody named.
      redirect: "error",
      // SECURITY: verification is set per request, so no process-wide setting can turn it off.
      tls: { rejectUnauthorized: true, ...(live.ca ? { ca: live.ca } : {}) },
    });
  } catch (err) {
    throw new RunError(`request to ${host} failed (${errCode(err)})`);
  }
  if (!res.ok) throw new RunError(`indexer at ${host} answered ${res.status}`);
  try {
    return await res.json();
  } catch {
    throw new RunError(`indexer at ${host} sent an unreadable response`);
  }
}

/** Reads the first page's histogram, which covers the full query window. */
function liveDayCounts(response: unknown): Map<string, number> {
  const buckets = at(response, "aggregations", "per_day", "buckets");
  if (!Array.isArray(buckets)) throw new RunError("the indexer response is missing day buckets");
  const matched = new Map<string, number>();
  for (const b of buckets) {
    const key = at(b, "key");
    const n = int(at(b, "doc_count"));
    if (typeof key !== "number" || !Number.isSafeInteger(key) || n === null) throw new RunError("the indexer sent a malformed day bucket");
    matched.set(utcDate(BigInt(key) * 1000n), n);
  }
  return matched;
}

/** Reads the indexed time for a discarded hit because its source timestamp may be missing. */
function indexedMicros(hit: unknown): bigint | null {
  const sort = at(hit, "sort");
  if (!Array.isArray(sort)) return null;
  const timestamp = sort[0];
  if (typeof timestamp === "number" && Number.isSafeInteger(timestamp)) return BigInt(timestamp) * 1000n;
  return typeof timestamp === "string" ? instantMicros(timestamp) : null;
}

/** Fills the cap across pages and subtracts each discarded hit from the query counts once. */
async function liveMatches(o: Options, deps: Deps, live: Live, filters: unknown[]): Promise<{ recs: Rec[]; matched: Map<string, number>; total: number }> {
  const should: unknown[] = [{ range: { "rule.level": { gte: o.minLevel } } }];
  if (o.include.length) should.push({ terms: { "rule.id": o.include } });
  const query = {
    size: Math.min(o.cap * 2, MAX_RESULT_WINDOW),
    track_total_hits: true,
    // NOTE: A document ID is unique within an index. The index name breaks ties across the wildcard.
    sort: [{ "@timestamp": { order: "desc" } }, { _index: { order: "asc" } }, { _id: { order: "asc" } }],
    query: { bool: { filter: [...filters, { bool: { should, minimum_should_match: 1 } }] } },
  };
  let response = await search(live, deps, {
    ...query,
    aggs: { per_day: { date_histogram: { field: "@timestamp", calendar_interval: "day", time_zone: "UTC", min_doc_count: 0 } } },
  });
  const matched = liveDayCounts(response);
  const available = [...matched.values()].reduce((sum, count) => sum + count, 0);
  const seen = new Set<string>();
  const recs: Rec[] = [];
  let skipped = 0;
  let read = 0;
  let cursor: unknown[] | undefined;
  for (let page = 1; ; page++) {
    const hits = at(response, "hits", "hits");
    if (!Array.isArray(hits)) throw new RunError("the indexer response is missing alert hits");
    const next = at(hits.at(-1), "sort");
    if (cursor !== undefined && JSON.stringify(next) === JSON.stringify(cursor)) throw new RunError("the indexer repeated the alert page cursor");
    read += hits.length;
    if (read > available || (hits.length === 0 && read < available)) throw new RunError("the indexer alert pages disagree with the window counts");
    // Process the whole page so every discard already fetched is removed from its day bucket.
    for (const hit of hits) {
      const r = parseRecord(hit);
      if (r !== null && usable(r) && !seen.has(r.id)) {
        seen.add(r.id);
        recs.push(r);
      } else {
        const micros = indexedMicros(hit) ?? r?.micros;
        if (micros === undefined) throw new RunError("the indexer sent a discarded hit without a usable timestamp");
        const day = utcDate(micros);
        const left = matched.get(day) ?? 0;
        if (left === 0) throw new RunError("the indexer alert pages disagree with the day counts");
        matched.set(day, left - 1);
        skipped++;
      }
    }
    if (recs.length >= o.cap || read === available) break;
    if (page === MAX_LIVE_PAGES) throw new RunError(`live search reached the ${MAX_LIVE_PAGES}-page limit before filling the cap or exhausting matches`);
    if (!Array.isArray(next) || next.length !== 3 || indexedMicros(hits.at(-1)) === null
      || typeof next[1] !== "string" || typeof next[2] !== "string") throw new RunError("the indexer sent an invalid alert page cursor");
    cursor = next;
    response = await search(live, deps, { ...query, search_after: cursor });
  }
  if (skipped) deps.stderr(`wazuh: skipped ${skipped} hit(s) that were duplicates or lacked a field the intake needs\n`);
  // Unread query matches remain in the histogram because their usability is unknown.
  return { recs, matched, total: available - skipped };
}

/** Shares the same window and agent scope between alert and pipeline searches. */
async function liveRun(o: Options, deps: Deps, live: Live): Promise<Obj> {
  // Without an explicit end, preserve the current window from the floored clock to the rounded-up query end.
  const base = o.windowEnd ?? BigInt(Math.floor(deps.now() / 1000)) * 1_000_000n;
  const start = base - BigInt(o.lookbackHours) * 3_600_000_000n;
  const end = o.windowEnd ?? ceilSecond(BigInt(deps.now()) * 1000n);
  // NOTE: Wazuh indexes @timestamp in milliseconds. Round inward to keep the exact set of indexed instants.
  const filters: unknown[] = [{ range: { "@timestamp": { gte: fmtMicros(floorMillisecond(start + 999n)), lte: fmtMicros(floorMillisecond(end)) } } }];
  if (o.agents.size) filters.push({ terms: { "agent.name": [...o.agents] } });
  const { recs, matched, total } = await liveMatches(o, deps, live, filters);

  let pipeline: Pipeline = { collector_ok: false, agents_reporting: 0, last_event_seen: null };
  try {
    const p = await search(live, deps, {
      size: 0,
      query: { bool: { filter: filters } },
      aggs: { agents: { cardinality: { field: "agent.name" } }, last: { max: { field: "@timestamp" } } },
    });
    const agents = int(at(p, "aggregations", "agents", "value"));
    const lastMs = at(p, "aggregations", "last", "value");
    if (agents === null) throw new RunError("pipeline query answered with an unexpected shape");
    pipeline = {
      collector_ok: true,
      agents_reporting: agents,
      last_event_seen: typeof lastMs === "number" ? new Date(lastMs).toISOString() : null,
    };
  } catch (err) {
    deps.stderr(`wazuh: pipeline query failed, collector_ok is false: ${err instanceof Error ? err.message : "error"}\n`);
  }
  return assemble(o, { start, end, generated: ceilSecond(BigInt(deps.now()) * 1000n) }, newestFirst(recs, o.cap), matched, total, pipeline);
}

// *--- Entry Point ---*

const CREDENTIAL_FOUND = "the intake holds the indexer credentials";

const credentialSpellings = (secrets: string[]): string[] => secrets.flatMap((x) => [x, JSON.stringify(x).slice(1, -1)]);
const JSON_ESCAPES: Record<string, string> = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f" };
const checkCredential = (s: string, spellings: string[]): string | null => spellings.some((x) => s.includes(x)) ? CREDENTIAL_FOUND : null;

/** Builds and checks the complete artifact before the caller writes it. */
async function run(o: Options, deps: Deps, register: (s: string[]) => void): Promise<string> {
  let secrets: string[] = [];
  let doc: Obj;
  if (o.replay !== undefined) {
    // SECURITY: a replay sends no credentials, but a recording can hold the ones this environment
    // carries, so its output gets the check a live run's output gets. main has registered them.
    secrets = environmentSecrets(deps.env);
    if (secrets.length) warnShortPassword(secrets[0], deps);
    doc = replay(o, o.replay, deps);
  } else {
    const live = liveConfig(o, deps);
    secrets = live.secrets;
    // SECURITY: every later message is scrubbed of the credentials, wherever they were read from.
    register(secrets);
    doc = await liveRun(o, deps, live);
  }
  const spellings = credentialSpellings(secrets);
  doc = prepareIntake(doc, o.redact ? o.aliases : null, spellings, deps.decodeWorkLimit);
  const json = `${JSON.stringify(doc, null, 2)}\n`;
  // SECURITY: also check the serialized artifact for credentials spanning JSON syntax.
  if (checkCredential(json, spellings)) throw new RunError(`${CREDENTIAL_FOUND}; nothing written`);
  const result = validateIntake(doc);
  if (result.errors.length) throw new RunError(`the intake failed validation: ${result.errors.slice(0, 5).join("; ")}`);
  const detections = doc.detections as unknown[];
  deps.stderr(`wazuh: ${detections.length} detection(s), truncated: ${doc.truncated}\n`);
  return json;
}

/** The password and Basic token a run in this environment would send, or none. */
const environmentSecrets = (env: Deps["env"]): string[] => {
  const pass = env.WAZUH_INDEXER_PASS;
  return pass ? [pass, Buffer.from(`${env.WAZUH_INDEXER_USER ?? ""}:${pass}`).toString("base64")] : [];
};

/** Returns the stderr text to print for a message, or null when nothing can be printed safely. */
export function scrubMessage(m: string, secrets: string[]): string | null {
  const spellings = credentialSpellings(secrets);
  const scrubbed = spellings.reduce((acc, s) => acc.split(s).join("[redacted]"), m);
  // SECURITY: a credential split by characters that are not printed is still the credential, so
  // those characters are removed from the message before it is decoded, to mend a split
  // encoding, and from each decoded view, to mend a split the encoding carried. A spelling
  // counts with them removed too. This fails closed: when the password itself holds one, a
  // message that holds its other characters in a row is replaced as well.
  // A break inside a character above U+FFFF leaves its two halves apart, so the halves are
  // joined again before a half left alone is removed, and a joined character that is itself
  // not printed is removed after that. The reading that keeps such a joined character, and
  // where the text holds a lone half the reading with every lone half removed first, are
  // kept beside it, because each finds a split the other two miss.
  const unprinted = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Z}\p{M}\p{Default_Ignorable_Code_Point}\u2800]/gu;
  const squeezes = (s: string): string[] => {
    const kept = s.replace(unprinted, "");
    // Text with no half in it at all, paired or alone, has one reading.
    if (!/[\ud800-\udfff]/.test(kept)) return [kept];
    const whole = kept.replace(/\p{Cs}/gu, "");
    const joined = whole.replace(unprinted, "");
    const bare = /\p{Cs}/u.test(s) ? s.replace(/\p{Cs}/gu, "").replace(unprinted, "") : joined;
    return [...new Set([joined, whole, bare])];
  };
  const squeezed = [...spellings, ...spellings.flatMap(squeezes).filter((x) => x.length)];
  const check = (s: string): string | null => [s, ...squeezes(s)].reduce<string | null>((hit, view) => hit ?? checkCredential(view, squeezed), null);
  const found = (text: string): boolean => encodedReader(check, decodingCeiling(text.length), true)(text) !== null;
  // SECURITY: a diagnostic quotes a value as JSON, where a line break or tab is a backslash and a
  // letter and a backslash is two, or prints it raw. So the message is read as it stands and
  // with that quoting undone, each with its unprinted characters kept, so split base64 is
  // joined, and removed, so a credential or an encoding split by one is whole.
  const safe = (message: string): boolean => {
    const unquoted = message.replace(/\\(u[0-9a-f]{4}|[\s\S])/gi, (_pair, c: string) => c.length === 5 ? String.fromCharCode(Number.parseInt(c.slice(1), 16)) : JSON_ESCAPES[c] ?? c);
    return ![message, unquoted].some((text) => found(text) || squeezes(text).some(found));
  };
  const fallback = "wazuh: [redacted]\n";
  if (safe(scrubbed)) return scrubbed;
  // The replacement is a constant, so it is held back only when it holds a spelling as it is.
  return checkCredential(fallback, spellings) ? null : fallback;
}

/** Runs the CLI against injected dependencies and returns the exit code. */
export async function main(argv: string[], deps: Deps): Promise<number> {
  let secrets: string[] = [];
  // SECURITY: validation errors can quote alert text, including encoded credentials.
  const stderr = (m: string): void => {
    const out = secrets.length ? scrubMessage(m, secrets) : m;
    if (out !== null) deps.stderr(out);
  };
  // SECURITY: registered before parseArgs, so no argument-parsing message can carry the environment password.
  secrets = environmentSecrets(deps.env);
  try {
    const o = parseArgs(argv);
    const json = await run(o, { ...deps, stderr }, (s) => {
      secrets = [...secrets, ...s];
    });
    if (o.out !== undefined) writeFileSync(o.out, json);
    else deps.stdout(json);
    return 0;
  } catch (err) {
    if (err instanceof UsageError) {
      stderr(`wazuh: ${err.message}\n`);
      return 2;
    }
    const msg = err instanceof RunError ? err.message : `unexpected failure (${errCode(err)})`;
    stderr(`wazuh: ${msg}\n`);
    return 1;
  }
}

if (import.meta.main) {
  process.exitCode = await main(process.argv.slice(2), {
    fetch: (url, init) => fetch(url, init),
    env: process.env,
    now: () => Date.now(),
    stdout: (s) => void process.stdout.write(s),
    stderr: (s) => void process.stderr.write(s),
  });
}
