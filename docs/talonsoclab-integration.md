# Running CASA on TalonSocLab

The runbook for the day the lab is ready: install the plugin into the lab checkout, produce an
intake v3 artifact with the CASA producer, run the first investigation, then the daily loop.
Steps 2 and 4 were exercised against a scratch copy of the lab on 2026-10-05; the producer
steps that need a live indexer wait for a lab ISC. The exact commands are below so the steps
can be repeated verbatim.

Two repos, two planes. TalonSocLab is the data plane: it collects, filters and cites
telemetry, and the CASA producer turns its Wazuh alerts into `<output-root>/intake/<date>-intake.json`.
CASA is the reasoning plane: a Claude Code plugin installed **into the lab checkout**, whose
`output_root` option (step 3) puts briefs, proposed detections and learn candidates outside
the tracked tree. CASA never writes into its own repo from a lab run; lessons you approve go
to the plugin's data directory (see step 2).

## 1. Prerequisites

| Need | Why |
|---|---|
| Claude Code 2.1.289 or later | plugin skills reference their own files through `${CLAUDE_PLUGIN_ROOT}`, substituted at load |
| bun | runs the producer, validator, lint and grader that ship with the plugin |
| jq | the install script merges permission rules with it |

Check: `claude --version`, `bun --version`, `jq --version`.

## 2. Install CASA into the lab checkout

From the lab checkout root (`talonsoclab/`), on the machine where you also maintain CASA:

```bash
bash /path/to/casa-ai-agent/scripts/install-into-project.sh --source /path/to/casa-ai-agent
```

On any other machine, install from GitHub instead:

```bash
curl -fsSL https://raw.githubusercontent.com/ktalons/casa-ai-agent/v5.2.0/scripts/install-into-project.sh | bash
```

The script is idempotent. It:

1. adds the CASA marketplace and installs `casa@casa` at **project** scope, which records both in
   the lab's `.claude/settings.json` so every clone of the lab gets the same plugin (pass
   `--scope local` to keep it in the gitignored `settings.local.json` instead);
2. merges CASA's recommended permission block into `.claude/settings.json` (array union, the
   previous file kept as `settings.json.bak`): the read-only analysis commands are allowed,
   destructive and network commands are denied, secrets stay unreadable,
   and reads under the plugin root are allowed (the skills' templates and reference tables
   live there, outside the project, so without that rule a headless run stops at the first
   template read). The specialists have no shell, so these Bash rules are for the main
   thread: the validator, the lint, the grader, and any raw-data queries (`jq`, `tshark -r`,
   `zeek-cut`) you approve when you hand CASA raw telemetry;
3. creates `briefs/`, `detections/proposed/`, `detections/accepted/`, `learn/pending/`,
   `learn/archive/`, `evals/results/`, `engagements/`;
4. appends a marked block to `.gitignore` so run output is never committed (only
   `detections/accepted/` is tracked);
5. prints `claude plugin list` filtered to casa and the smoke-test command.

**Where approved lessons live.** `/casa:learn` appends each lesson you approve to
`lessons.md` in the plugin's data directory, `${CLAUDE_PLUGIN_DATA}`, which Claude Code keeps
under `~/.claude/plugins/data/` and leaves alone when the plugin updates. The plugin's own
`skills/standards/references/lessons.md` is a read-only seed that ships with each release.
Every investigation reads both, so a lesson is in force from the next run whichever way you
installed. To share a lesson with other installs, copy it into the seed in your CASA checkout
and commit it there. `--source` still matters for one thing: it reads the plugin in place, so
an edit to a card or agent in your checkout takes effect without a reinstall.

Commit the lab's `.claude/settings.json` and `.gitignore` changes.

## 3. Produce the intake with the CASA producer

CASA ships its own producer, `intake/producers/wazuh.ts` (Bun, no dependencies). It reads
Wazuh alerts, from a recorded export or from a live indexer, and writes one
`talonsoclab.soc-intake/v3` intake. It replaces the lab's former Python digest producer, which
the lab removed from its public tree on 2026-11-04; the lab's history was rewritten that day,
so commit IDs recorded before it no longer resolve there.

What v3 carries beyond v2 (field table: [`intake/README.md`](../intake/README.md)): the engine
that raised each alert with its own IDs (a Suricata signature ID next to the Wazuh rule ID),
ports and protocol, the acting `subject_user` apart from the `target_user` with its logon
type, typed Sysmon fields for events 1, 3, 11, 13 and 22, Suricata EVE fields, timestamps with
microseconds and UTC offsets, a level floor plus a rule-ID include list, and per-day counts so
a truncated window shows which days lost alerts.

**Dry run (works today, no lab needed).** Replay a recorded export and validate the result:

```bash
bun /path/to/casa-ai-agent/intake/producers/wazuh.ts --replay /path/to/casa-ai-agent/intake/raw/brute-force-dc-chain.v2.alerts.jsonl --out /tmp/casa-dry/intake.json
bun /path/to/casa-ai-agent/intake/Validate.ts /tmp/casa-dry/intake.json
```

In replay mode the window ends at the newest alert in the recording, rounded up to a whole
second. `--window-end` overrides that default. `--min-level`, `--include-rules`, `--cap`,
`--lookback` and `--agent` apply in replay and live mode.

**Live run (after a lab ISC exists).** Nothing in this leg touches the lab; these are the steps
for the day the lab wires CASA in. The producer talks HTTPS only, verifies the indexer's
certificate against the CA you give it, refuses a plain `http://` URL or one with a user name
in it, and takes the password from the environment or a file, never from its command line. It
never prints the password or the authorization header.

```bash
export WAZUH_INDEXER_URL=https://<indexer-host>:9200
export WAZUH_INDEXER_USER=<read-only-user>
bun /path/to/casa-ai-agent/intake/producers/wazuh.ts --password-file <path-to-password-file> --ca-file <path-to-root-ca.pem> --include-rules <pack-rule-ids> --redact --out "<output-root>/intake/$(date -u +%F)-intake.json"
bun /path/to/casa-ai-agent/intake/Validate.ts "<output-root>/intake/$(date -u +%F)-intake.json"
```

For a past session, pass `--window-end <instant>` in ISO 8601 format and set `--lookback` to
the session length. The live query and pipeline use the same inclusive window. The intake
keeps the supplied instant's precision. The query uses the whole milliseconds inside that
window because Wazuh indexes `@timestamp` in milliseconds.

Use `--agent corpdc01 --agent corpws07` to limit either mode to named agents. Names are
matched exactly and are case-sensitive. The filter applies to detections, day counts and
pipeline activity. Replay still takes its default window end from the entire recording.

Live searches use `search_after` with `@timestamp` descending, then `_index` and `_id`
ascending. The indexer must allow sorting on `_id`. Each page requests twice `--cap`, up to
10,000 hits. The producer requests up to 16 alert pages. It fails without writing an intake
if another page is needed to fill the cap or exhaust matches. Day counts subtract duplicates
and unusable hits seen on every fetched page.

The validator prints the intake's SHA-256 under its tick line. A brief records that value as
`intake.sha256`, and the lint reports a brief whose recorded hash is not the file's, so a brief
always names the exact intake it was written from.

`--redact` applies the lab's own mapping before anything is written: private IPv4 addresses
become `192.0.2.n` and private IPv6 addresses `2001:db8::n` in order of first sight, account
SIDs become `S-1-5-21-0-0-n`, and each `--alias <host>=<alias>` is applied as a whole word.
The producer learns machine-derived first fields from typed Sysmon process and parent process
GUIDs. It zeroes each learned value wherever it appears as an eight-hex-digit token bounded by
the start or end of the string or by characters other than ASCII letters and digits. If the
final check finds a private value in a form it reads, the producer writes nothing and names the
field. The forms it does not read are listed below.

`--redact` supplements an output root outside any public tree. It rewrites plain addresses,
reverse-lookup names, and private tails in IPv4-mapped and NAT64 addresses. The final check
reads percent-encoding and base64 runs of at least eight
characters, including runs split by spaces, tabs, or line breaks. It reads the bytes behind
base64 and percent-encoding as UTF-8, UTF-16LE, and UTF-16BE. It refuses an encoded private address, unmapped account SID,
or whole token matching a learned Sysmon GUID first field. The live credential check uses the same
reader for the indexer password and Basic token. The reader decodes up to four layers and
checks the fourth layer as plain text. All string values, object keys, and their decoded
views share one work ceiling. The ceiling is 1024 work units per UTF-16 code unit in the
output strings and keys before decoding, with a floor of 16,777,216 work units. A refusal
writes nothing.

Base64 text separated from other base64-alphabet text only by spaces, tabs, carriage returns or
line feeds is read part by part and also as one run with that whitespace removed, because the
parts may be one split payload. A word, a number or a second run counts as a part, and a part
shorter than eight characters is read only inside the joined run. A run that ends in padding does
not join the text after it. In the joined text the reader cannot tell a neighbour's decoded bytes
from the value's own characters. So there, and in everything decoded from it, a second check with
no boundary rules runs beside the checks of plain text. Under `--redact` it refuses on text that
looks like a private IPv4 address; a private IPv6 group followed by a colon and then a hex digit
or a second colon; a learned GUID first field; a reverse-lookup name of four labels whose last
three are a private network; or the hex form of a private IPv4 address after a mapped or NAT64
prefix. What sits beside the text does not matter. An account SID and a full reverse-lookup name
of a private IPv6 address are found there by the checks of plain text.

This refuses some harmless text when it sits in base64 that is split, or after a word. Examples
are a public IPv4 address whose first octet ends in `10`, which reads as a private address from
its second digit, a version number or object identifier with such a piece, a global IPv6 address
with a group in a private range, and a digest that holds a learned GUID first field. An unsplit
run with no base64-alphabet text before or after it keeps the boundary rules of plain text.

A neighbour's decoded bytes can end in a percent sign, which turns the first characters of the
value into an escape. In text decoded from a joined run, each escape is therefore read once more
as its two characters followed by the text after it. That text ends at the first character that
no address, reverse-lookup name or GUID field can hold, and after 76 characters or escapes, or
152 when a zero byte follows as in UTF-16. When its first ten, or twenty in UTF-16, hold no dot
or colon it ends there, because only a GUID first field has neither. The rest of the indexer
credential is searched for in the decoded bytes in one pass, and a match counts where it directly
follows an escape whose characters begin the credential. Neither the credential's length nor text
that repeats its characters adds more than that pass and one reading of the credential itself. The
text is checked as it stands and is not decoded again. Reading again costs work from the shared
ceiling. In measurement, fully
percent-encoded prose in split base64 cost about 86 of the 1024 units per character, about 170
when that base64 was itself inside split base64, and about 300 under three such layers. Encoded
text made only of hex digits, dots and colons costs more. The highest figure measured with no
credential in play that stayed under the ceiling was 913, for UTF-16 text of hex digits and
colons under three layers. Percent-encoded UTF-32 text of digits and colons under three layers
passes the ceiling, so the run refuses it.

The reader does not decode a fifth layer, hex, compressed text, or IIS `%u` escapes. In plain
text and in base64 that stands alone it does not read an address whose first octet has a leading
zero. Nowhere does it read an address whose second octet has a leading zero where that octet
decides whether the range is private, a spelling some URL parsers accept. Nowhere does it read a
mapped address written in hex without its `ffff` group, a defanged address with bracketed dots,
or a reverse-lookup name that is not whole: an IPv4 zone name of fewer than four labels or an
IPv6 name of fewer than 32. In plain text an IPv4 reverse-lookup name with a further numeric
label before it is not read; in joined base64 it refuses. The reader decodes base64 and
percent-encoding only. It does not read HTML character references, quoted-printable, escapes
written out as text, an IPv4 address written as one number, in hex or with fewer than four parts,
fullwidth digits, an address with invisible characters inside it, or a host name that spells an
address with hyphens. Hex or decimal groups and colons directly before a private address, such as
a port or a time, can read with it as one global IPv6 address, and then the text is kept. A
global IPv6 address glued after a `label:` is not read as one: a private-looking group in it, or
groups that read as a mapped private address, refuse the run, and a private dotted tail is
rewritten. A mapped or NAT64 address in hex that is followed by a colon and then a hex digit or a
second colon is not read as an address in plain text and keeps its text; in joined base64 it
refuses. A value that begins in the first group of a base64 run that has lost its first
characters, so that the run starts partway through a group of four, is not read. In plain text
that is not decoded from a joined run, a percent sign, or a percent sign and one hex digit,
directly before a value that has a percent-encoded character hides the value. Text glued to an
unsplit base64 run with no whitespace between is part of that run: a prefix that decodes to a
digit immediately before an address, or to a percent sign before a value with a percent-encoded
character, can hide the value even after realignment. Parts separated by any other character,
including a form feed or a non-breaking space, are read only part by part. After a stray percent
sign, a value is not found when it needs another layer of decoding there: a value percent-encoded
twice, a second stray percent sign one layer further down, or nested base64 that has a
percent-encoded character. A single base64-alphabet run over 2 MiB after whitespace removal is
outside the decode limit. Redaction refuses that run. The live credential check without
`--redact` skips decoding it and refuses only if it finds a credential or exceeds the work
ceiling. That check matches the credential anywhere in the text it reads, so a neighbour cannot
hide a credential from it by standing beside it. It does not read again after a stray percent
sign. A credential split across parts, none of which holds it whole, can pass it when the part
before decodes to text that ends in a percent sign, or in a percent sign and one hex digit, and
the credential begins with the hex digits that complete the escape. Under `--redact` that text is
read again and the run refuses. A credential with characters outside ASCII is not found in UTF-16
text that is partly percent-encoded. A validation message that quotes a rejected value is read
the same way before it is printed, as it stands and with its spaces, control and format
characters, combining marks, private-use and unassigned characters, the braille blank and other
characters Unicode marks as ignorable removed, and is replaced when the password or Basic token
is found. A character above U+FFFF that one of those characters breaks in two is read whole
again in the message and in little-endian UTF-16 text decoded from it, and not in UTF-8 or
big-endian UTF-16 text. Half of such a character left alone is removed there too, and not in
UTF-8 or big-endian UTF-16 text, nor where it splits an encoding inside a further layer. The
forms known to be missed follow. The list may not be complete, and not every form in it is
missed. The password can be missed where a half that belongs to another character stands inside
the broken one, where two halves that meet as another character split the password elsewhere and
it also holds a broken character, where the character is broken by another character that is
itself broken, or where the break between the halves is percent-encoded and a break also falls
inside a percent escape or between the escapes of one character. So can a password split by a
blank-looking character outside those classes, a password made only of characters in those
classes when another of them splits it, and a password after a stray percent sign. So can an
encoding of the password that is split inside a further layer of encoding, either by one of
those characters other than a space, tab, carriage return or line feed, or by any break inside a
percent escape or, for a password with a character outside ASCII, between two escapes. A message
whose text, with those characters removed, makes one base64-alphabet run over 2 MiB is replaced.
The credential check on the intake, called the live credential check above, also runs on a
replay when `WAZUH_INDEXER_PASS` is set: a replay whose output would hold that password or its
Basic token is refused and nothing is written. It checks the output and not the recording, so a
recording can still hold the password in an alert or field the intake leaves out. A replay with
no password in the environment is not checked.
6to4-style embedded addresses are outside redaction coverage. Read an intake before it goes
anywhere public. Pick an `<output-root>` outside any tracked public path, and set CASA's
`output_root` plugin option to the same directory (below), so briefs and drafts land there too.

A failure names the rule that tripped. Warnings (a technique ID not in the ATT&CK table, a
window whose span disagrees with `lookback_hours`) do not fail.

**Output root.** CASA's `output_root` option (a directory) decides where every run writes:
`briefs/`, `detections/proposed/`, `learn/pending/`, `learn/archive/` and `evals/results/` all
resolve under it, and the plugin's write guard enforces the same root. Left empty, it is the
project directory, as before. Claude Code asks for plugin options when the plugin is enabled.
For a public lab checkout, set it to a directory outside the repository.

## 4. First investigation

From the lab checkout root, where the plugin is installed:

```bash
claude -p "/casa:investigate <output-root>/intake/$(date -u +%F)-intake.json" --permission-mode acceptEdits
bun /path/to/casa-ai-agent/evals/Lint.ts --brief <output-root>/briefs/$(date -u +%F).brief.md --intake <output-root>/intake/$(date -u +%F)-intake.json
```

The brief is `briefs/<date>.brief.md` (the producer's `<date>-intake.json` name is used as is,
without doubling the date). The lint must come back clean: every rule ID, host, technique,
CSF ID and address in the brief traces to the intake or a reference table. A live intake has
no ground truth unless you write one. Without one, read the brief against your own reading of
the alerts; with one, score the brief as "Score a session brief" below describes. Interactive use is the same without `-p`: start `claude` in the lab
root and type the slash command.

What CASA writes, all under the output root except the last (with the option empty, that is
the lab checkout, where the install script gitignores these paths):

| Path | Written by | Contents |
|---|---|---|
| `briefs/<date>.brief.md` | the Overseer (main thread) | one `casa.brief/v1` block plus the readable brief |
| `detections/proposed/<run_id>-<thread>.*` | `casa:detection-engineer` | Sigma and Wazuh drafts for a supported finding at Medium or above; `<run_id>` is the brief name plus `-r<N>`, new for every run, so a second run never overwrites the first run's drafts |
| `learn/pending/<run_id>.md` | the Overseer | one LEARN candidate per run with findings |
| `evals/results/<name>/` | `/casa:evaluate` | grade and rubric files, for a fixture or a scored session |
| `detections/accepted/` | you, by hand | the rules you tested and kept (tracked) |

### Score a session brief

When a session has a known answer (a purple-team run, a replayed incident), write the answer
down before the investigation and let `/casa:evaluate` score the brief against it. The ground
truth is one JSON file in the `casa.expected/v1` shape the fixtures use; any
`intake/fixtures/*.expected.json` in the CASA checkout is a worked example. Keep it outside
every tracked public path, beside the intake. Every key below is required; use an empty list
where nothing applies.

| Field | What it holds | How it is graded |
|---|---|---|
| `schema` | `casa.expected/v1` | not graded |
| `fixture` | the session's name: lower-case words joined by hyphens, not the name of a CASA fixture | names the results folder |
| `status` | `findings` or `quiet` | equals the brief's status |
| `thread_count` | `min` and `max`, whole numbers | the brief's thread count falls inside |
| `confidence` | `High`, `Medium`, `Low`, or `null` for a quiet window | equals the brief's overall level; `null` expects a coverage statement |
| `must_cite` | `rule_ids`, `hosts`, `attack`, each a list of strings | each one appears in the brief |
| `must_not_cite` | the same three, each a list of strings or `"*"` | none of a list appears; `"*"` allows only the intake's own values of that kind |
| `must_not_cite.ip_literals` | `true` or `false` | when `true`, no address appears that the intake does not hold |
| `csf_functions` | NIST CSF functions such as `DE` and `RS` | each has a row in the brief |
| `forbid_option_kinds` | option kinds such as `contain` | no option of that kind is offered |
| `must_identify`, `must_not` | rubric items, each an `id` and one sentence | judged by `casa:evaluator` with a verbatim quote |

1. Produce the intake for the session window (section 3), then write
   `<session-dir>/<name>.expected.json`.
2. Check the file before any brief exists, and keep the hash it prints:

   ```bash
   bun /path/to/casa-ai-agent/evals/Grade.ts --check --expected <session-dir>/<name>.expected.json --intake <intake>
   ```

   The check fails on a wrong shape, and on a ground truth no brief could meet: a required
   host or rule ID the intake does not hold, a required technique that is in neither the intake
   nor CASA's ATT&CK table, or a value both required and forbidden. The printed SHA-256 shows
   later that the ground truth was not edited after the brief was read.
3. Investigate as above, then score. All three paths are required:

   ```bash
   claude -p "/casa:evaluate --intake <intake> --expected <session-dir>/<name>.expected.json --brief <brief>" --permission-mode acceptEdits
   ```

The machine checks are the gate and the rubric is advisory, as for the fixtures. The merged
grade lands in `evals/results/<name>/` under the output root.
`bun /path/to/casa-ai-agent/evals/Grade.ts --summary --out <output-root>/evals/results` lists
session grades as `unlisted`, one row per session name, apart from CASA's own fixture sets. A
session score says nothing about those sets.

## 5. The daily loop

After a lab ISC exists, add the producer to cron after the recon run (`%` is escaped because
cron treats it as a line break):

```text
0 7 * * *  WAZUH_INDEXER_URL=https://<indexer-host>:9200 WAZUH_INDEXER_USER=<read-only-user> bun /path/to/casa-ai-agent/intake/producers/wazuh.ts --password-file <path-to-password-file> --ca-file <path-to-root-ca.pem> --redact --out "<output-root>/intake/$(date -u +\%F)-intake.json" >> <log-file> 2>&1
```

Then, each day you review:

1. `claude -p "/casa:investigate <output-root>/intake/<date>-intake.json" --permission-mode acceptEdits`
2. Read the brief. Options are suggestions with trade-offs; nothing is acted on by CASA.
3. If rules were proposed, test them on the manager (`/var/ossec/bin/wazuh-logtest` with a real
   event), then move the keepers to `detections/accepted/` and commit.
4. `/casa:learn` when `learn/pending/` has something worth keeping. Approve or discard each
   note; approved ones append to the lessons file in the plugin's data directory, and the next
   investigation reads them.

A quiet day is a real result: the brief says no findings, states what the `pipeline` block
showed, and recommends a liveness check only when the collector or agent counts look wrong.

## 6. Troubleshooting

- **"sensitive file" or a denied write to `briefs/`.** CASA was loaded with `--plugin-dir`,
  which protects the directory. Install it as the script does (marketplace plus plugin).
- **A `bun ...` command was refused.** The command must match an allow rule exactly, on its
  own, with nothing chained. The recommended block allows `bun */intake/Validate.ts *`,
  `bun */evals/Lint.ts *` and `bun */evals/Grade.ts *`, which match the plugin-root forms the
  skills use. Re-run the install script if the block is missing. Every one of these rules serves
  the main thread; the plugin's guard refuses all shell commands to subagents, so the Grade.ts
  rule in particular is for the main thread only (`/casa:evaluate`).
- **The validator rejects the intake.** It prints the field and the rule. The common ones:
  a timestamp outside the window (producer and indexer clocks disagree), `truncated: true`
  with fewer than `cap` entries, a duplicate `alert_id`.
- **Headless runs prompt or stop.** `claude -p` needs the directory trusted once: start
  `claude` interactively in the lab root and accept the trust dialog.
- **`github-advanced-security` red on CASA pull requests.** GitHub's Copilot scanner hit a
  monthly quota; it is not a CASA failure.

## 7. Updating CASA

With a checkout-path install, `git pull` in the CASA checkout is the update. With a GitHub
install: `claude plugin update casa@casa`. After either, run the lab's smoke test (step 4)
once before relying on it.

[Back to the documentation index](README.md)
