# Architecture

How CASA is put together: the investigation loop, the agents, the controls that hold the rules in place, and where it sits next to TalonSocLab.

## The loop

`/casa:investigate` runs one loop on the main thread.

| Step | What happens |
|---|---|
| OBSERVE | Validate the intake, count the alerts, flag injected text |
| HYPOTHESIZE | Thread detections into chains, one hypothesis per chain |
| INVESTIGATE | Fan out to the specialists in parallel |
| VERIFY | Check that every citation traces to the intake |
| MAP | Map findings to NIST CSF 2.0 and ATT&CK |
| BRIEF | Write one analyst brief |
| LEARN | Write a candidate lesson, kept only if the analyst approves it |

An empty intake short-circuits to a liveness check. CASA never invents findings to fill a
quiet day.

## The agents

| Agent | Lane |
|---|---|
| log-analyst | alert chains and timelines across hosts |
| network-analyst | flows, DNS, TLS, ports, beaconing, recon changes |
| endpoint-analyst | single-host behavior, event IDs, process ancestry |
| purple-team-mapper | NIST CSF 2.0 and ATT&CK mapping, visibility gaps |
| detection-engineer | Sigma and Wazuh rule drafts for supported findings |
| threat-intel | technique and indicator context, offline first |
| evaluator | grades a brief against fixture ground truth |
| pentester | methodology pointers, only with an engagement scope |

Each specialist returns one `casa.finding/v1` record: verdict, confidence with what would
raise it, evidence references, alternatives, data requests, options with trade-offs and a
reasoning trace.

Nine workflow cards carry the method for each technique family: authentication anomalies, C2
beaconing, credential theft and DCSync, exfiltration, internal discovery and scanning, lateral
movement, log and defense tampering, script and proxy execution, and service and autostart
persistence.

## The three controls

- **Standards.** [`skills/standards/SKILL.md`](../skills/standards/SKILL.md) is preloaded into
  every agent: scope, untrusted data, anti-fabrication, confidence, citations and
  human-in-the-loop framing.
- **Lint.** `evals/Lint.ts` fails a brief when a cited token does not trace. The reference
  tables are NIST CSF 2.0 and ATT&CK 19.2.
- **Write guard.** A hook keeps each agent in its lane and fails closed. Only the detection
  engineer and the evaluator can write files, each to one directory. No specialist can run a
  shell command.

## Two planes

[TalonSocLab](https://github.com/ktalons/talonsoclab) is the data plane. It collects, filters
and cites SOC telemetry. CASA is the reasoning plane. It reads a structured intake and writes
the analysis.

The contract between them is a JSON schema, `talonsoclab.soc-intake`, not a shared API. Versions
1 and 2 are frozen. Version 3 is current and carries Sysmon, Suricata and engine fields. See
[`intake/README.md`](../intake/README.md).

Briefs, drafts, lessons and grades are written under the plugin's `output_root` option, never
into the plugin. The runbook for the lab is
[`talonsoclab-integration.md`](talonsoclab-integration.md).

## Other agents

For the two Agensi packs, see the [CASA Free and Pro quickstart](agensi-quickstart.md) and try the synthetic alert.

Agents that cannot load a Claude Code plugin can use the pack in
[`portable/`](../portable/README.md): three skills in the [Agent Skills](https://agentskills.io)
format, generated from the same rule text. They carry the rules and the method. Nothing in them
enforces either: no lint in code, no write guard, no parallel specialists.

[Back to the documentation index](README.md)
