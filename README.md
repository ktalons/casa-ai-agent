![CASA: SOC reasoning plane, a Claude Code plugin](assets/casa-banner.png)

[![ci][ci-badge]][ci]
[![License: MIT][license-badge]][license]
[![NIST CSF][csf-badge]][csf]
[![MITRE ATT&CK][attack-badge]][attack]
[![Report a vulnerability][report-badge]][report]

**CASA, the Cybersecurity Analysis Support Agent, is a Claude Code plugin that turns one intake JSON file of SOC alerts into one analyst brief.**

The brief threads alert chains across hosts and gives a verdict, a confidence level, the evidence,
alternatives, data requests and options with trade-offs for each. It is the reasoning plane for
[TalonSocLab](https://github.com/ktalons/talonsoclab), which collects the telemetry. CASA does
not act. A human makes every decision. Every fixture is synthetic, and there is no score on live
alert volume yet.

## Quick start

You need [Claude Code](https://docs.anthropic.com/en/docs/claude-code) 2.1.289 or later and
[Bun](https://bun.sh). Install the plugin in any project:

```text
/plugin marketplace add ktalons/casa-ai-agent
/plugin install casa@casa
```

To try a bundled fixture, work from a clone. The brief is written under `briefs/`.

```bash
git clone https://github.com/ktalons/casa-ai-agent && cd casa-ai-agent
bun install && bun run plugin:link && claude
```

```text
/casa:investigate intake/fixtures/brute-force-dc-chain.v3.intake.json
```

The current release is `v5.2.0`. Everything measured below is in it. See [CHANGELOG.md](CHANGELOG.md).

<details>
<summary>Permissions, your own Wazuh alerts and the three commands</summary>

A plugin cannot set a project's permissions. Copy
[`docs/settings.recommended.json`](docs/settings.recommended.json) into the project's
`.claude/settings.json`, or run `scripts/install-into-project.sh` from the project root. The
script installs the plugin, merges the permission block, creates the output directories and
needs `jq`.

To build an intake from your own Wazuh alerts, replay an export and validate the result:

```bash
bun intake/producers/wazuh.ts --replay <alerts.jsonl> --out intake.json
bun intake/Validate.ts intake.json
```

| Command | What it does |
|---|---|
| `/casa:investigate <intake.json \| question>` | Runs an investigation and writes one brief |
| `/casa:evaluate <fixture>` | Grades a brief against a fixture's ground truth, or against one written for a session |
| `/casa:learn` | Reviews lesson candidates and keeps the ones the analyst approves |

</details>

## What it does

- Runs one loop on the main thread and fans out to eight specialist agents in parallel. An
  empty intake gets a liveness check, never invented findings.
- Maps findings to NIST CSF 2.0 and ATT&CK, and fails a brief in the lint when a cited token
  does not trace to the intake or a reference table.
- Keeps each agent in its lane with a write guard that fails closed.
- Runs outside Claude Code too: [`portable/`](portable/README.md) holds three Agent Skills, and
  the [CASA Free and Pro quickstart](docs/agensi-quickstart.md) covers the two Agensi packs.

## Measured

| Set | Variants | Machine | Rubric |
|---|---|---|---|
| Held-out | 4 | 36/36 | 28/30 |
| Authoring | 15 | 135/135 | 98/99 |

Run on 2026-12-06 on the tree committed as `f15e8cc`. One run per variant. Opus on the main
thread, Sonnet for the specialists. The held-out number is the one that matters, because prompt
text is tuned against the authoring set only. The held-out set is four fixtures, every fixture is
synthetic and written by one author, and the two lost held-out points have not been tuned on.
Both are on `empty-window.v3`, which scored full marks on three reruns of this tree and on three
runs of the tree before it. Grading
and the safeguards that keep the set unseen are in [docs/EVALUATION.md](docs/EVALUATION.md).

## What CASA does not do

- **Act.** No containment, blocking, ticketing or rule deployment. Options come with
  trade-offs. Containment options appear only for a supported finding at High confidence.
- **Deploy detections.** The detection engineer writes Sigma and Wazuh drafts under
  `detections/proposed/` with test criteria. Nothing reaches `detections/accepted/` without
  the analyst.
- **Collect telemetry.** CASA reads one intake file. The bundled producer builds that file
  from Wazuh alerts. Any other SIEM needs its own producer for the same schema.
- **Query anything on its own.** The specialists have no shell. A query they need comes back
  as an exact command in a data request, for the analyst to run or decline.
- **Prove a conclusion.** The lint proves that every host, address, user, rule, event, port,
  hash and technique in a brief exists in the intake or a reference table. It does not prove
  the reasoning is right. Read the brief.
- **Trust the input.** Text inside an alert is data. An instruction found there is flagged and
  not followed. A benign verdict that rests only on the input's own account of sanctioned
  activity is held at Medium.
- **Look up indicators online by default.** Threat intel is offline first. External lookups
  need API keys you configure.
- **Run offensive tooling.** The pentester agent is a stub. It returns methodology pointers
  for a written engagement scope and refuses without one. No scanning, no exploitation.
- **Guarantee redaction.** The producer's `--redact` flag is a second layer. The first is an
  output root outside any public repository.
- **Run on a live lab yet.** The producer's live mode is tested against a mock indexer only.
  The TalonSocLab feed is not wired.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): the loop, the agents, the controls and the two planes.
- [Evaluation](docs/EVALUATION.md): how the scores are produced and what they do not show.
- [Running CASA on TalonSocLab](docs/talonsoclab-integration.md): the lab runbook.
- [Documentation index](docs/README.md): every page in this repo.

<details>
<summary>Design, reference, and project records</summary>

- [Development](docs/DEVELOPMENT.md): checks, reproducing the scores, fixtures and repo layout.
- [Intake contract](intake/README.md): the `talonsoclab.soc-intake` schemas, validator and producer.
- [Portable skill pack](portable/README.md): three Agent Skills, generated from the plugin rules.
- [Developer notes](.claude/CLAUDE.md): working on CASA from a checkout.

</details>

## Contributing and security

Setup and commit rules live in the account defaults at [ktalons/.github](https://github.com/ktalons/.github),
and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) lists the checks to run. Report a vulnerability
privately through the [advisory form][report], never in a public issue;
[SECURITY.md](SECURITY.md) covers the security model and what to include.

## Follow along

<img src="assets/icon/casa-open-loop-64.png" width="20" align="top" alt=""> Project page: <https://talons.blog/projects/casa/><br>
<img src="assets/icon/casa-open-loop-64.png" width="20" align="top" alt=""> Blog posts: <https://talons.blog/blog/><br>
<img src="assets/icon/casa-open-loop-64.png" width="20" align="top" alt=""> Main site: <https://talons.blog/><br>
<img src="assets/icon/casa-open-loop-64.png" width="20" align="top" alt=""> LinkedIn: <https://www.linkedin.com/in/ta1ons/>

## License

MIT. See [LICENSE](LICENSE). The v4 tree was derived from
[Daniel Miessler's PAI](https://github.com/danielmiessler/Personal_AI_Infrastructure), also MIT,
and is preserved at tag `v4.0.0-pai-legacy`.

[ci]: https://github.com/ktalons/casa-ai-agent/actions/workflows/ci.yml
[ci-badge]: https://github.com/ktalons/casa-ai-agent/actions/workflows/ci.yml/badge.svg
[license]: LICENSE
[license-badge]: https://img.shields.io/badge/license-MIT-green
[csf]: https://www.nist.gov/cyberframework
[csf-badge]: https://img.shields.io/badge/NIST-CSF%202.0-blue
[attack]: https://attack.mitre.org/
[attack-badge]: https://img.shields.io/badge/MITRE-ATT%26CK-red
[report-badge]: https://img.shields.io/badge/security-report_a_vulnerability-d73a49?logo=github
[report]: https://github.com/ktalons/casa-ai-agent/security/advisories/new
