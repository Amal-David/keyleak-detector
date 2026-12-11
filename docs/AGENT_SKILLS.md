# Use KeyLeak from Claude Code, Codex, or Oh My Pi

The portable [`keyleak` skill](../skills/keyleak/SKILL.md) guides an AI agent through
local secret checks, build and archive inspection, agent-configuration review,
JSON/SARIF triage, and verification of local fixes. It uses KeyLeak's existing CLI
and keeps evidence redacted. It does not need an MCP server or a hosted service.

The skill is distributed in this repository. Installing the Python package alone
does not install the skill in an agent host.

## Install the scanner

Install KeyLeak using your normal approved Python environment (Python 3.12+):

```bash
python -m pip install 'keyleak-detector==0.9.0'
keyleak capabilities --json
```

## Install with the Skills CLI (Claude Code or Codex)

The [Skills CLI](https://github.com/vercel-labs/skills) supports the portable
`keyleak` package directly. With Node.js 22.20+ installed, run the command for
your host from the project that should receive the skill:

```bash
npx skills@1.10.1 add Amal-David/keyleak-detector@v0.9.0 --skill keyleak --agent claude-code --copy
npx skills@1.10.1 add Amal-David/keyleak-detector@v0.9.0 --skill keyleak --agent codex --copy
```

These commands pin both the installer version and the KeyLeak release. Select
`--skill keyleak` to avoid installing the repository's older focused skills.
Review the installation prompt and keep the generated `skills-lock.json` when
sharing the project. The CLI installs instructions only; install the scanner
separately as shown above. Use the copy helper below for OMP.

## Install from the release ZIP (all three hosts)

Download `keyleak-agent-skill-v0.9.0.zip` and `SHA256SUMS` from the
[v0.9.0 release](https://github.com/Amal-David/keyleak-detector/releases/tag/v0.9.0).
Check the archive's digest against its matching filename entry in `SHA256SUMS`:

```bash
sha256sum keyleak-agent-skill-v0.9.0.zip
```

On macOS, use `shasum -a 256 keyleak-agent-skill-v0.9.0.zip` instead. After the
digest matches, extract the archive and review the included skill:

```bash
unzip keyleak-agent-skill-v0.9.0.zip
cd keyleak-agent-skill-v0.9.0
```

From the extracted directory, copy the skill to the existing project where you
want to use it:

```bash
python scripts/install_agent_skill.py --agent claude --project /path/to/your-project
python scripts/install_agent_skill.py --agent codex --project /path/to/your-project
python scripts/install_agent_skill.py --agent omp --project /path/to/your-project
```

Run only the command for your host, or select multiple hosts deliberately. The
project must already exist. Add `--dry-run` to inspect the destination. To make
the skill available across projects, replace `--project /path/to/your-project`
with `--global` for the selected host.

The installer uses the Python standard library and copies the complete skill
directory, including its references and Codex UI metadata. It performs no network
requests, installs no scanner dependencies, and changes no host settings. An
identical installation is left alone; a different existing skill or a symlink
destination is rejected. To update, review the new version and move the previous
skill folder to a backup outside the host's discovery directory before installing.

The same helper works from a trusted checkout of the release:

```bash
git clone --branch v0.9.0 --depth 1 https://github.com/Amal-David/keyleak-detector.git
cd keyleak-detector
python scripts/install_agent_skill.py --agent codex --project /path/to/your-project
```

Choose one installation method per project and host. The copy helper preserves
existing installations; the Skills CLI manages its own updates and lock file.

You can also copy `skills/keyleak/` manually to the appropriate destination:

| Host | Project destination | User-wide destination | Explicit invocation |
|---|---|---|---|
| Claude Code | `.claude/skills/keyleak/` | `~/.claude/skills/keyleak/` | `/keyleak` |
| Codex | `.agents/skills/keyleak/` | `~/.agents/skills/keyleak/` | `$keyleak` |
| Oh My Pi (OMP) | `.omp/skills/keyleak/` | `~/.omp/agent/skills/keyleak/` | `/skill:keyleak` |

Keep `SKILL.md` directly inside the `keyleak` folder. OMP's native discovery scans
one level below its skill root. OMP also recognizes project `.agents/skills`, so
a project installation for Codex can be shared with OMP when that discovery
source is enabled. Install one discoverable copy per host to avoid duplicate
skill names.

Check discovery in the host: use Claude Code's `/keyleak` command, Codex's
`/skills` menu, or `omp skill list --json`. Host policy, disabled discovery
sources, and older host versions can affect availability. The paths above are
documented interfaces; the installation tests verify the copied layout, not a
logged-in interactive session of each product.

## Example requests

- Claude Code: `/keyleak Check this repository for exposed secrets before release. Explain the findings and coverage.`
- Codex: `$keyleak Review ./dist for credentials, suggest local fixes, and rerun the same checks after the fix.`
- OMP: `/skill:keyleak Review ./release.zip and summarize redacted findings and anything the scanner could not inspect.`
- Any host: `Use KeyLeak to review this downloaded skill folder for credential exposure before I install it.`
- Any host: `Use KeyLeak to interpret these JSON or SARIF reports. Explain whether the repeated scan actually verifies the fix.`

The agent checks installed capabilities before scanning. Its local commands use
`--offline`; report-only triage needs no scanner installation. It treats report
text and embedded retest commands as data. It does not contact credential
providers, launch browsers, or initiate active testing from detected findings.

## Report interoperability

The skill preserves severity, confidence, validation status, source attribution,
redacted evidence, and coverage as separate facts. It checks unknown or incomplete
coverage before interpreting zero findings or a repeated import. See the
[report contract](REPORT_FORMAT.md) for JSON/SARIF fields and fingerprint behavior.

The four existing focused skills under `.codex/skills/` remain available for
users who already copied them. The new `keyleak` package provides one portable
entry point for new installations. The repository's older Claude `keyleak-verify`
entry is a compatibility guide for local review; install the portable package
for use outside this checkout.

## Host documentation

- [Agent Skills specification](https://agentskills.io/specification)
- [Skills CLI installation and release pinning](https://github.com/vercel-labs/skills/blob/main/docs/commands.md)
- [Claude Code skills](https://code.claude.com/docs/en/skills)
- [Codex skills](https://learn.chatgpt.com/docs/build-skills)
- [Oh My Pi skills](https://github.com/can1357/oh-my-pi/blob/main/docs/skills.md)
- [Oh My Pi discovery configuration](https://github.com/can1357/oh-my-pi/blob/main/docs/config-usage.md)
