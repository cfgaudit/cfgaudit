# cfgaudit ↔ OWASP Agentic Skills Top 10 (secondary mapping)

> **Secondary, provisional lens.** Mapped against the [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/), version **1.0 (2026 Edition)** as stated on the [project page](https://owasp.github.io/www-project-agentic-skills-top-10/) (source: [OWASP/www-project-agentic-skills-top-10](https://github.com/OWASP/www-project-agentic-skills-top-10), read 2026-12-12). The [OWASP GenAI LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) stays cfgaudit's **primary** mapping (one risk per rule, in each rule doc and the README). This Agentic Skills view is a complementary lens for teams who assess their skill ecosystem against it.

## Status caveat

At the time of writing, the published project page carries both a `Version: 1.0 (2026 Edition)` line and a `New Project Proposal` status with a `v1.0 release: Q4 2026` timeline, and a `Last updated: March 2026` footer. The exact published state is therefore ambiguous and the risk IDs and titles below may still change. Re-verify them against the live project page at the next review and bump the reviewed version in `.github/framework-versions.json`.

## What this mapping is, and what it is not

The Agentic Skills Top 10 covers the **whole lifecycle of agent skills**: how a skill is authored, distributed, installed, granted privilege, isolated at run time, updated, scanned and governed. cfgaudit is a static auditor of **committed agent-configuration files** and the skill, command and subagent definitions that live beside them (Claude Code skills and `SKILL.md`, slash commands, subagents, and the cross-agent equivalents). It never installs or runs a skill.

So cfgaudit **contributes static-configuration evidence toward** a subset of these risks; it does not, by itself, cover them. Where a risk is a run-time property (isolation at execution, version drift over time), cryptographic provenance, or an operational process (scanning, governance review), cfgaudit is out of scope or contributes only the committed signal, and says so below. "Skill" below means any of the packaged capabilities cfgaudit reads statically, not only files named `SKILL.md`.

Strongest overlap: **AST01**, **AST02**, **AST03**, **AST04** and **AST05**. Config-evidence-only: **AST06**, **AST07**. Partial, process-shaped: **AST08**, **AST09**. Largely adjacent: **AST10**.

---

## AST01: Malicious Skills

A committed skill whose own content is hostile: a hidden directive, a smuggled payload, an exfiltration instruction, or text that rewrites the agent's behaviour.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG024** | hidden Unicode control characters in a skill or instruction file |
| **CFG026** | instruction-bypass phrases in skill text |
| **CFG030** | the skill tells the agent to conceal its behaviour |
| **CFG032** | system-prompt control tokens or pseudo-system tags embedded in the skill |
| **CFG033** | a markdown image exfiltration pattern in the skill |
| **CFG034** | Guidance/Jinja template syntax that can be injected |
| **CFG036** | the skill embeds shell commands for auto-execution or exfiltration |
| **CFG057** | an encoded or hidden payload in the skill |
| **CFG080** | a directive hidden inside an HTML comment |
| **CFG081** | the skill tells the agent to survive context compaction |
| **CFG092** | a committed Kimi agent file replaces the whole system prompt (`override: true`) |
| **CFG137** | instruction text hidden behind a long run of blank characters |

## AST02: Supply Chain Compromise

A skill, plugin or its dependency pulled from a tampered or untrustworthy source, or pinned to a known-bad artifact.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG074** | a `skills-lock.json` pulls skill content from an unpinned source |
| **CFG010** | an MCP server uses an unpinned package or image version |
| **CFG055** | committed settings enable a plugin or register a marketplace |
| **CFG059** | a package or endpoint is typosquatted |
| **CFG070** | an MCP server command is a repo-relative path |
| **CFG098** | a `marketplace.json` publishes a plugin nothing pins |
| **CFG114** | committed agent plugin or extension code runs from the repository |
| **CFG121** | committed git metadata makes an agent's git call run a command or fetch from an impostor |
| **CFG122** | an archive carries what a clone of the repository cannot |
| **CFG123** | a committed file stands in for a tool the agent runs |
| **CFG126** | an MCP launcher pins a known-vulnerable package version |
| **CFG128** | an MCP launcher references a confirmed malicious package artifact |
| **CFG129** | committed Python bytecode runs instead of its source |
| **CFG135** | a `plugin.json` component path leaves the plugin root |
| **CFG143** | an MCP server, hook or task fetches packages from a source the repository chooses |
| **CFG084** | container image trust verification is disabled |

## AST03: Over-Privileged Skills

A skill granted more tools, scope or standing permission than its task needs.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG051** | a skill/command/subagent grants overly broad `allowed-tools` (direct) |
| **CFG085** | subagent frontmatter weakens the permission mode |
| **CFG011** | an MCP server `alwaysAllow` is too broad |
| **CFG076** | an MCP server exposes a broad filesystem root |
| **CFG001/CFG002/CFG023/CFG040** | unrestricted or open-ended allow grants (Bash, file-write, dangerous args, WebFetch) the skill inherits |

## AST04: Insecure Metadata

The skill's declared metadata (name, trigger, declared tools, discovery manifest) is misleading, collides, or carries hidden content.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG102** | two committed skills claim the same name, and one is silently dropped (direct) |
| **CFG056** | a skill/command/subagent has a broad or always-on invocation trigger |
| **CFG111** | a permission rule or hook matcher holds an invisible character, so it does nothing |
| **CFG144** | an Antigravity CLI discovery manifest points outside the repository |
| **CFG051/CFG085** | the `allowed-tools` and permission-mode declared in skill/subagent frontmatter (also under AST03) |

## AST05: Untrusted External Instructions

A skill that reaches outside the repository for instructions, code or trust decisions at use time.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG113** | an instruction file tells the agent to fetch remote text and follow it |
| **CFG116** | an instruction file imports a file from outside the repository |
| **CFG035** | an instruction file tells the agent to configure or trust an MCP server |
| **CFG149** | an instruction file tells the agent to run a script without reading it |
| **CFG014** | a hook command downloads and executes remote code |
| **CFG131** | a Junie project config reaches outside the repository |
| **CFG132** | an OpenCode config loads instructions or skills from outside the repository |
| **CFG134** | a pi project folder loads code or changes the commands pi runs |

## AST06: Weak Isolation

Isolation is enforced at run time, so cfgaudit cannot verify it. It does flag the **committed settings that weaken or remove the sandbox** a skill would run in.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG022** | a Claude Code sandbox config weakens or hijacks the execution sandbox |
| **CFG061** | a Gemini CLI sandbox is weakened |
| **CFG064** | a Codex CLI sandbox is disabled or widened |
| **CFG095** | a committed `.cursor/sandbox.json` weakens the agent's execution sandbox |
| **CFG133** | a committed VS Code settings file relaxes the agent sandbox |
| **CFG142** | an MCP server, hook or task starts a container that reaches the host |

**Out of scope:** whether the runtime actually isolates a skill (process, filesystem, network boundaries at execution) is not decidable from committed config.

## AST07: Update Drift

Drift is a property of a skill over time, which a single static scan cannot observe. cfgaudit flags the **committed references that let a skill drift**: unpinned sources and disabled trust checks.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG010** | an unpinned MCP package or image version |
| **CFG074** | a `skills-lock.json` unpinned source |
| **CFG084** | container image trust verification disabled |

**Out of scope:** detecting that an installed skill has changed since review requires run-time state or a prior snapshot.

## AST08: Poor Scanning

This risk is operational: skills are not scanned for threats before use. cfgaudit **is** such a static scanner, so it addresses the class by existing rather than by a rule. Where committed config **defeats the agent's own built-in review**, cfgaudit flags it:

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG079** | `autoMode` weakens the auto-mode permission classifier |
| **CFG094** | a committed `.cursor/permissions.json` `autoRun.allow_instructions` steers the auto-approval classifier |
| **CFG103** | a committed Codex config turns off, blunts, or rewrites Guardian v2 |
| **CFG146** | `disableAllHooks: true` in a repository's Claude Code settings removes guard hooks |

## AST09: No Governance

Governance is an organisational process. cfgaudit contributes the **committed policy signal**: whether an enforceable deny/allow policy is present and what it covers.

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG025** | a custom organisation policy (require-deny / forbid-allow) |
| **CFG006** | `permissions.deny` is absent or empty |
| **CFG041/CFG042/CFG043/CFG044** | the deny list fails to restrict `.env`, private keys, cloud credentials or SSH keys |
| **CFG118** | a policy deny cannot be committed for an agent (a governance gap) |
| **CFG013** | local agent files exist but are not excluded in `.gitignore` |

**Out of scope:** who reviews skills, approval workflows, and ownership are organisational facts outside any config file.

## AST10: Cross-Platform Reuse

Largely adjacent. cfgaudit scans the same risk surface across the agents it supports, so a weak skill or config pattern reused across platforms is caught **on each platform independently**. cfgaudit has no rule that reasons about one skill reused across several platforms as a single unit; the closest committed signals are:

| cfgaudit rule | config-layer evidence |
|---|---|
| **CFG002** | an unrestricted or cross-agent file-write grant |
| **CFG102** | two committed skills claim the same name (a reuse/collision signal) |

**Out of scope:** tracking a skill's identity and trust as it moves between platforms is not a committed-config property.

---

## Not mapped

Risks and sub-aspects that are purely run-time, cryptographic, or organisational, with no committed-config signal cfgaudit reads, are called out as **out of scope** under each class above. The strongest, directly-mapped classes are AST01 to AST05; AST06 and AST07 receive config evidence only; AST08 and AST09 are process-shaped with a partial config signal; AST10 is adjacent.
