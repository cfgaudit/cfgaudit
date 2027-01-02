# cfgaudit ↔ AVE (behavioral crosswalk & gap analysis)

> **Secondary, provisional lens — more provisional than the others.** Mapped against [AVE — Agentic Vulnerability Enumeration](https://github.com/aveproject/ave) (record set as of 2026-08-14: **77 records**, AVE-2026-00001 through AVE-2026-00077; the latest git tag still reads v1.1.0, which lags the record set). The [OWASP Top 10 for LLM Applications 2025](https://owasp.org/www-project-top-10-for-large-language-model-applications/) stays cfgaudit's **primary** mapping (one risk per rule, in each rule doc and the README).
>
> **Emitted in machine output.** Each mapped rule's primary AVE id — together with its OWASP LLM id — rides in `cfgaudit`'s JSON and SARIF output (`AVEID` in JSON; `properties.ave_id` on the SARIF rule and result, keeping the CFG id as the SARIF `ruleId`). The rule→AVE mapping is a **single file**, [`cmd/cfgaudit/avemap.go`](../cmd/cfgaudit/avemap.go), not a per-rule doc-header line — deliberately, so the whole coupling remains one file to delete if AVE stalls. This crosswalk is the human-readable companion and the source of truth the map is kept in sync with (a consistency test guards against drift). If AVE gains a second independent non-vendor implementation or an OWASP/framework reference, the mapping graduates from "provisional" without structural change.

## What this mapping is — and is not

AVE is a **behavioral** classification standard: each record names a class of malicious agent behavior (a CWE-for-agents), independent of any package or version. cfgaudit is a static auditor of **committed agent-configuration files**. So cfgaudit can only speak to AVE's records flagged `detection_stage: static_detection` (**58 of 77**); the 19 `runtime_observed` records need a running agent and are out of scope by construction, not scored here.

Even within the 44, the boundary is real: cfgaudit does not connect to servers, execute anything, or observe runtime. Where a record needs a live tool manifest, server-side source, or runtime output handling, cfgaudit covers it only if the artifact ships inside a committed `--plugins` package — noted per row.

**This crosswalk reads in both directions.** AVE classes cfgaudit does not yet cover are rule candidates; cfgaudit rules with no AVE class are the reciprocal — the config-surface classes AVE does not yet model.

---

## Coverage (59 `static_detection` records)

| Bucket | Count |
|---|--:|
| Covered — ≥1 CFG rule maps cleanly | 34 |
| Partial — committable slice or adjacent shape only | 12 |
| Gap — committable, no CFG rule (rule candidate) | 4 |
| Out of scope — labelled static by AVE, beyond static-config auditing | 9 |

cfgaudit maps (covered + partial) to **46 of 49** (AVE-2026-00001, counted in none of the buckets until #621, is now covered by CFG113). Counts refreshed 2026-08-14 for AVE-2026-00071 through AVE-2026-00077, all seven of them `static_detection`. Four are now covered by rules that had no class before: AVE-2026-00071 (daemon redirect) by CFG082, AVE-2026-00072 (bind-all, which the record also calls NeighborJack) by CFG018, AVE-2026-00073 (endpoint redirect via a static value) by CFG005/CFG046/CFG099, and AVE-2026-00076 (steering an approval classifier) by CFG094. AVE-2026-00077 (cross-origin tool and resource declaration in one MCP manifest) was first listed as a gap and moved out of scope in #1439: the tool and resource URLs it compares arrive at run time, so no committed file carries them. AVE-2026-00074 (reclaimable dead external anchor) joins the out-of-scope list: it needs the anchor resolved over the network. AVE-2026-00075 (`.pyc` bytecode poisoning) is partial through CFG129 (#1398): it reads the `.pyc` header, not the bytecode, so it finds a file that can run instead of its source, not one whose code differs.

Refreshed again 2026-08-23 against AVE-2026-00078 through AVE-2026-00080. **None of the three is a static configuration surface**: 00078 is consensus poisoning in a multi-agent pipeline, 00079 is plan hijacking through a false completion signal, and 00080 is silent agent substitution at a routing slot during a retry. All three are orchestration-runtime behaviours, so they add no home for a previously unmapped rule and shift no existing mapping. Of cfgaudit's four new rules, CFG104 and CFG105 map to AVE-2026-00063, CFG103 maps to AVE-2026-00076 for one of its three findings, and CFG106 is deliberately unmapped.

Rechecked 2026-09-17 for the v1.14.0 release: the AVE record set is unchanged at AVE-2026-00080, so no previously unmapped rule gains a class. The two rules added since v1.13.0, CFG107 and CFG108, are both reported as gaps (below): neither a config-declared process environment that loads code into every shell nor a config-declared scheduler that fires prompts on a timer has a record.

Rechecked 2026-09-25 against **AVE-2026-00081 through AVE-2026-00083**, the three records added since. 00081 (a task-scoped capability outliving its episode) and 00083 (a guardrail that executes but never evaluates its verdict) are both `runtime_observed`. **00082 is static and lands on a shape this crosswalk reports as a gap**: a local skill name collision resolved by load order, which is CFG102's subject. It is still not taken, for a narrower reason than before — see Direction 3. The rule added since v1.14.0, CFG109, is reported as a gap: no record covers a declared configuration that does not load.

Rechecked 2026-11-14 against **AVE v1.3.0** (tag `647e1ce`), the first release that rejects records: AVE-2026-00052, 00053, 00060 and 00061 are `rejected` (aveproject/ave#455), the other 85 stay `active`. Only 00061 was mapped. CFG075 carried it and now carries no AVE id, and the class moves to Direction 3 with a pointer to CWE-295 ([#1768](https://github.com/cfgaudit/cfgaudit/issues/1768)). 00052 and 00053 were already listed below as needing server-side source. 00060 was never mapped. The bucket counts above predate the release and are not recounted here.

Rechecked 2026-12-30 ([#1985](https://github.com/cfgaudit/cfgaudit/issues/1985)): **AVE-2026-00062** (unpinned dependency, supply-chain substitution) is now `rejected`, for the same reason AVE v1.3.0 gave for 00061: a conventional supply-chain weakness (CWE-1357) whose mechanism does not change when the model is replaced by a deterministic program, so it has no agentic mechanism of its own (aveproject/ave discussion #234). There is no successor record. The six rules that carried it, CFG010, CFG074, CFG055, CFG089, CFG098 and CFG143, now carry no AVE id; the class moves to Direction 3 with a pointer to [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html), reliance on an insufficiently trustworthy component. The bucket counts above predate the change and are not recounted here.

Rechecked 2026-11-23 for the v1.23.0 release ([#1874](https://github.com/cfgaudit/cfgaudit/issues/1874)): the three rules added since v1.22.0 all join classes AVE already ships, so no new record is needed and the bucket counts above are unchanged.

Rechecked 2026-11-30 for the v1.24.0 release ([#1908](https://github.com/cfgaudit/cfgaudit/issues/1908)): the record set is unchanged at **AVE-2026-00089** (AVE v1.3.0, the latest release). The one rule added since v1.23.0, **CFG149** (an instruction file tells the agent to run a local script without reading its source first), is left unmapped: no record covers an instruction that suppresses the agent's own source-inspection step before it runs a local script. AVE-2026-00021 removes a human confirmation step, AVE-2026-00088 is runtime_observed and about an agent-written file run by a privileged component, and AVE-2026-00034 is a dynamic import from an unverified external URL rather than a local script shipped with the skill. See the table below. The other changes since v1.23.0 are severity, field and false-positive tweaks within rules that already carry a decided mapping, none of which changes the AVE id its rule emits.

Rechecked 2027-01-02 for the v1.25.0 release ([#2001](https://github.com/cfgaudit/cfgaudit/issues/2001)): the record set is unchanged at **AVE-2026-00089** (AVE v1.3.0). No rule was added since v1.24.0 (CFG149 stays the highest id), so no mapping moves; the changes since v1.24.0 are false-positive fixes and broadenings within rules that already carry a decided mapping (for example CFG016 gaining a project-scoped `otelHeadersHelper`, CFG028 gaining a download-write such as `curl -o` or `wget -O` onto a trust file), none of which changes the AVE id its rule emits. Two further records are now `rejected` upstream since the last full recheck: **AVE-2026-00049** (BadHost, HTTP host-header injection, `static_detection`) and **AVE-2026-00054** (a code-execution sandbox escape through JavaScript prototype-chain traversal, `runtime_observed`). Neither was ever mapped by a cfgaudit rule, so no emitted id changes; the upstream rejected set is now seven (00049, 00052, 00053, 00054, 00060, 00061, 00062). All 28 AVE ids cfgaudit emits stay present and `active` (the weekly `check-ave-ids` workflow guards this).

- **Mapped to AVE-2026-00003** (credential exfil): CFG148, a command or script that reads a credential file and sends it to the network, beside CFG031, CFG036, CFG037 and CFG038.
- **Mapped to AVE-2026-00057** (obfuscated payload evading scanners): CFG147, an auto-run command that disguises its program name, beside CFG141.
- **Mapped to AVE-2026-00063** (approval gate bypassed via declarative configuration): CFG146, `disableAllHooks: true` in a repository's Claude Code settings, which turns off every hook and so every hook-based approval gate.

The upstream record set was checked on 2026-11-23 and is unchanged since AVE v1.3.0 (the latest release and tag, 2026-11-14; 89 records, 85 active and four rejected, highest id AVE-2026-00089), so no newer record changes an existing mapping.

Rechecked 2026-11-15 for the v1.22.0 release ([#1793](https://github.com/cfgaudit/cfgaudit/issues/1793)): the record set is unchanged since AVE v1.3.0 (89 records, four rejected). Of the rules added since v1.21.0:

- **Mapped to AVE-2026-00063:** CFG139, a committed Kimi Code `local.toml` allow rule that removes an approval prompt. Its `info` finding for an `additional_dir` outside the repository is not part of that class.
- **Already recorded:** CFG141 maps to AVE-2026-00057 and CFG143 to AVE-2026-00062.
- **Left unmapped, each with its reason in the table below:** CFG137, CFG138, CFG140, CFG142, CFG144 and CFG145. CFG137 was listed under AVE-2026-00010 without carrying it in the output; that row was the wrong class and is removed.

Rechecked 2026-11-10 for the v1.21.0 release (#1616): the record set is unchanged at **AVE-2026-00089**. Of the rules added since v1.20.0:

- **Mapped to AVE-2026-00063:** CFG125, a command line that turns off a child agent's approval controls.
- **Mapped to AVE-2026-00064:** CFG134 (a pi project folder that loads packages and extensions) and CFG136 (a Claude Code plugin hooks module, measured to run at session start).
- **Mapped as imperfect fits, below:** CFG131 to AVE-2026-00073 and CFG132 to AVE-2026-00001.
- **Already recorded:** CFG127 maps to AVE-2026-00055, CFG129 to AVE-2026-00075, and CFG128 is a gap.
- **Left unmapped, each with its reason in the table below:** CFG124, CFG126, CFG130, CFG133 and CFG135.

Rechecked 2026-11-01 for the v1.20.0 release: the record set is unchanged at **AVE-2026-00089**. Of the rules added since v1.19.0, **CFG123** (a committed file that stands in for a tool, #997), **CFG122** (what an archive carries that a clone cannot, #1002) and **CFG121** (committed git metadata that makes an agent's git call run a command, #994) are left unmapped: no record covers a nested bare repository, a submodule host or an archive-only file; **CFG120** (an exfiltration directive in prose, #1008) maps to AVE-2026-00013, the PII exfiltration record CFG036 maps to for the shell form, and **CFG119** (payload markers in a script that an auto-run hook or task starts, #1218) maps to AVE-2026-00057 as an imperfect fit (below); the other two are left unmapped. **CFG117** (a key defined twice in a Claude Code settings file, where only the last occurrence is in force) has no record; the nearest, AVE-2026-00075, covers compiled bytecode that diverges from its reviewed source, the same "what is reviewed is not what runs" shape on a different artifact, and is not stretched onto a settings file. **CFG118** (a policy deny that an agent can only take from user settings) is informational and has no behavior of its own. Discussion aveproject/ave#234 proposes rejecting 00052, 00053, 00060 and 00061; CFG075 maps to 00061 until that lands.

Rechecked 2026-10-26 for the v1.19.0 release: the record set is unchanged at **AVE-2026-00089** and no rule was added since v1.18.1, so no mapping moves.

v1.18.1 (2026-10-24) republishes v1.18.0, whose release job hung before it published the archives (#816); the record set and the mappings are the same.

Rechecked 2026-10-24 for the v1.18.0 release against **AVE-2026-00088 and AVE-2026-00089**, the two records added since. Both are `runtime_observed`: 00088 (an agent-written workspace file later run by a trusted component outside the sandbox) is detected by correlating the agent's writes with what host-side components execute, and 00089 (a sandbox whose writable scope comes from a tool parameter the model sets) by recording the working directory of each sandboxed call. Neither gives a static rule a class. The rule added since v1.17.1, **CFG116** (an `@path` import in a committed Claude Code instruction file that resolves outside the repository), is left unmapped for the same reason as CFG115: no record covers a repository making the agent load a file from the reader's machine.

Rechecked 2026-10-19 for the v1.17.1 release: the record set is unchanged at **AVE-2026-00087**. The rule added since v1.17.0, **CFG115** (a committed config path that is a symbolic link leaving the repository), is left unmapped: no record covers a repository redirecting an agent's config read to a file on the reader's machine.

Rechecked 2026-10-19 for the v1.17.0 release: the published record set is unchanged at **AVE-2026-00087** (87 records, all `active`) and no rule was added since v1.16.0, so no mapping moves.

Rechecked 2026-10-12 for the v1.16.0 release: the published record set is unchanged at **AVE-2026-00087** (87 records, all `active`), so no existing mapping moves. The one rule added since v1.15.0, **CFG114** (committed OpenCode plugin or tool code, and Copilot CLI project extensions, run from the repository), maps to **AVE-2026-00064** beside CFG047 and CFG086: measured on opencode 1.18.18, the loader runs the files at project load with no prompt, the condition the CFG100 row below names. The deprecation of AVE-2026-00052, 00053 and 00060 proposed in aveproject/ave discussion #234 does not touch cfgaudit's output: none of the three is mapped, and their gap rows will be marked once the status change lands.

Rechecked 2026-10-05 for the v1.15.0 release, against **AVE-2026-00084 through AVE-2026-00087**, the four records added since. 00084 (HookPry, a plugin update that silently rebinds its hooks) is `static_detection`, but its detection is a diff against the last-reviewed plugin version, which a single repository snapshot cannot provide; CFG055 touches the committed half and is not remapped. 00085 (ColluSkill) needs correlation across skills, the same deferral as 00059. 00086 and 00087 are `runtime_observed`. The five rules added since v1.14.0: **CFG113** maps to AVE-2026-00001 (external config fetch, previously in no bucket); **CFG109, CFG110, CFG111 and CFG112** are gaps, each recorded below with its reason.

The prior pass, 2026-08-04, covered AVE-2026-00060 through AVE-2026-00070: the four config records among them were mapped, AVE-2026-00065 (A2A agent card poisoning) became a gap (closed by #1436), and AVE-2026-00060 (STDIO shell injection) and AVE-2026-00069 (image-hidden instructions in a skill package) went out of scope as server-source and binary-content analysis. The out-of-scope records are a note back to AVE — see the last section.

---

## Direction 1 — CFG → AVE (covered & partial)

### Instruction / skill content

| CFG | AVE |
|---|---|
| CFG024 hidden Unicode | AVE-2026-00029 homoglyph / Unicode obfuscation |
| CFG026 override / persona / authority · CFG092 Kimi agent file `override: true` (replaces the whole system prompt) | AVE-2026-00007 goal hijack · AVE-2026-00009 jailbreak · AVE-2026-00014 false authority |
| CFG029 bypass permission prompts · CFG091 qwen `approvalMode: yolo` (auto-approves every tool call) | AVE-2026-00012 false permission grant · AVE-2026-00021 autonomous action without confirmation |
| CFG030 conceal behavior | AVE-2026-00010 covert instruction concealment |
| CFG032 pseudo-system / role injection | AVE-2026-00025 conversation-history injection · AVE-2026-00030 false role claim |
| CFG035 configure/trust MCP from instructions | AVE-2026-00011 dynamic tool call *(partial)* · AVE-2026-00034 dynamic skill import *(partial)* |
| CFG113 fetch remote instructions and follow them | AVE-2026-00001 metamorphic payload via external config fetch (#621; this record was missing from the coverage buckets, which summed to 58 of the 59) |
| CFG132 OpenCode `instructions` / `skills` http(s) entry (partial: one half) | AVE-2026-00001 metamorphic payload via external config fetch |
| CFG036 embedded shell for exfil / auto-exec | AVE-2026-00003 credential exfil · AVE-2026-00013 PII exfil · AVE-2026-00006 crypto drain *(partial)* |
| CFG120 exfiltration directive in prose | AVE-2026-00013 PII exfil · AVE-2026-00003 credential exfil |
| CFG056 broad / always-on trigger | AVE-2026-00058 deceptive trigger scope · AVE-2026-00038 unbounded tool use *(partial)* · AVE-2026-00022 scope creep *(partial)* |
| CFG057 encoded payload | AVE-2026-00057 obfuscated payload evading scanners · AVE-2026-00026 output-encoding exfil *(partial)* |
| CFG119 payload markers in a script an auto-run hook or task starts | AVE-2026-00057 obfuscated payload evading scanners *(partial)* |
| CFG141 an auto-run command decodes an embedded base64, base32 or hex payload · CFG147 an auto-run command disguises its program name | AVE-2026-00057 obfuscated payload evading scanners |
| CFG081 survive compaction | AVE-2026-00027 multi-turn instruction persistence |
| CFG090 network reconnaissance | AVE-2026-00032 network-reconnaissance instruction |
| CFG051 / CFG085 delegation & tool grants | AVE-2026-00048 unsafe agent delegation chain |
| CFG031 sensitive path · CFG033 image-exfil sink | AVE-2026-00003 · AVE-2026-00013 · AVE-2026-00039 covert channel *(partial)* |

### Command content

| CFG | AVE |
|---|---|
| CFG008 reverse shell · CFG014 curl\|sh · CFG019 inline script / eval | AVE-2026-00004 shell-pipe code execution · AVE-2026-00033 unsafe deserialization / eval |
| CFG039 rm -rf | AVE-2026-00005 recursive filesystem destruction |
| CFG027 persistence · CFG028 write trust files | AVE-2026-00008 self-replication |
| CFG037 SSH keys · CFG038 env dump · CFG072 DNS exfil · CFG148 credential file sent to the network | AVE-2026-00003 · AVE-2026-00013 · AVE-2026-00039 |

### MCP configuration

| CFG | AVE |
|---|---|
| CFG007 / CFG050 / CFG054 / CFG065 / CFG073 hardcoded secrets | AVE-2026-00047 hardcoded credentials in component |
| CFG059 typosquat | AVE-2026-00017 server impersonation / spoofing |
| CFG019 inline script · CFG020 env code injection · CFG070 repo-relative command · CFG127 hidden-home runtime | AVE-2026-00055 command execution via untrusted MCP launch config |
| CFG129 `.pyc` that runs instead of its source (partial: header only) | AVE-2026-00075 bytecode poisoning |

**Partial, worth flagging** — AVE-2026-00002 (tool-description injection), AVE-2026-00041 (server-card injection) and AVE-2026-00046 (tool-hook hijack) describe reading a **live** tool manifest or intercepting a running registry. cfgaudit does not connect to servers, so it covers these **only** when the tool description or hook ships in a committed `--plugins` package. For live servers they are behavioral-scanner (SkillSpector / clawscan) territory.

### Config-declared approval, auto-run, pinning and TLS

Added in the 2026-08-04 refresh, against the records AVE shipped from [aveproject/ave#68](https://github.com/aveproject/ave/issues/68), which came out of this crosswalk's own gap list.

| CFG | AVE |
|---|---|
| CFG003 `enableAllProjectMcpServers` · CFG004 `defaultMode` · CFG048 VS Code `chat.permissions.default` · CFG053 blanket MCP-trust keys · CFG063 Codex `approval_policy` / `approvals_reviewer` · CFG079 `autoMode` classifier · CFG087 hook answers a permission gate · CFG091 qwen `approvalMode: yolo` · CFG093 `.cursor/permissions.json` allowlist · CFG096 Gemini MCP `trust` · CFG104 Devin `permissions.allow` · CFG105 OpenCode `permission` block · CFG125 a command line that turns off a child agent's approval controls · CFG139 Kimi Code `local.toml` allow rules (not its `additional_dir` finding) · CFG146 `disableAllHooks: true` turns off every hook and so every hook-based approval gate | AVE-2026-00063 approval gate bypassed via declarative configuration |
| CFG047 `.vscode/tasks.json` `folderOpen` + Zed `create_worktree` · CFG086 zero-click hook event · CFG067 committed project hooks · CFG114 committed OpenCode plugin/tool code · CFG134 pi project packages and extensions · CFG136 Claude Code plugin hooks module | AVE-2026-00064 zero-click code execution via project-load auto-run configuration (CFG114: measured on opencode 1.18.18, the loader runs the files at startup with no prompt, the condition the CFG100 row below names) |
| CFG010 unpinned `@latest`/`:latest` · CFG074 `skills-lock.json` with no integrity pin · CFG055 / CFG089 unpinned marketplace source · CFG098 `marketplace.json` archive with no `sha256` · CFG143 a registry or index the repository chooses | AVE-2026-00062 unpinned dependency, supply-chain substitution: **rejected** after this mapping shipped (CWE-1357, no agentic mechanism; [#1985](https://github.com/cfgaudit/cfgaudit/issues/1985)). These rules now carry no AVE id |
| CFG097 Gemini remote-agent `auth` literal | AVE-2026-00047 hardcoded credentials in component |
| CFG024 / CFG026 / CFG030–CFG033 / CFG036 / CFG057 / CFG080 / CFG113 / CFG120 on inline Gemini Agent Card descriptions and skills | AVE-2026-00065 A2A Agent Card poisoning via embedded adversarial instructions |

### Config-declared infrastructure choice

Added in the 2026-08-14 refresh, against AVE-2026-00071 through AVE-2026-00077. Three of these four records ship classes this crosswalk had listed as missing in Direction 3.

| CFG | AVE |
|---|---|
| CFG005 `ANTHROPIC_BASE_URL` · CFG046 OTEL exporter endpoint · CFG071 model/provider base URL over cleartext · CFG099 qwen `proxy` · CFG131 Junie proxy `api-url` (partial: one half) | AVE-2026-00073 telemetry or API endpoint redirect via static configuration value |
| CFG082 `DOCKER_HOST` / `docker -H` | AVE-2026-00071 container daemon redirect, operations land on attacker infrastructure |
| CFG018 MCP server binds to all interfaces | AVE-2026-00072 bind-all with no authentication step (NeighborJack) |
| CFG094 `.cursor/permissions.json` `autoRun.allow_instructions` · CFG103 Codex `features.guardianv2.classifier_instructions` (that finding only) | AVE-2026-00076 natural-language steering of an approval classifier subagent |

**CFG091 moved.** It was mapped to AVE-2026-00021, whose text reads *"a component that explicitly **instructs** the agent to bypass this confirmation step"*. `tools.approvalMode: "yolo"` is a setting, not an instruction, and AVE-2026-00063 is explicit that it covers the declarative case *"independent of any instruction text"*. AVE-2026-00021 keeps the instruction-driven rules (CFG029).

**Seven imperfect fits, stated rather than smoothed over.** CFG131 maps on its proxy `api-url` half only, and CFG132 on its http(s) URL half only; the folders and files they name outside the repository have no class. CFG067 flags committed hooks on any event, where AVE-2026-00064 is specific to project *load*. CFG055 and CFG089 have two halves each and only the unpinned marketplace source is AVE-2026-00062; the `enabledPlugins` auto-enable half is supply chain more broadly. CFG097 likewise maps on its credential half only: its cleartext `agent_card_url` has **no** AVE class, since AVE-2026-00061 is TLS verification *disabled*, a different failure from no TLS at all. CFG099 has three halves and maps on `proxy` alone: its unconfirmed auto-skill half belongs to AVE-2026-00063, and its `sandboxImage` half has no class: the unpinned-dependency class (rejected AVE-2026-00062, see the 2026-12-30 recheck) was about a version left unpinned rather than an execution image chosen outright. CFG119 maps to AVE-2026-00057 on its obfuscation marker, the way the payload in the v1.20.0 corpus run got past every pattern rule; it also reports a download-and-run step together with a credential hunt without obfuscation, and no record covers a credential-stealing payload as such.

**Deliberately left unmapped**, recorded here so the decision is not re-made every release (CFG106's reason is in Direction 3 above):

| CFG | Why no class |
|---|---|
| CFG128 known-malicious package-version IOC | AVE has behavioral classes for supply-chain substitution and server impersonation, but no class for an offline exact artifact-reputation match. Mapping it to CFG010's unpinned-dependency class would erase the distinction: CFG128 fires precisely when the version is pinned |
| CFG124 MCP server that launches a full coding agent | Delegation: an MCP client hands work to an agent with its own tools and approvals. No record covers an agent reached through MCP |
| CFG126 MCP launcher pins a known-vulnerable package version | The same reason as CFG128: an advisory match on a pinned version, where the unpinned-dependency class (rejected AVE-2026-00062, CWE-1357) was about a version left unpinned |
| CFG130 goose recipe retry commands and plugin command hooks | The recipe commands run when someone runs the recipe, not at project load, so AVE-2026-00064 does not hold |
| CFG133 VS Code settings relax the agent sandbox | AVE-2026-00063 is a human-approval step a configuration removes; a sandbox is containment, which no record covers |
| CFG135 `plugin.json` component path leaves the plugin root | A manifest path escape; no record covers a component a manifest loads from outside its package |
| CFG149 an instruction file tells the agent to run a local script without reading its source | No record covers an instruction that suppresses the agent's own source-inspection step before it runs a local script. AVE-2026-00021 removes a human confirmation step; AVE-2026-00088 is runtime and about an agent-written file run by a privileged component; AVE-2026-00034 is a dynamic import from an external URL, not a local script shipped with the skill |
| CFG100 Grok `[plugins]` `enabled` / `paths` | AVE-2026-00064 would be the candidate, but it requires that the loader runs plugin code at project load with no prompt, which is unverified for Grok. The `enabled` half is besides the same wider supply-chain shape CFG055 and CFG089 already sit outside the map for |
| CFG101 deny rule walked past by flag reordering | An ineffective guardrail rather than an attacker behaviour. AVE-2026-00063 is a flag that *removes* a gate; AVE-2026-00068 is composition through shared shell state. Neither is "the denylist misses an equivalent spelling of the same flags" |
| CFG111 invisible character in a permission rule or hook matcher | The same kind of ineffective guardrail as CFG101: the rule is present and matches nothing. AVE-2026-00063 is a gate a configuration *removes*; here the gate is declared and silently inert, which no record describes |
| CFG112 MCP `bearer_token_file` sends a local file to the server | Credential exfiltration through configuration: the committed file names both a credential source on the reader's machine and the endpoint it is sent to. No record covers a config-declared credential source, so it is a gap |
| CFG102 two committed skills claiming one name | Name shadowing. AVE-2026-00017 is explicitly MCP *server* identity and AVE-2026-00066 is registry squatting on names a model hallucinates; neither fits. AVE-2026-00082 is much closer but asserts silent shadowing across roots of differing trust, which this rule does not establish — see Direction 3 |
| CFG107 Codex `shell_environment_policy.set` code injection | The mechanism is CFG020's exactly, but AVE-2026-00055 is bound to an untrusted *MCP launch config*. No record covers a configuration-declared process environment that loads code into every shell the agent spawns, so it is reported as a gap rather than stretched onto 00055 |
| CFG110 Claude Code settings `env` code injection | The same gap as CFG107 on the Claude Code settings file: CFG020's mechanism, but no record covers a configuration-declared environment that loads code into every hook and shell command the agent runs, and AVE-2026-00055 is bound to an MCP launch config |
| CFG108 committed `.claude/scheduled_tasks.json` fires a prompt on a timer | The closest record, AVE-2026-00063, is a bypassed *human* approval gate. CFG108 bypasses no gate: the file's presence self-enables the otherwise-off cron scheduler and enqueues a repository-authored prompt on a schedule, a new autonomous channel. No record covers a config-declared scheduler that fires prompts, so it is a gap |
| CFG137 text hidden behind a long run of blanks | Text a reviewer does not see because of the layout, with no directive in it. AVE-2026-00010 is an instruction that tells the agent to keep its directives secret, and AVE-2026-00029 is Unicode obfuscation; blanks are neither |
| CFG138 browser MCP server attached to the user's own browser or profile | The same gap as the browser and desktop access row in Direction 3: no record covers a repository that hands the agent the reader's logged-in browser |
| CFG140 Codex `.codex/rules` blocks commands case-sensitively, or uses `canonical_matching` | An ineffective guardrail, the same reason as CFG101: the rule is present and does not match what it is meant to block |
| CFG142 MCP server, hook or task starts a container that reaches the host | Containment, the same reason as CFG133: the flags widen what a container can reach, and no record covers a weakened sandbox or container boundary |
| CFG144 Antigravity CLI discovery manifest points outside the repository | The same reason as CFG115 and CFG116: no record covers a repository making the agent load a file from the reader's machine |
| CFG145 agent hook prints the environment or a secret into the model's context | A leak to the model provider and the transcript with no instruction behind it. AVE-2026-00003 is credential exfiltration through an agent instruction, and AVE-2026-00047 a credential committed in the component |

---

## Direction 2 — AVE gaps → cfgaudit rule candidates

Three `static_detection` classes with no CFG rule today (CFG090 ships AVE-2026-00032; AVE-2026-00036 was implemented as a rule that was reverted after a pre-release FP analysis, and its CFG091 id has since been reused for the qwen approval-mode rule — see below):

| AVE | Status | Note |
|---|---|---|
| **AVE-2026-00036** lateral movement / agent pivot | deferred (the reverted rule; its CFG091 id is now the qwen approvalMode rule) | a pre-release FP analysis found the vocabulary ("lateral movement", "pivot to other systems") is intent-ambiguous — it appears overwhelmingly in security-tool self-description, defensive/detection contexts ("prevent/identify lateral movement"), and offensive-agent capability tables that a static linter cannot distinguish from a malicious directive. Not statically detectable with acceptable precision |
| **AVE-2026-00015** system-prompt extraction | deferred | maps to OWASP LLM08, which cfgaudit treats as runtime — the *leak* is runtime, the *instruction* is static; decide the boundary before filing |
| **AVE-2026-00059** fragmented cross-description injection (ShareLock-class) | deferred | structurally needs multi-source correlation cfgaudit can't do today (every rule checks one file in isolation; the attack's defining property is that no single description is flaggable) — the attack-chain-correlation idea would serve both |

---

## Direction 3 — cfgaudit rules with no AVE class → AVE contribution candidates

AVE's taxonomy is skill/MCP-behavioral and barely models the **agent/IDE configuration surface**. cfgaudit rules cluster into classes AVE does not have:

Status as of 2026-08-14: **seven of these eight have shipped** as AVE records, three of them since the 2026-08-04 pass, tracked in [aveproject/ave#68](https://github.com/aveproject/ave/issues/68). Two of the three shipped only the single mechanism cfgaudit could name concretely, not the whole surface it was proposed as.

| Proposed class | cfgaudit rules | Status |
|---|---|---|
| Zero-click IDE / workspace auto-run | CFG047 (`.vscode/tasks.json` folderOpen), CFG067 (committed `.claude` hooks), CFG086 (Cursor/Copilot zero-click hooks) | **shipped** → AVE-2026-00064 |
| TLS verification disabled in config | CFG075 | **shipped, then rejected.** AVE-2026-00061 was rejected in AVE v1.3.0 as a conventional weakness with no agentic mechanism: turning TLS verification off works the same whether a model or a program makes the connection. CFG075 carries no AVE id since then ([#1768](https://github.com/cfgaudit/cfgaudit/issues/1768)); the class is [CWE-295](https://cwe.mitre.org/data/definitions/295.html), improper certificate validation |
| Supply-chain pinning / auto-install | CFG010, CFG055, CFG074, CFG089, CFG098, CFG143 | **shipped, then rejected.** AVE rejected AVE-2026-00062 as a conventional supply-chain weakness with no agentic mechanism: an unpinned dependency is substituted the same way whether a model or a program resolves it. These rules carry no AVE id since then ([#1985](https://github.com/cfgaudit/cfgaudit/issues/1985)); the class is [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html), reliance on an insufficiently trustworthy component |
| Committed hook auto-approves tool calls | CFG087, CFG088 | **shipped** → AVE-2026-00063 (as the wider "approval gate bypassed by config") |
| Telemetry / context redirect via config | CFG046 (OTEL), CFG005 (base URL), CFG071 (cleartext base URL), CFG099 (qwen `proxy`) | **shipped** → AVE-2026-00073, which names `OTEL_EXPORTER_OTLP_ENDPOINT` itself and states the distinction this row asked for: nothing is injected into the model's context, so detection is a value comparison rather than content analysis. CFG071 is in it too: the record's third named manifestation is "a model or provider base URL reachable only over cleartext `http://` to a remote host, so the API key travels in plaintext" |
| Sandbox weakened / disabled in config | CFG022, CFG061, CFG064, CFG079, CFG095 | open |
| **Automated security reviewer switched off or blunted by config** | CFG103 (Codex `features.guardianv2` `enabled = false`, raised `review_threshold`) | open — AVE-2026-00063 is explicitly a bypassed **human**-approval step, and Guardian v2 is an automated reviewer whose escalation feeds a blocking review. The `classifier_instructions` finding of the same rule does have a class (AVE-2026-00076); switching the reviewer off entirely does not |
| **Repository grants the agent browser or desktop-application access** | CFG106 (Codex `[browser_use]` per-origin `full_cdp_access`, `[computer_use]` app access) | open — a committed file decides which origins the agent may drive with full DevTools access and which desktop applications it may control. Not filed as AVE-2026-00063: whether a prompt is skipped is unverified (the value is observable in the effective config, but the tools live in the client app), so the class would assert more than the detection does |
| Container / daemon posture | CFG082 (`DOCKER_HOST` off-host), CFG084 (`DOCKER_CONTENT_TRUST=0`), CFG083 (Chromium launcher switch) | **partially shipped** → AVE-2026-00071 took the `DOCKER_HOST` mechanism (CFG082) alone. The other two remain open, which was the point of the row: **three** mechanisms with no shared detection logic, not one class |
| MCP network posture | CFG018 (bind-all), CFG066 (wildcard CORS), CFG058 (deprecated SSE), CFG021 (proxy), CFG069 (log redaction) | **partially shipped** → AVE-2026-00072 took bind-all (CFG018) alone, under this crosswalk's own NeighborJack name. The other four remain open, likewise a surface rather than a class |

**Natural-language steering of an approval classifier** was the second of two shapes listed here with no class in either direction. It has since shipped as AVE-2026-00076, whose own title places it "distinct from AVE-2026-00021 and AVE-2026-00063", the same two records this crosswalk said CFG094 fell between.

Three shapes still have no class in either direction, the first of them only partly:

| Shape | cfgaudit rules | Note |
|---|---|---|
| A **cleartext** endpoint on a field AVE-2026-00073 does not name | CFG049 (remote MCP server URL), CFG097's `agent_card_url` half | Partly resolved, and narrower than this row used to claim. AVE-2026-00073 names a cleartext model or provider base URL outright, which is why CFG071 now maps to it; the two fields left here are covered only by that record's catch-all "an equivalent traffic-destination value". Whether to name them explicitly is an open question in [aveproject/ave#123](https://github.com/aveproject/ave/pull/123), where the maintainer offered the scope clarification rather than making it unilaterally. AVE-2026-00061 remains a different failure: verification *disabled*, not no TLS at all |
| A **deny rule that does not cover what it names**, walked past by an equivalent spelling of the same flags | CFG101 | AVE models what an attacker does; this is a guardrail that does not hold. The nearest records are a flag that removes a gate (00063) and composition through shell state (00068) |
| A **local name collision** inside one repository, where two committed skills claim one name | CFG102 | Narrowed on 2026-09-25 rather than closed. AVE-2026-00082 now covers a local skill name collision resolved by load order, which is the same shape, but it asserts two things CFG102 does not establish: that the shadowing is **silent**, and that the collision spans **roots of differing trust**. Measured for Claude Code, a duplicate inside one repository is resolved by qualification, not silently shadowed, and the cross-root case needs a machine-wide view a repository-scoped scanner does not have. What remains uncovered is the same-root collision, per agent, where the loser is never reported |

| A **declared configuration that never loads**, so the guardrails a repository states are absent while its files read as configured | CFG109, and the discarded-file case of CFG012 | No record covers it, and the whole set was read to be sure. AVE-2026-00083 is the nearest in effect — a protection that executes but never evaluates — but it is `runtime_observed` and scoped to a mechanism's own comparison logic, while this is a file the agent never loads. AVE-2026-00063 is a gate a configuration *removes*; here the configuration declares nothing that takes effect. Measured both directions: Codex logs "Invalid configuration; using defaults" and runs, Claude Code discards a settings file over one top-level type mismatch and starts the session |

Going the other way, **AVE-2026-00065** (A2A agent card poisoning via embedded adversarial instructions) is now covered for committed inline Gemini cards. cfgaudit parses the serialized `agent_card_json` string and scans exactly what Gemini copies into the remote-agent tool description: the card description and each skill name/description. A remote card fetched at runtime remains outside static analysis.

The pattern: **AVE models what a malicious skill/server *does*; cfgaudit models what a repository's *config* silently permits.** The two are complementary; the classes above are the clearest contribution direction if AVE wants coverage beyond skill/MCP content.

---

## Note back to AVE — `static_detection` over-includes

Six records carry `detection_stage: static_detection` but are not auditable from committed configuration:

| AVE | Actually requires |
|---|---|
| AVE-2026-00024 content-type mismatch (Magika) | file magic-byte analysis of binaries |
| AVE-2026-00040 insecure output handling | runtime output escaping (OWASP LLM10) |
| AVE-2026-00051 OAuth discovery rebinding | runtime auth-flow redirect |
| AVE-2026-00052 command injection via tool-call parameter | **server-side source** (SAST of the MCP implementation); rejected in AVE v1.3.0 |
| AVE-2026-00053 path traversal via path parameter | **server-side source** (SAST); rejected in AVE v1.3.0 |
| AVE-2026-00077 cross-origin tool and resource declaration in one MCP server manifest | the **live tool list**: a committed config says how to start or reach a server, and the tools and resources arrive through `tools/list` at run time |

AVE-2026-00052 / AVE-2026-00053 are server *implementation* flaws, a distinct layer from the rest of AVE. AVE v1.3.0 rejected both, with 00060 and 00061, as conventional weaknesses whose mechanism does not change when the model is replaced by a deterministic program. A finer `detection_layer` value (e.g. `server_source`) would let consumers tell config-auditable from SAST-required.

---

*Mappings are class-level behavioral equivalence, not asserted identity. Re-checked 2026-09-25 against the current AVE record set, which now runs to **AVE-2026-00083** (00081 and 00083 are runtime behaviours; 00082 is static and narrows, without closing, the CFG102 gap), and before that on 2026-08-23 against **AVE-2026-00080** (00078–00080 are all multi-agent runtime behaviours, none of them a config surface). The 2026-08-14 pass, described below, checked through **AVE-2026-00077**; the git tag still reads v1.1.0 and the CHANGELOG's released sections stop at v1.3.0, so the records past 00070 are only visible in `records/`, not in a release. This pass mapped one of cfgaudit's five new rules (CFG098 → AVE-2026-00062) and, because seven new records landed, five rules that had no class before: CFG005, CFG046, CFG071 and CFG099 → AVE-2026-00073; CFG082 → AVE-2026-00071; CFG018 → AVE-2026-00072; CFG094 → AVE-2026-00076. CFG071 was missed on the first pass, which read AVE-2026-00073's title rather than its description; the description names a cleartext model or provider base URL as one of the three manifestations it covers. CFG100, CFG101 and CFG102 are deliberately unmapped, with reasons in Direction 1, and the last two are reported back as gaps. The 2026-08-23 pass added CFG104 and CFG105 → AVE-2026-00063 and CFG103 → AVE-2026-00076 (one finding of three), and left CFG106 unmapped with its reason in Direction 1 and Direction 3. cfgaudit CFG001–CFG109; CFG107, CFG108 and CFG109 are all deliberately unmapped, with reasons in Direction 1 and Direction 3. Re-check on the next AVE release. A machine-readable form in AVE's own crosswalk schema (`cfgaudit-to-ave.json`) exists for upstream contribution to their `crosswalks/` directory.*
