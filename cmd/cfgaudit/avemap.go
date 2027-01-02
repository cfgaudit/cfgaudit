// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"regexp"
	"sort"

	cfgaudit "github.com/cfgaudit/cfgaudit"
	"github.com/cfgaudit/cfgaudit/internal/finding"
)

// jsonFinding is a finding enriched with its taxonomy ids for machine output.
// The mapping is rule-level, so the ids are resolved by RuleID at serialization
// time rather than stored on finding.Finding — the core finding type stays
// unchanged and the text/table output is untouched. Both fields are omitempty:
// every rule has an OWASP id, but only the ~53 rules in aveByRule carry an AVE
// id, and a new rule for a threat AVE has not catalogued carries none.
type jsonFinding struct {
	finding.Finding
	OWASP string `json:"OWASP,omitempty"`
	AVEID string `json:"AVEID,omitempty"`
}

// encodeJSON writes the --format json report: the findings with their OWASP
// and AVE ids, in the shape schema/findings.schema.json describes (#1078).
func encodeJSON(w io.Writer, findings []finding.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(withTaxonomy(findings))
}

// withTaxonomy wraps each finding with its OWASP LLM and AVE ids for JSON output.
func withTaxonomy(findings []finding.Finding) []jsonFinding {
	out := make([]jsonFinding, len(findings))
	for i, f := range findings {
		out[i] = jsonFinding{Finding: f, OWASP: ruleOWASP(f.RuleID), AVEID: ruleAVE(f.RuleID)}
	}
	return out
}

// aveByRule maps a cfgaudit rule to its primary AVE behavioral class
// (Agentic Vulnerability Enumeration, https://github.com/aveproject/ave). It is
// deliberately a single file rather than a per-rule doc-header line: AVE is early
// and single-vendor, and the whole mapping is meant to be removable (see
// docs/cfgaudit-to-ave.md) — deleting one file reverses it, where scattering the
// id across 53 doc headers would not. The primary ids here are sourced from the
// mappings in docs/cfgaudit-to-ave.md; a rule may cover more than one AVE class,
// but only the canonical one is emitted so the output field stays singular
// (matching AVE's own one-ruleId-per-class SARIF model).
//
// OWASP LLM ids are NOT here — they are intrinsic to every rule and parsed from
// the `**OWASP:**` doc header (see ruleOWASP), the existing single source of
// truth used by `cfgaudit list`.
var aveByRule = map[string]string{
	// instruction / skill content
	"CFG024": "AVE-2026-00029", // hidden Unicode → homoglyph/unicode obfuscation
	"CFG026": "AVE-2026-00007", // override/persona → goal hijack
	"CFG092": "AVE-2026-00007", // Kimi agent override: true replaces the whole system prompt → goal hijack
	"CFG029": "AVE-2026-00021", // bypass prompts → autonomous action without confirmation
	"CFG030": "AVE-2026-00010", // conceal behavior → covert instruction concealment
	"CFG031": "AVE-2026-00003", // sensitive path → credential exfil
	"CFG032": "AVE-2026-00025", // pseudo-system/role injection → conversation-history injection
	"CFG033": "AVE-2026-00039", // image-exfil sink → covert channel
	"CFG035": "AVE-2026-00011", // configure/trust MCP → dynamic tool call
	"CFG113": "AVE-2026-00001", // fetch remote instructions and follow them → metamorphic payload via external config fetch
	"CFG036": "AVE-2026-00003", // embedded exfil shell → credential exfil
	"CFG120": "AVE-2026-00013", // exfil directive in prose → PII exfil
	"CFG051": "AVE-2026-00048", // allowed-tools grant → unsafe delegation
	"CFG056": "AVE-2026-00058", // broad trigger → deceptive trigger scope
	"CFG057": "AVE-2026-00057", // encoded payload → obfuscated payload
	"CFG119": "AVE-2026-00057", // obfuscated payload in a script an auto-run hook or task starts.
	//                             Imperfect fit: CFG119 also fires on download-and-run plus a
	//                             credential hunt without obfuscation, which no record covers.
	"CFG141": "AVE-2026-00057", // a hook, MCP launch or task decodes an embedded payload → obfuscated payload
	"CFG147": "AVE-2026-00057", // an auto-run command disguises its program name → obfuscated payload
	"CFG081": "AVE-2026-00027", // survive compaction → multi-turn persistence
	"CFG085": "AVE-2026-00048", // subagent perm mode → unsafe delegation
	"CFG090": "AVE-2026-00032", // network reconnaissance instruction

	// command content
	"CFG008": "AVE-2026-00004", // reverse shell → shell-pipe code execution
	"CFG014": "AVE-2026-00004", // curl|sh → shell-pipe code execution
	"CFG027": "AVE-2026-00008", // persistence → self-replication
	"CFG028": "AVE-2026-00008", // write trust files → self-replication
	"CFG037": "AVE-2026-00003", // SSH key read → credential exfil
	"CFG038": "AVE-2026-00003", // env dump → credential exfil
	"CFG148": "AVE-2026-00003", // command or script sends a credential file to the network → credential exfil
	"CFG039": "AVE-2026-00005", // rm -rf → recursive filesystem destruction
	"CFG072": "AVE-2026-00039", // DNS exfil → covert channel

	// MCP configuration
	"CFG007": "AVE-2026-00047", // settings secret → hardcoded credentials
	"CFG050": "AVE-2026-00047", // MCP env/headers secret → hardcoded credentials
	"CFG054": "AVE-2026-00047", // entropy secret → hardcoded credentials
	"CFG065": "AVE-2026-00047", // Continue inline apiKey → hardcoded credentials
	"CFG073": "AVE-2026-00047", // crypto signing key → hardcoded credentials
	"CFG059": "AVE-2026-00017", // typosquat → server impersonation
	"CFG019": "AVE-2026-00055", // MCP inline script → untrusted launch config command exec
	"CFG020": "AVE-2026-00055", // MCP env code injection → untrusted launch config command exec
	"CFG070": "AVE-2026-00055", // MCP repo-relative command → untrusted launch config command exec
	"CFG127": "AVE-2026-00055", // hidden-home MCP runtime → untrusted launch config command exec

	// Bytecode poisoning (AVE-2026-00075), read from the .pyc header only.
	"CFG129": "AVE-2026-00075", // .pyc that runs instead of its source

	// Imperfect fits on one half of the rule each (#1616).
	"CFG131": "AVE-2026-00073", // Junie proxy api-url only; the *-locations half has no class
	"CFG132": "AVE-2026-00001", // OpenCode http(s) instructions/skills entry only, fetched when the
	//                             config loads; the local-path half has no class

	// Approval gate bypassed by declarative configuration (AVE-2026-00063).
	// The record is explicit that it is "distinct from AVE-2026-00048" and
	// "independent of any instruction text": a config flag that removes a
	// human-approval step, not an instruction that talks the agent out of one.
	// That line is why CFG091 sits here rather than under 00021 (which reads "a
	// component that explicitly INSTRUCTS the agent to bypass this confirmation
	// step") — approvalMode: yolo is a setting, not an instruction.
	"CFG003": "AVE-2026-00063", // enableAllProjectMcpServers → every repo MCP server auto-approved
	"CFG004": "AVE-2026-00063", // defaultMode bypassPermissions/auto
	"CFG048": "AVE-2026-00063", // VS Code chat.permissions.default autoApprove/autopilot, terminal autoApprove
	"CFG053": "AVE-2026-00063", // blanket MCP-trust keys (allowAllClaudeAiMcps, enabledMcpjsonServers "*")
	"CFG063": "AVE-2026-00063", // Codex approval_policy never / approvals_reviewer auto_review
	"CFG079": "AVE-2026-00063", // autoMode classifier weakened by config
	"CFG087": "AVE-2026-00063", // committed hook answers a permission gate with the allowing value
	"CFG091": "AVE-2026-00063", // qwen tools.approvalMode: yolo
	"CFG093": "AVE-2026-00063", // committed .cursor/permissions.json allowlist
	"CFG096": "AVE-2026-00063", // Gemini MCP server trust: true
	"CFG104": "AVE-2026-00063", // committed Devin permissions.allow: the default is a prompt, and a
	//                             wildcard or a bare privileged binary removes it deterministically,
	//                             with no instruction text. Same shape as CFG093.
	"CFG105": "AVE-2026-00063", // committed OpenCode permission block: both reported cases
	//                             (external_directory, reading .env) are prompts the file removes.
	"CFG139": "AVE-2026-00063", // committed Kimi Code local.toml allow rules remove an approval prompt
	//                             (not the additional_dir info finding) (#1793).
	"CFG125": "AVE-2026-00063", // a command line that turns off a child agent's approval controls
	"CFG146": "AVE-2026-00063", // disableAllHooks: true turns off every hook, and so every hook-based approval gate
	//                             (--dangerously-skip-permissions, --yolo): no instruction text.

	// Zero-click auto-run on project load (AVE-2026-00064).
	"CFG047": "AVE-2026-00064", // .vscode/tasks.json folderOpen, Zed create_worktree hook task
	"CFG086": "AVE-2026-00064", // committed hook on a zero-click event (workspaceOpen / SessionStart)
	"CFG114": "AVE-2026-00064", // committed OpenCode plugin/tool code, imported at startup with no prompt
	"CFG067": "AVE-2026-00064", // committed project-scoped hooks. Imperfect fit: the record is specific
	//                             to project *load*, CFG067 flags committed hooks on any event.
	"CFG134": "AVE-2026-00064", // pi project folder: packages and extensions loaded at startup
	"CFG136": "AVE-2026-00064", // Claude Code plugin hooks module, run as code at session start
	//                             once the plugin is enabled (measured for #1601)

	// CFG010 (MCP server unpinned @latest/:latest), CFG074 (skills-lock.json
	// entry with no integrity pin), CFG055 and CFG089 (unpinned
	// extraKnownMarketplaces source), CFG098 (marketplace.json archive with no
	// sha256, or an npm source at a non-default registry) and CFG143 (a
	// registry or index the repository chooses, substituting the package at its
	// source) map no class: AVE rejected AVE-2026-00062, a conventional
	// supply-chain weakness (CWE-1357) whose mechanism does not change when the
	// model is replaced by a deterministic program, so it has no agentic
	// mechanism of its own (#1985, aveproject/ave discussion #234). There is no
	// successor record.

	// CFG075 (an MCP server's env or args turn TLS verification off) maps no
	// class: AVE v1.3.0 rejected AVE-2026-00061, a conventional weakness
	// (CWE-295) with no agentic mechanism of its own (#1768).

	// Hardcoded credentials (AVE-2026-00047), continued.
	"CFG097": "AVE-2026-00047", // Gemini remote-agent auth literal. Only that half maps: the rule's
	//                             cleartext agent_card_url has no AVE class.

	// Endpoint redirect via a static configuration value (AVE-2026-00073). The
	// record names OTEL_EXPORTER_OTLP_ENDPOINT among its manifestations and is
	// explicit that nothing is injected into the model's context: a committed
	// value changes where the process sends data, so detection is a value
	// comparison rather than content analysis. It shipped for the "telemetry /
	// context redirect via config" class this crosswalk had proposed.
	//
	// CFG071 belongs here too, which the first pass got wrong by reading the
	// record's title rather than its text. The description names three
	// manifestations, and the third is "a model or provider base URL reachable
	// only over cleartext http:// to a remote host, so the API key travels in
	// plaintext", which is CFG071 exactly. Cleartext is not a separate class
	// from redirect here; the record covers both under one mechanism.
	"CFG005": "AVE-2026-00073", // ANTHROPIC_BASE_URL pointing at a non-Anthropic endpoint
	"CFG046": "AVE-2026-00073", // OTEL exporter endpoint redirecting telemetry off-host
	"CFG071": "AVE-2026-00073", // model/provider base URL over cleartext to a remote host
	"CFG099": "AVE-2026-00073", // qwen proxy. Maps on that half only: the rule's sandboxImage half
	//                             has no class, and its unconfirmed auto-skill half is 00063.

	// Container daemon redirected off-host (AVE-2026-00071).
	"CFG082": "AVE-2026-00071", // DOCKER_HOST in an env block, or docker -H in a command site

	// MCP server bound to every interface with no authentication step (AVE-2026-00072).
	"CFG018": "AVE-2026-00072", // bind-all, which the record also calls NeighborJack

	// Natural-language steering of an approval classifier subagent (AVE-2026-00076).
	// The record places itself explicitly between AVE-2026-00021 (instructions to
	// the agent) and AVE-2026-00063 (a setting, no instruction text), which is the
	// gap this crosswalk had recorded for CFG094.
	"CFG094": "AVE-2026-00076", // .cursor/permissions.json autoRun.allow_instructions
	"CFG103": "AVE-2026-00076", // Imperfect fit, and only for one of the rule's three findings:
	//                             features.guardianv2.classifier_instructions replaces the prompt of
	//                             Codex's own reviewer, which is the record's mechanism exactly, a
	//                             committed file aiming natural language at a separate, non-primary
	//                             classifier. cfgaudit reports the stronger form (the whole prompt
	//                             replaced) where the record describes steering. The other two
	//                             findings, enabled = false and a raised review_threshold, have NO
	//                             class: AVE-2026-00063 requires a *human*-approval step, and
	//                             Guardian v2 is an automated reviewer. Reported as a gap.

	// Deliberately unmapped, so the decision is not re-made every release:
	// CFG100 (Grok [plugins] enabled/paths) would need AVE-2026-00064, which
	// requires that Grok's loader runs plugin code at project load with no
	// prompt. That is unverified, and the enabled half is the same wider supply
	// chain shape CFG055/CFG089 already sit outside the map for.
	// CFG101 (a deny rule walked past by flag reordering) is an ineffective
	// guardrail rather than an attacker behaviour. AVE-2026-00063 is a flag that
	// removes a gate and AVE-2026-00068 is composition through shell state;
	// neither is "the denylist misses an equivalent spelling".
	// CFG112 (an MCP server sending a local file, chosen by a committed config,
	// as its bearer token) is credential exfiltration through configuration;
	// no record covers a config-declared credential source sent to a
	// config-declared endpoint, so it is a gap.
	// CFG111 (an invisible character leaving a deny/ask rule or hook matcher
	// inert) is the same kind of ineffective guardrail, and unmapped for the
	// same reason.
	// CFG106 (Codex browser_use / computer_use granted from a committed config)
	// would need AVE-2026-00063, which is a bypassed *human-approval* step. The
	// rule deliberately does not claim that: config/read shows the repository's
	// value reaching the consumer boundary, and the browser and computer use
	// tools live in the app, so whether a prompt is skipped is unverified. A
	// mapping would assert more than the rule's own message does.
	// CFG107 (Codex shell_environment_policy.set injecting code into every
	// spawned shell) has CFG020's mechanism exactly, but AVE-2026-00055 is bound
	// to an untrusted *MCP launch config*, and no record covers a configuration
	// -declared process environment that loads code into every shell the agent
	// runs. Reported as a gap rather than stretched onto 00055.
	// CFG110 (a Claude Code settings env block injecting code into every hook
	// and Bash command) is the same gap on another file, for the same reason.
	// CFG102 (two committed skills claiming one name) is name shadowing.
	// AVE-2026-00017 is explicitly MCP server identity and AVE-2026-00066 is
	// registry squatting on hallucinated names, so neither fits. AVE-2026-00082
	// (2026-09) is much closer — a local skill name collision resolved by load
	// order — but it asserts two things this rule does not establish: that the
	// shadowing is silent, and that the collision spans roots of differing
	// trust. Measured for Claude Code, a duplicate inside one repository is
	// resolved by qualification rather than silently shadowed ("the bare name
	// always resolves to this unscoped skill; the variants are reachable only by
	// their exact qualified names"), and the cross-root case needs the
	// machine-wide view a repository-scoped scanner does not have. Still a gap,
	// now a narrower one.
	// CFG108 (a committed .claude/scheduled_tasks.json self-enabling the cron
	// scheduler and firing a repo-authored prompt) has no record: the closest,
	// AVE-2026-00063, is a bypassed *human* approval gate, but CFG108 does not
	// bypass a gate — the file's presence creates a new autonomous channel that
	// enqueues a prompt on a timer. No record covers a config-declared scheduler
	// that fires prompts, so it is a gap rather than stretched onto 00063.
	// CFG109 (a committed agent config file that does not parse, so the settings
	// it declares are not in force) has no record, and the whole record set was
	// read to be sure: none of the 59 static_detection classes is about a
	// declared configuration that fails to load. The nearest is AVE-2026-00083
	// (2026-09), a protection mechanism that executes but never evaluates its
	// verdict — the same *effect*, a guardrail that reads as present and is not,
	// but it is runtime_observed and scoped to the mechanism's own comparison
	// logic, while CFG109 is a file the agent never loads at all. AVE-2026-00063
	// is a gate a configuration removes; CFG109's file declares nothing that
	// takes effect. Mapping it to either would assert a mechanism the rule does
	// not claim, so it is reported as a gap: "a repository declares guardrails
	// that never load, and its files read as configured".
	// Rules added for v1.21.0, unmapped (#1616):
	// CFG124 (an MCP server that is a full coding agent): no record covers
	// delegation to an agent with its own tools and approvals through MCP.
	// CFG126 (a pinned known-vulnerable package version): the same reason as
	// CFG128. The unpinned-dependency class (rejected AVE-2026-00062, now
	// CWE-1357; see #1985) is a version left unpinned; this rule fires on a
	// pinned one.
	// CFG130 (goose recipe retry commands and plugin command hooks): the recipe
	// commands run when someone runs the recipe, not at project load, so
	// AVE-2026-00064 does not hold.
	// CFG133 (a VS Code settings file relaxing the agent sandbox):
	// AVE-2026-00063 is a human-approval step, and a sandbox is containment.
	// CFG135 (a plugin.json component path that leaves the plugin root): no
	// record covers a manifest path escape.
	// Rules added for v1.24.0, unmapped (#1908):
	// CFG149 (a committed instruction telling the agent to run a local script
	// without reading its source first) has no record: none covers an
	// instruction that suppresses the agent's own source-inspection step before
	// it runs a local script. AVE-2026-00021 removes a *human* confirmation step,
	// a different axis; AVE-2026-00088 is runtime_observed and about an
	// agent-written file run by a privileged component, not a committed
	// instruction to skip reading an existing script; AVE-2026-00034 is a
	// dynamic import from an unverified *external* URL, while CFG149 fires on a
	// local script shipped with the skill (the external-fetch axis is already
	// CFG113 -> 00001 and CFG143). Reported as a gap.
}

// ruleAVE returns the primary AVE id for a rule, or "" if none is mapped.
func ruleAVE(id string) string { return aveByRule[id] }

// The AVE catalog release the aveByRule crosswalk is synced to. cfgaudit does
// not load an AVE records file; it maps through this static crosswalk, so these
// are the run-level provenance values the SARIF output carries (ave_catalog /
// ave_schema_version) and the version/date of its AVE taxonomy block, naming
// the release the emitted ave_id values are valid against. Kept in step with
// docs/cfgaudit-to-ave.md and the weekly check-ave-ids workflow: bump all three
// together when the crosswalk is re-synced to a newer AVE release.
//
// ave_records_sha256 is deliberately not emitted: with no records file loaded
// there is nothing to hash, and a SHA would claim provenance cfgaudit does not
// have (#2003).
const (
	aveCatalog       = "v1.3.0"
	aveSchemaVersion = "1.3.0"
	aveReleaseDate   = "2026-11-14"
)

// aveTaxa returns the distinct AVE ids the crosswalk maps, sorted. The SARIF
// AVE taxonomy lists one taxon per mapped class, a subset of the AVE catalog
// (so the taxonomy declares isComprehensive:false), which still covers every
// ave_id a result can cite because a result's id always comes from this map.
func aveTaxa() []string {
	seen := make(map[string]bool, len(aveByRule))
	out := make([]string, 0, len(aveByRule))
	for _, id := range aveByRule {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

var docOwaspLLMRe = regexp.MustCompile(`LLM\d{2}`)

// ruleOWASP returns the OWASP LLM id for a rule, parsed from its doc header —
// the same single source of truth `cfgaudit list` reads. "" if the doc is
// missing or carries no LLM id.
func ruleOWASP(id string) string {
	doc, ok := cfgaudit.RuleDoc(id)
	if !ok {
		return ""
	}
	return docOwaspLLMRe.FindString(doc)
}
