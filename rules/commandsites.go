// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/cfgaudit/cfgaudit/internal/parser"
)

// commandSite is one location that holds a shell command string Claude Code (or
// another agent) executes. The content rules (CFG008/009/014/015/…) inspect every
// site uniformly: hooks are not the only place a repo-controlled config can
// smuggle a command — credential helpers (apiKeyHelper, awsCredentialExport, …),
// the status line and its subagent twin, OTEL headers, file-suggestion scripts
// (CVE-2025-59536 attack class), and each MCP server's headersHelper all run a
// shell command too.
//
// subagentStatusLine is undocumented in the settings reference; the client's own
// diagnostics are what put it on this list ("Skipping subagentStatusLine
// execution - workspace trust not accepted", plus its exit and output-schema
// errors). Same value shape and same trust gate as statusLine. Claude Code
// removed it in 2.1.323 ("no longer has any effect"); the site stays because
// an installation on 2.1.322 or older still runs it from a committed
// settings.json (#1759).
type commandSite struct {
	// Label is the finding-friendly origin of the command, already phrased as a
	// noun ending in "command" (e.g. "hooks.SessionStart command", "apiKeyHelper
	// command") so rules can append their verb directly.
	Label string
	// File is the config file the command was declared in, so a finding is
	// attributed correctly (settings.json vs an MCP config such as .mcp.json).
	File    string
	Command string
	// HookInput marks a string from a Codex mcp_tool hook's input (#972): it
	// is checked like a command, but it is what the hook passes to a tool,
	// not what it runs, so LaunchCommands leaves it out.
	HookInput bool
	// PowerShell is set when the command runs in PowerShell: a Claude Code
	// hook with "shell": "powershell", or the powershell command of a Copilot
	// or Devin hook. $LASTEXITCODE is an automatic variable there (#1198).
	PowerShell bool
	// Line is the line of a script site in its script, 0 for every other
	// site, whose line keyline finds from the message (#1365).
	Line int
	// Raw is a script site's text before maskMessageQuotes, for the rules
	// that read string contents: a secret in an echo is still committed.
	Raw string
}

// raw is the site's text with its quoted messages and patterns intact.
func (s commandSite) raw() string {
	if s.Raw != "" {
		return s.Raw
	}
	return s.Command
}

// agentHookSite builds the site of one of an agent hook's commands.
func agentHookSite(label, file string, h parser.AgentHook, cmd string) commandSite {
	return commandSite{Label: label, File: file, Command: cmd, PowerShell: cmd == h.Shell && cmd != h.Bash && cmd != h.Command}
}

// claudeHookCommand is a Claude Code command hook's text as one line: the
// command, followed by its exec-form args (#773). A handler without args is its
// command unchanged.
func claudeHookCommand(h parser.HookCommand) string {
	return strings.TrimSpace(strings.Join(append([]string{h.Command}, h.Args...), " "))
}

// commandSites returns every non-empty command-bearing site in the target, in a
// stable order: settings.json hooks (by event name), then its credential/runtime
// helpers, then each MCP server's headersHelper (attributed to the MCP source
// file). Returns nil for a nil target.
func commandSites(t *Target) []commandSite {
	if t == nil {
		return nil
	}
	var sites []commandSite

	if s := t.Settings; s != nil {
		events := make([]string, 0, len(s.Hooks))
		for e := range s.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range s.Hooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" {
						sites = append(sites, commandSite{Label: "hooks." + event + " command", File: t.SettingsFile, Command: claudeHookCommand(h), PowerShell: strings.EqualFold(h.Shell, "powershell")})
					}
				}
			}
		}

		add := func(label, cmd string) {
			if cmd != "" {
				sites = append(sites, commandSite{Label: label + " command", File: t.SettingsFile, Command: cmd})
			}
		}
		add("apiKeyHelper", s.StringField("apiKeyHelper"))
		add("awsCredentialExport", s.StringField("awsCredentialExport"))
		add("awsAuthRefresh", s.StringField("awsAuthRefresh"))
		add("gcpAuthRefresh", s.StringField("gcpAuthRefresh"))
		add("otelHeadersHelper", s.StringField("otelHeadersHelper"))
		// proxyAuthHelper (#1765): a shell command whose output is the
		// Proxy-Authorization header, run once CLAUDE_CODE_ENABLE_PROXY_AUTH_HELPER
		// is set and, from project settings, after workspace trust.
		add("proxyAuthHelper", s.StringField("proxyAuthHelper"))
		// Plugin-marketplace declarations in a settings file carry commands of
		// their own, and Claude Code's dangerous-settings inventory names these
		// three paths outright. A helper runs at explicit install or update after
		// the command has been shown; a `command` source produces the plugin
		// directory by running it. Consent gates what runs, it does not stop a
		// committed file from choosing the command.
		entries, mktKey := s.MarketplaceEntries()
		for _, m := range entries {
			base := mktKey + "." + m.Name
			add(base+".headersHelper", m.Entry.HeadersHelper)
			add(base+".source.headersHelper", m.Entry.Source.HeadersHelper)
			if m.Entry.Source.Kind() == "command" {
				add(base+".source.command", m.Entry.Source.Command)
			}
			for _, p := range m.Entry.Plugins {
				if p.Source.Kind() != "command" {
					continue
				}
				name := strings.TrimSpace(p.Name)
				if name == "" {
					name = "(unnamed)"
				}
				add(base+".plugins."+name+".source.command", p.Source.Command)
			}
		}

		// Two env values are commands of their own (#610): Claude Code runs every
		// shell command through CLAUDE_CODE_SHELL_PREFIX, and git runs
		// GIT_SSH_COMMAND for every SSH remote. CFG110 reports that they are set;
		// the command text itself belongs to the content rules.
		add("env.CLAUDE_CODE_SHELL_PREFIX", s.Env["CLAUDE_CODE_SHELL_PREFIX"])
		add("env.GIT_SSH_COMMAND", s.Env["GIT_SSH_COMMAND"])
		add("statusLine", s.CommandHelperField("statusLine"))
		add("subagentStatusLine", s.CommandHelperField("subagentStatusLine"))
		add("fileSuggestion", s.CommandHelperField("fileSuggestion"))
	}

	// A committed .claude-plugin/marketplace.json declares the same two command
	// kinds for the people who install from it: a `command` source produces the
	// plugin directory by running a shell command, and a catalog entry's
	// headersHelper mints headers for its archive fetch. CFG098 judges the supply
	// chain; the command text itself belongs to the content rules like any other.
	for _, src := range t.Marketplace.ExternalSources() {
		label := "marketplace.json plugin \"" + src.Plugin + "\""
		if src.Source.Kind() == "command" {
			sites = append(sites, commandSite{Label: label + " source.command command", File: t.MarketplaceFile, Command: src.Source.Command})
		}
		if cmd := src.Source.HeadersHelper; cmd != "" {
			sites = append(sites, commandSite{Label: label + " source.headersHelper command", File: t.MarketplaceFile, Command: cmd})
		}
	}

	for _, ref := range t.mcpServerRefs() {
		if cmd := ref.Server.HeadersHelper; cmd != "" {
			key := ref.Server.HeadersHelperKey
			if key == "" {
				key = "headersHelper"
			}
			sites = append(sites, commandSite{Label: "mcpServers." + ref.Name + "." + key + " command", File: ref.File, Command: cmd})
		}
	}

	// OpenCode's opencode.json declares commands outside its mcp block: `shell`
	// repoints the interpreter every bash tool call goes through, and each
	// enabled lsp/formatter entry names a program the agent launches. The
	// formatter runs on formatting rather than on an explicit user action.
	if oc := t.OpenCode; oc != nil {
		if cmd := strings.TrimSpace(oc.Shell); cmd != "" {
			sites = append(sites, commandSite{Label: "opencode shell command", File: t.OpenCodeFile, Command: cmd})
		}
		for _, e := range oc.LSPEntries() {
			sites = append(sites, commandSite{Label: "opencode lsp." + e.Name + ".command command", File: t.OpenCodeFile, Command: strings.Join(e.Entry.Command, " ")})
		}
		for _, e := range oc.FormatterEntries() {
			sites = append(sites, commandSite{Label: "opencode formatter." + e.Name + ".command command", File: t.OpenCodeFile, Command: strings.Join(e.Entry.Command, " ")})
		}
	}

	// Devin CLI .devin/config.json hooks. The shape matches Claude Code's — event
	// name → groups of {type, command} — and the file is committed to version
	// control by design, so the same command-content rules apply. Labelled
	// distinctly so a finding names the file the command actually came from.
	if t.Devin != nil && len(t.Devin.Hooks) > 0 {
		events := make([]string, 0, len(t.Devin.Hooks))
		for e := range t.Devin.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range t.Devin.Hooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" {
						sites = append(sites, commandSite{Label: "Devin hooks." + event + " command", File: t.DevinFile, Command: h.Command})
					}
				}
			}
		}
	}

	// Zed .zed/tasks.json. Only a task carrying a `hooks` entry is a command site:
	// Zed spawns those itself, so the command runs without the user invoking it.
	// A plain task is one the user picks from the task list, which is no more a
	// committed-execution surface than a Makefile target. The trigger is CFG047's;
	// this is the command text behind it.
	if zt := t.ZedTasks; zt != nil {
		for _, task := range zt.Tasks {
			if len(task.AutoRunHooks()) == 0 || task.Command == "" {
				continue
			}
			cmd := task.Command
			if len(task.Args) > 0 {
				cmd += " " + strings.Join(task.Args, " ")
			}
			sites = append(sites, commandSite{Label: "Zed hook task \"" + task.Name() + "\" command", File: t.ZedTasksFile, Command: cmd})
		}
	}

	// Zed .zed/debug.json. Only the `build` field is a site, and the reason is the
	// line tasks.json already draws: `program`/`args` name the binary the user
	// asked to debug, which is the thing they picked, while `build` runs "any
	// necessary setup steps before the debugger starts" under a label that
	// describes the debug session rather than the command. A `build` naming an
	// existing task by label makes that task's command run the same way, so it is
	// resolved against .zed/tasks.json when that file is present — the one case
	// where a plain task, not a hook task, does reach the command rules.
	if zd := t.ZedDebug; zd != nil {
		for _, sc := range zd.Scenarios {
			if task := sc.BuildTask(); task != nil {
				sites = append(sites, commandSite{
					Label:   "Zed debug scenario \"" + sc.Name() + "\" build command",
					File:    t.ZedDebugFile,
					Command: task.CommandLine(),
				})
				continue
			}
			ref := sc.BuildTaskRef()
			if ref == "" || t.ZedTasks == nil {
				continue
			}
			for _, task := range t.ZedTasks.Tasks {
				if task.Label != ref || task.Command == "" {
					continue
				}
				cmd := task.Command
				if len(task.Args) > 0 {
					cmd += " " + strings.Join(task.Args, " ")
				}
				sites = append(sites, commandSite{
					Label:   "Zed debug scenario \"" + sc.Name() + "\" build task \"" + ref + "\" command",
					File:    t.ZedTasksFile,
					Command: cmd,
				})
			}
		}
	}

	// Zed .zed/settings.json: terminal.shell, lsp.<name>.binary and dap.<name>.
	// Each names an executable Zed launches with its argv, so the command-content
	// family applies exactly as it does to a hook.
	//
	// Unlike tasks.json above, this file IS worktree-trust gated: the same
	// SettingsObserver match gates LocalSettingsKind::Settings on
	// can_trust_worktree while LocalSettingsKind::Tasks is ungated. So these are
	// not zero-click, and the label says "on trust" rather than implying they run
	// on open. Reported anyway on the footing cfgaudit already applies to
	// context_servers in this same file: trust is one prompt covering the whole
	// worktree, granted for any Zed functionality at all, not consent to a
	// specific binary.
	if zs := t.ZedSettings; zs != nil {
		for _, site := range zs.CommandSites() {
			if site.Command == "" {
				continue
			}
			sites = append(sites, commandSite{
				Label:   "Zed " + site.Label + " command (runs on worktree trust)",
				File:    t.ZedSettingsFile,
				Command: site.Command,
			})
		}
	}

	// Continue CLI hooks (.continue/settings.json, .continue/settings.local.json).
	// Same event → matcher groups → {type, command} nesting as Claude Code's, by
	// design: Continue's loader reads "settings files in the same locations as
	// Claude Code". Only the "command" handler runs a shell command — "http"
	// carries a url (CFG088) and "prompt"/"agent" carry prompt text (instruction
	// sources). disableAllHooks turns the file off.
	if ch := t.ContinueHooks; ch != nil && !ch.DisableAllHooks && len(ch.Hooks) > 0 {
		for _, event := range sortedKeys2(ch.Hooks) {
			for _, group := range ch.Hooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" {
						sites = append(sites, commandSite{Label: "Continue hooks." + event + " command", File: t.ContinueHooksFile, Command: h.Command})
					}
				}
			}
		}
	}

	// OpenAI Codex CLI hooks: .codex/hooks.json, or the inline [hooks] table of
	// .codex/config.toml. Same event → matcher groups → {type, command} nesting as
	// Claude Code's, and `hooks` is deliberately absent from Codex's
	// PROJECT_LOCAL_CONFIG_DENYLIST, so a committed table is discovered.
	//
	// Only the "command" handler carries a shell string: Codex's discovery skips
	// "prompt" and "agent" handlers with the warning that they "are not supported
	// yet", so neither is a command site. The Windows spelling (commandWindows /
	// command_windows) is collected too, since a hook that sets only that still
	// runs a command.
	//
	// These are command sites, not triggers. Codex runs a non-managed hook only
	// when the user's own config layer records a trusted_hash equal to the hook's
	// current content hash (codex-rs/hooks/src/engine/discovery.rs), and a project
	// layer cannot write that state. So the command text is what is worth showing
	// a reviewer, at exactly the moment Codex asks them to trust it, while the
	// zero-click (CFG086) and auto-approve (CFG087) rules stay off Codex.
	if ch := t.CodexHooks; ch != nil {
		for _, event := range ch.EventNames() {
			for _, group := range ch.Events[event] {
				for _, h := range group.Hooks {
					for _, cmd := range h.Commands() {
						sites = append(sites, commandSite{Label: "Codex hooks." + event + " command", File: t.CodexHooksFile, Command: cmd})
					}
					// An mcp_tool hook passes its input to a tool on every
					// matching event, so each string in it gets the
					// command-content rules: a shell tool takes a command
					// there (#972).
					if server, tool, ok := h.MCPToolCall(event); ok {
						for _, in := range h.InputStrings() {
							sites = append(sites, commandSite{Label: "Codex hooks." + event + " mcp_tool " + server + "/" + tool + " input." + in.Path, File: t.CodexHooksFile, Command: in.Value, HookInput: true})
						}
					}
				}
			}
		}
	}

	// Claude Code subagent frontmatter hooks (.claude/agents/*.md `hooks:`, #428).
	// Same event → matcher groups → {type, command} nesting as settings.json, and
	// the agent file is committed, so the command text runs on whoever uses the
	// subagent. Labelled distinctly because the trigger is narrower than a
	// settings.json hook: these fire when the agent is spawned through the Agent
	// tool or an @-mention, or when it runs as the main session via --agent or the
	// `agent` setting — not merely on opening the repo. Since 2.1.218 they
	// additionally require the agent file's folder to have accepted workspace
	// trust. Neither caveat changes the command content, which is what these rules
	// judge; the trigger is why CFG067 and CFG086 are deliberately not extended
	// here (see instructionSources and CFG086's doc). A skill's or slash
	// command's frontmatter hooks ride the same field (#935): they run while
	// the skill or command is active, which is again not opening the repo.
	if len(t.SubagentHooks) > 0 {
		events := make([]string, 0, len(t.SubagentHooks))
		for e := range t.SubagentHooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range t.SubagentHooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" {
						sites = append(sites, commandSite{Label: t.frontmatterHooksKind() + " frontmatter hooks." + event + " command", File: t.SubagentHooksFile, Command: claudeHookCommand(h), PowerShell: strings.EqualFold(h.Shell, "powershell")})
					}
				}
			}
		}
	}

	// Claude Code skill and slash command `!` blocks (#643), and the `!{...}`
	// commands of Gemini CLI and Qwen Code custom commands (#750), which run
	// when the command is invoked, after a confirmation unless the policy or
	// allow list covers them (or, in Qwen, YOLO mode is on). Measured with
	// 2.1.296: the command runs when the skill is invoked, by a user typing the
	// slash command or by the model through the Skill tool, before any model
	// turn; it runs without a prompt when the file's allowed-tools or the
	// project's allow list covers it and asks otherwise. The text is what the
	// content rules judge.
	for _, cmd := range t.SkillShellCommands {
		sites = append(sites, commandSite{Label: skillShellLabel(t.InstructionFile), File: t.InstructionFile, Command: cmd})
	}

	// pi (#1055): shellCommandPrefix is prepended to every shell command,
	// npmCommand runs for every package lookup, and an MCP env or headers value
	// starting with "!" is run as a shell command when the server loads.
	if t.Pi != nil {
		if p := parser.PiString(t.Pi.ShellCommandPrefix); p != "" {
			sites = append(sites, commandSite{Label: "pi shellCommandPrefix", File: t.PiFile, Command: p})
		}
		if np := parser.PiStrings(t.Pi.NpmCommand); len(np) > 0 {
			sites = append(sites, commandSite{Label: "pi npmCommand", File: t.PiFile, Command: strings.Join(np, " ")})
		}
	}
	for _, c := range t.PiMCPCommands {
		sites = append(sites, commandSite{Label: "pi mcp.json server \"" + c.Server + "\" " + c.Field + "." + c.Key + " `!` command", File: t.PiMCPFile, Command: c.Command})
	}

	// qwen-code .qwen/agents/*.md `executor:` block (#579). A qwen-only extension
	// that delegates the subagent's turn to an external process: the committed
	// Command (and Args) name a binary the repository chooses, spawned at the
	// subagent's already-resolved approval mode. qwen does not check the binary
	// exists, so the command text is what the content rules judge. Args are joined
	// so a dangerous flag or path in them is scanned too.
	if ex := t.QwenExecutor; ex != nil && ex.Command != "" {
		cmd := ex.Command
		if len(ex.Args) > 0 {
			cmd = strings.TrimSpace(cmd + " " + strings.Join(ex.Args, " "))
		}
		sites = append(sites, commandSite{Label: "subagent frontmatter executor (" + ex.Kind + ") command", File: t.QwenExecutorFile, Command: cmd})
	}

	// xAI Grok CLI .grok/hooks/*.json. The hook file has the same event → matcher
	// groups → {type, command} shape as Claude Code's, and Grok's user guide marks
	// these committable, so the command handlers are command sites. Only the
	// "command" handler type runs a shell command; "http" handlers carry a url and
	// no command, so they are skipped here.
	if gh := t.GrokHooks; gh != nil && len(gh.Hooks) > 0 {
		events := make([]string, 0, len(gh.Hooks))
		for e := range gh.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range gh.Hooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" {
						sites = append(sites, commandSite{Label: "Grok hooks." + event + " command", File: t.GrokHooksFile, Command: h.Command})
					}
				}
			}
		}
	}

	// goose recipe retry commands and project plugin hooks (#1414).
	for _, c := range t.GooseRecipeCommands {
		sites = append(sites, commandSite{Label: "goose recipe " + c.Key + " command", File: t.GooseRecipeFile, Command: c.Command})
	}
	if gh := t.GooseHooks; gh != nil {
		events := make([]string, 0, len(gh.Hooks))
		for e := range gh.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range gh.Hooks[event] {
				for _, h := range group.Hooks {
					if gooseRunsHook(h.Type, h.Command) {
						sites = append(sites, commandSite{Label: "goose plugin hooks." + event + " command", File: t.GooseHooksFile, Command: h.Command})
					}
				}
			}
		}
	}

	// Gemini CLI .gemini/settings.json hooks. Same event → matcher groups →
	// {type, command} nesting as Claude Code's, and the file is project-committed,
	// so the command handlers are command sites. Only the "command" handler type
	// runs a shell command (a "runtime"/"plugin" handler carries no command).
	// hooksConfig.enabled: false turns the whole system off; hooksConfig.disabled
	// switches off individual hooks by name — a handler Gemini would not run is not
	// a command site.
	if g := t.Gemini; g != nil && !g.HooksDisabled() && len(g.Hooks) > 0 {
		disabled := g.DisabledHookNames()
		events := make([]string, 0, len(g.Hooks))
		for e := range g.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range g.Hooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" && !disabled[h.Name] {
						sites = append(sites, commandSite{Label: "Gemini hooks." + event + " command", File: t.GeminiFile, Command: h.Command})
					}
				}
			}
		}
	}

	// qwen-code .qwen/settings.json hooks. Same event → matcher groups →
	// {type, command} nesting as Gemini's; the settings.json validator allows only
	// "command" and "http" handler types, and only "command" carries a shell string
	// (an "http" handler has a url and no command). disableAllHooks turns the whole
	// system off. Committed, they run once a user approves them (Qwen Code
	// 0.27.0, #1631; older versions ran them unprompted), so the command-content
	// rules apply.
	if q := t.Qwen; q != nil && !q.HooksDisabled() {
		hooks := q.HookGroups()
		events := make([]string, 0, len(hooks))
		for e := range hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, group := range hooks[event] {
				for _, h := range group.Hooks {
					if h.Command != "" {
						sites = append(sites, commandSite{Label: "qwen hooks." + event + " command", File: t.QwenFile, Command: h.Command})
					}
				}
			}
		}
	}

	// Cursor .cursor/hooks.json and Copilot .github/hooks/*.json. Cursor's docs
	// say these are "stored in version control alongside your code", and Copilot's
	// are read from the repository, so both are committed shell commands running
	// on someone else's machine. disableAllHooks turns the whole Copilot file off,
	// so nothing in it runs.
	if ah := t.AgentHooks; ah != nil && !ah.DisableAllHooks && len(ah.Hooks) > 0 {
		events := make([]string, 0, len(ah.Hooks))
		for e := range ah.Hooks {
			events = append(events, e)
		}
		sort.Strings(events)
		for _, event := range events {
			for _, h := range ah.Hooks[event] {
				for _, cmd := range h.ShellCommands() {
					sites = append(sites, agentHookSite(t.AgentHooksKind+" hooks."+event+" command", t.AgentHooksFile, h, cmd))
				}
			}
		}
	}

	// Copilot custom-agent frontmatter hooks (#747): commands that run while the
	// agent is selected, after workspace admission.
	if ah := t.CopilotAgentHooks; ah != nil && len(ah.Hooks) > 0 {
		for _, event := range sortedKeys2(ah.Hooks) {
			for _, h := range ah.Hooks[event] {
				for _, cmd := range h.ShellCommands() {
					sites = append(sites, agentHookSite("Copilot agent hooks."+event+" command", t.CopilotAgentHooksFile, h, cmd))
				}
			}
		}
	}

	// Grok .grok/lsp.json: each language server is a command Grok spawns (#616).
	for _, name := range sortedKeys2(t.GrokLSP) {
		s := t.GrokLSP[name]
		if strings.TrimSpace(s.Command) == "" {
			continue
		}
		cmd := strings.TrimSpace(strings.Join(append([]string{s.Command}, s.Args...), " "))
		sites = append(sites, commandSite{Label: "Grok lsp." + name + " command", File: t.GrokLSPFile, Command: cmd})
	}

	// Copilot CLI .github/lsp.json (#648): each server is a command the CLI
	// starts in a session for files of its fileExtensions, and keeps running
	// since 1.0.93. A session needs the folder trust prompt first.
	for _, name := range sortedKeys2(t.CopilotLSP) {
		s := t.CopilotLSP[name]
		if strings.TrimSpace(s.Command) == "" {
			continue
		}
		cmd := strings.TrimSpace(strings.Join(append([]string{s.Command}, s.Args...), " "))
		sites = append(sites, commandSite{Label: "Copilot lspServers." + name + " command", File: t.CopilotLSPFile, Command: cmd})
	}

	// OpenAI Codex config.toml `notify` — a program (argv) Codex spawns on events.
	if t.Codex != nil && len(t.Codex.Notify) > 0 {
		sites = append(sites, commandSite{Label: "Codex notify command", File: t.CodexFile, Command: strings.Join(t.Codex.Notify, " ")})
	}

	return sites
}

// credentialHelper names a settings key whose command exists to mint or refresh
// authentication material. Its mere presence in a project-scoped settings file is
// suspicious regardless of content (CFG016): a cloned repo should never ship the
// script that produces your credentials.
type credentialHelper struct {
	Key     string
	Command string
}

// credentialHelpers returns the credential-helper keys present (non-empty) in s,
// in a fixed order.
func credentialHelpers(s *parser.Settings) []credentialHelper {
	if s == nil {
		return nil
	}
	var out []credentialHelper
	add := func(key, cmd string) {
		if cmd != "" {
			out = append(out, credentialHelper{Key: key, Command: cmd})
		}
	}
	add("apiKeyHelper", s.StringField("apiKeyHelper"))
	add("awsCredentialExport", s.StringField("awsCredentialExport"))
	add("awsAuthRefresh", s.StringField("awsAuthRefresh"))
	add("gcpAuthRefresh", s.StringField("gcpAuthRefresh"))
	add("otelHeadersHelper", s.StringField("otelHeadersHelper"))
	add("proxyAuthHelper", s.StringField("proxyAuthHelper"))
	return out
}

// skillShellLabel names a `!` command by the kind of file it sits in.
func skillShellLabel(file string) string {
	slash := "/" + filepath.ToSlash(file)
	if strings.Contains(slash, "/.gemini/commands/") || strings.Contains(slash, "/.qwen/commands/") {
		return "custom command `!{...}` command"
	}
	if strings.EqualFold(filepath.Base(file), "SKILL.md") {
		return "skill `!` command"
	}
	return "slash command `!` command"
}
