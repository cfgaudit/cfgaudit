// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/cfgaudit/cfgaudit/internal/scanroot"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/cfgaudit/cfgaudit/internal/color"
	"github.com/cfgaudit/cfgaudit/internal/config"
	"github.com/cfgaudit/cfgaudit/internal/finding"
	"github.com/cfgaudit/cfgaudit/internal/parser"
	"github.com/cfgaudit/cfgaudit/internal/version"
	"github.com/cfgaudit/cfgaudit/rules"
)

// cfgauditVersion is injected at build time via:
//
//	go build -ldflags "-X main.cfgauditVersion=0.1.0" ./cmd/cfgaudit
//
// Unbranded local builds (`go run`, `go build` without ldflags) report "dev".
var cfgauditVersion = "dev"

func main() {
	os.Exit(run(os.Args, os.Stdin, os.Stdout, os.Stderr))
}

// run is the whole CLI: args is the full command line including the program
// name, as in os.Args, and the return value is the process exit code. Kept
// apart from main so the flag handling and exit codes are testable (#707).
// Helpers it calls still write their own notices to os.Stderr.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Subcommands are dispatched before flag parsing so their args (e.g. a rule
	// ID) aren't mistaken for the scan directory.
	if len(args) >= 2 {
		switch args[1] {
		case "baseline":
			return run(baselineArgs(args), stdin, stdout, stderr)
		case "lock":
			return lockOutput(args[2:], stdout, stderr)
		case "inventory":
			return inventoryOutput(args[2:], stdout, stderr)
		case "explain":
			out, code := explainOutput(args[2:])
			_, _ = fmt.Fprint(stdout, out)
			return code
		case "list":
			out, code := listOutput(args[2:])
			_, _ = fmt.Fprint(stdout, out)
			return code
		case "policy":
			out, code := policyOutput(args[2:])
			_, _ = fmt.Fprint(stdout, out)
			return code
		case "init":
			out, code := initOutput(args[2:], stdin)
			_, _ = fmt.Fprint(stdout, out)
			return code
		}
	}

	fset := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fset.SetOutput(stderr)
	format := fset.String("format", "auto", "output format: auto (table on a TTY, text otherwise), text, table, json, sarif, codeclimate")
	user := fset.Bool("user", false, "also scan the user-scope config of each agent (~/.claude/, ~/.codex/, ~/.cursor/, ~/.gemini/, ...)")
	claudeVersion := fset.String("claude-version", "", "override the Claude Code version used for rule gating (default: detect via `claude --version`)")
	var configPaths stringFlagValues
	fset.Var(&configPaths, "config", "path to a .cfgaudit.yml (default: auto-discover in the scanned dir)")
	plugins := fset.String("plugins", "", "also scan a Claude Code plugin/skill package directory (SKILL.md, hooks, MCP servers)")
	strict := fset.Bool("strict", false, "treat warn findings as errors for the exit code (also: strict: true in .cfgaudit.yml)")
	shellcheck := fset.Bool("shellcheck", false, "run shellcheck on hook/helper commands (requires the shellcheck binary; also: shellcheck: true in .cfgaudit.yml)")
	showVersion := fset.Bool("version", false, "print cfgaudit version and exit")
	baselinePath := fset.String("baseline", "", "report only findings that are not in this baseline file (written by `cfgaudit baseline`); secret findings are always reported")
	writeBaselinePath := fset.String("write-baseline", "", "write the current findings to this baseline file instead of reporting them (what `cfgaudit baseline -o <file>` runs)")
	noColor := fset.Bool("no-color", false, "no colour in the text and table output (also: NO_COLOR; FORCE_COLOR turns it on without a terminal)")

	var only, skip ruleSet
	var contentPaths pathList
	fset.Var(&contentPaths, "content-paths", "also scan these files (globs relative to the scanned dir, comma-separated; flag may be repeated) with the high-precision content rules, e.g. README.md,docs/**/*.md (also: content-paths in .cfgaudit.yml)")
	fset.Var(&only, "only", "run only these rule IDs (comma-separated; flag may be repeated)")
	fset.Var(&skip, "skip", "skip these rule IDs (comma-separated; flag may be repeated)")

	// Same exit codes as the flag package's ExitOnError: 0 for -h, 2 for a
	// bad flag. The error and the usage are already on stderr.
	positional, err := parseInterleaved(fset, args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "cfgaudit %s\n", cfgauditVersion)
		return 0
	}
	if err := checkFormat(*format); err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}

	for _, id := range overlappingRuleIDs(only, skip) {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %s is in both --only and --skip; it does not run\n", id)
	}
	if unknown := unknownRuleIDs(only, skip, rules.All); len(unknown) > 0 {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: --only/--skip references unknown rule(s): %s\n", strings.Join(unknown, ", "))
	}
	// An --only made of typos alone would run nothing and pass a CI gate (#1060).
	if unknownOnly := unknownRuleIDs(only, nil, rules.All); len(only) > 0 && len(unknownOnly) == len(only) {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: --only selects no known rule: %s\n", strings.Join(unknownOnly, ", "))
		return 2
	}

	// A second path used to be ignored without a word, so a typo in it passed
	// a CI gate that scanned only the first (#1047).
	if len(positional) > 1 {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: expected at most one directory, got %d: %s\n", len(positional), strings.Join(positional, " "))
		return 2
	}
	dir := "."
	if len(positional) > 0 {
		dir = positional[0]
	}
	// An archive is unpacked into a private directory and scanned there
	// (#1002); findings name paths inside the archive.
	archive, archiveRoot := "", ""
	var archived archiveResult
	if kind, _ := archiveKind(dir); kind != "" {
		if fi, err := os.Stat(dir); err == nil && fi.Mode().IsRegular() {
			root, res, err := extractArchive(dir)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "cfgaudit: unpack %v\n", err)
				return 2
			}
			defer func() { _ = os.RemoveAll(root) }()
			if len(res.Skipped) > 0 {
				_, _ = fmt.Fprintf(stderr, "cfgaudit: %d archive entries not extracted (outside the archive root, over %d MiB, or a duplicate): %s\n", len(res.Skipped), maxArchiveFile>>20, strings.Join(res.Skipped[:min(len(res.Skipped), 5)], ", "))
			}
			archive, archiveRoot, archived, dir = dir, root, res, root
		}
	}
	// A path that is not a directory would otherwise scan nothing and exit 0,
	// so a mistyped path in CI passes without auditing anything (#710).
	for _, p := range []string{dir, *plugins} {
		if p == "" {
			continue
		}
		if err := requireDir(p); err != nil {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
			return 2
		}
	}

	// Reads of repository content stay inside dir: a committed symlink to a
	// file elsewhere on this machine is reported by CFG115, not read
	// (GHSA-x9h6-c6v9-v699).
	if err := scanroot.Set(dir); err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}
	defer func() { _ = scanroot.Set("") }()

	configPath := ""
	if len(configPaths) > 0 {
		configPath = configPaths[len(configPaths)-1]
	}
	if len(configPaths) > 1 {
		ignored := strings.Join(configPaths[:len(configPaths)-1], ", ")
		_, _ = fmt.Fprintf(stderr, "cfgaudit: --config given more than once; using %s, ignoring %s\n", configPath, ignored)
	}
	cfg, cfgPath, err := loadConfig(configPath, dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}
	if cfgPath != "" {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: using config %s\n", cfgPath)
	}
	for _, u := range cfg.UnknownRuleIDs(knownRuleIDs(rules.All)) {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %s:%d: rules references unknown rule %s; the override has no effect\n", cfgPath, u.Line, u.ID)
	}
	cfg = withStrict(cfg, *strict)

	accept := acceptWith(ruleFilter(only, skip), cfg)

	detected := resolveClaudeVersion(*claudeVersion)

	targets, err := buildTargets(dir, *user)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}
	targets = attachPolicy(dir, targets, cfg)
	if archive != "" {
		// CFG122 reports the archive's .git, so CFG121 stays out of it (#1408).
		for _, t := range targets {
			t.ProjectGitConfig, t.ProjectGitConfigFile = "", ""
		}
		targets = append(targets, &rules.Target{Scope: finding.ScopeProject, ArchiveName: archive, ArchiveEntries: archived.Entries, ArchiveLinks: archived.Links})
	}

	targets, err = withPackageTargets(dir, *plugins, *user, targets)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}
	docTargets, err := contentPathTargets(dir, append(append([]string(nil), cfg.ContentPathGlobs()...), contentPaths...), targets)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}
	targets = append(targets, docTargets...)
	// After content paths, so that a file named there keeps its wider rule set.
	packageDocs, err := capabilityPackageTargets(dir, targets)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %v\n", err)
		return 2
	}
	targets = append(targets, packageDocs...)
	targets = append(targets, escapedLinkTargets()...)
	applyClaudeHooksDisabled(targets)

	if shellCheckEnabled(*shellcheck || cfg.ShellCheckEnabled()) {
		for _, t := range targets {
			t.ShellCheck = true
			t.ShellCheckExclude = cfg.ShellCheckExcludes()
		}
	}

	rules.ResetShellcheckError()
	all := runRules(targets, detected, accept)
	if err := rules.ShellcheckError(); err != nil {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: --shellcheck: %v\n", err)
		return 2
	}
	locateKeyLines(all)
	locateTextLines(all)
	applyCaseAliases(dir, all)
	if archive != "" {
		for i := range all {
			all[i].File = archivePath(archive, archiveRoot, all[i].File)
			all[i].Message = strings.ReplaceAll(all[i].Message, archiveRoot, archive)
		}
	}
	// A message never repeats a credential written in a URL (#1045). After
	// locateKeyLines, which finds the line by the value the message quotes.
	for i := range all {
		all[i].Message = rules.RedactURLs(all[i].Message)
	}
	all = cfg.PostProcess(all, dir)

	if *writeBaselinePath != "" {
		if len(scanroot.ReadErrors()) > 0 {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: could not read every path, so no baseline was written: %s\n", strings.Join(scanroot.ReadErrors(), ", "))
			return 2
		}
		n, secrets, err := writeBaseline(*writeBaselinePath, dir, all)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: write baseline: %v\n", err)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "cfgaudit: wrote %d %s to %s\n", n, pluralize("finding", n), *writeBaselinePath)
		if secrets > 0 {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: %d secret %s left out: a committed secret is leaked either way, so it stays reported until it is removed and rotated\n", secrets, pluralize("finding", secrets))
		}
		return 0
	}
	if *baselinePath != "" {
		b, err := loadBaseline(*baselinePath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: baseline: %v\n", err)
			return 2
		}
		var suppressed int
		var stale []baselineEntry
		all, suppressed, stale = applyBaseline(b, dir, all)
		if suppressed > 0 {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: %d %s in the baseline %s not reported\n", suppressed, pluralize("finding", suppressed), *baselinePath)
		}
		if len(stale) > 0 {
			what := "entry matches"
			if len(stale) > 1 {
				what = "entries match"
			}
			_, _ = fmt.Fprintf(stderr, "cfgaudit: %d baseline %s no finding; run `cfgaudit baseline -o %s` to drop them:\n", len(stale), what, *baselinePath)
			for i, e := range stale {
				if i == 10 {
					_, _ = fmt.Fprintf(stderr, "  ... and %d more\n", len(stale)-10)
					break
				}
				_, _ = fmt.Fprintf(stderr, "  %s %s\n", e.Rule, e.File)
			}
		}
	}

	stdoutFile, _ := stdout.(*os.File)
	resolved := resolveFormat(*format, stdoutFile != nil && isTTY(stdoutFile))
	// "0 findings" for a directory without any agent config reads like a clean
	// repository, so a scan in the wrong directory or after a failed checkout
	// looks like a pass (#1044). The machine formats stay unchanged.
	// Paths that exist but could not be read leave the scan incomplete (#1043).
	readErrs := scanroot.ReadErrors()
	if len(targets) == 0 && len(readErrs) == 0 && (resolved == "text" || resolved == "table") {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: no agent configuration found in %s; nothing was audited\n", dir)
	}
	switch resolved {
	case "json":
		_ = encodeJSON(stdout, all)
	case "sarif":
		if err := encodeSARIF(stdout, all, cfgauditVersion, rules.All); err != nil {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: sarif encode: %v\n", err)
			return 2
		}
	case "codeclimate", "codequality":
		if err := encodeCodeClimate(stdout, all, dir); err != nil {
			_, _ = fmt.Fprintf(stderr, "cfgaudit: codeclimate encode: %v\n", err)
			return 2
		}
	case "table":
		if color.Enabled(*noColor, stdout) {
			var b strings.Builder
			renderTableEntries(&b, groupIdenticalCopies(dir, all), cfgauditVersion)
			_, _ = io.WriteString(stdout, color.Table(b.String()))
		} else {
			renderTableEntries(stdout, groupIdenticalCopies(dir, all), cfgauditVersion)
		}
	default:
		colored := color.Enabled(*noColor, stdout)
		entries := groupIdenticalCopies(dir, all)
		for _, e := range entries {
			line := e.String()
			if colored {
				line = color.TextLine(line)
			}
			_, _ = fmt.Fprintln(stdout, line)
			if len(e.copies) > 0 {
				_, _ = fmt.Fprintln(stdout, copiesLine(e.copies))
			}
		}
		_, _ = fmt.Fprintf(stdout, "\ncfgaudit %s — %s\n", cfgauditVersion, findingsSummary(entries))
	}

	// A path that exists but cannot be read, usually for lack of permission on
	// the scanning machine, used to stop the scan, turn into CFG109, or be
	// skipped without a word (#1043). The scan now covers everything else and
	// names every such path; exit 2 because the result is incomplete.
	if links := scanroot.DanglingLinks(); len(links) > 0 {
		verb := "points to a missing file and was"
		if len(links) > 1 {
			verb = "point to a missing file and were"
		}
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %d symbolic %s %s skipped as absent:\n", len(links), pluralize("link", len(links)), verb)
		for _, p := range links {
			_, _ = fmt.Fprintf(stderr, "  %s\n", p)
		}
	}
	if links := scanroot.LoopingLinks(); len(links) > 0 {
		verb := "loops and was"
		if len(links) > 1 {
			verb = "loop and were"
		}
		_, _ = fmt.Fprintf(stderr, "cfgaudit: %d symbolic %s %s skipped as absent:\n", len(links), pluralize("link", len(links)), verb)
		for _, p := range links {
			_, _ = fmt.Fprintf(stderr, "  %s\n", p)
		}
	}
	if len(readErrs) > 0 {
		_, _ = fmt.Fprintf(stderr, "cfgaudit: could not read %d %s, results are incomplete:\n", len(readErrs), pluralize("path", len(readErrs)))
		for _, p := range readErrs {
			_, _ = fmt.Fprintf(stderr, "  %s\n", p)
		}
		return 2
	}
	return cfg.ExitCode(all)
}

// applyCaseAliases reports a finding in a file the repository commits under
// another spelling than the one cfgaudit looked for (#990) at that spelling,
// and says why it matters: only a case-insensitive filesystem maps the two,
// and that is where the agent reads the file.
func applyCaseAliases(dir string, all []finding.Finding) {
	aliases := scanroot.Aliases()
	if len(aliases) == 0 {
		return
	}
	for i := range all {
		f := &all[i]
		if f.File == "" {
			continue
		}
		abs := absPath(f.File)
		actual := ""
		for want, got := range aliases {
			// A file reached through an aliased directory carries the
			// committed spelling already; a file alias counts only for the
			// path that was looked for, since the committed name can be one
			// the scan also reads in its own right (agents.md).
			switch {
			case strings.HasPrefix(abs, got+string(filepath.Separator)):
				actual = abs
			case abs == want || strings.HasPrefix(abs, want+string(filepath.Separator)):
				actual = got + abs[len(want):]
			default:
				continue
			}
			f.Message += "; the repository commits this file as " + relSlash(absPath(dir), actual) + ", a spelling a case-insensitive filesystem (macOS, Windows) opens as " + relSlash(absPath(dir), want+actual[len(got):]) + " and a case-sensitive one does not: an agent on macOS or Windows reads it, and the spelling has no other reason to exist"
			break
		}
		if actual != "" {
			f.File = actual
			if !filepath.IsAbs(dir) {
				if rel, err := filepath.Rel(absPath(dir), actual); err == nil {
					f.File = filepath.Join(dir, rel)
				}
			}
		}
	}
}

// withPackageTargets adds to targets the plugin and skill packages of the
// scan (--plugins, bundled and root skills) and the files skills ship beside
// SKILL.md (#987). The scan and `cfgaudit lock` share it, so both see the
// same files.
func withPackageTargets(dir, plugins string, user bool, targets []*rules.Target) ([]*rules.Target, error) {
	pluginTargets, err := buildPluginTargets(dir, plugins, user)
	if err != nil {
		return nil, err
	}
	pluginTargets = append(pluginTargets, rootSkillTargets(dir, pluginTargets)...)
	attachSkillShellToPluginSkills(pluginTargets, dir)
	targets = append(targets, dropDuplicateInstructions(targets, pluginTargets)...)
	targets = append(targets, skillHelperTargets(dir, targets)...)
	return append(targets, grokWorkflowTargets(dir, targets)...), nil
}

// applyClaudeHooksDisabled gives every target the effective disableAllHooks of
// the Claude Code settings files in the scan (#745). Claude Code merges the
// settings sources, so the local file wins over the project file and that over
// the user file; the switch then turns off every hook, a plugin's or a
// subagent's included ("Disable all hooks and statusLine execution").
func applyClaudeHooksDisabled(targets []*rules.Target) {
	disabled := false
	for _, scope := range []finding.Scope{finding.ScopeProjectLocal, finding.ScopeProject, finding.ScopeUser} {
		v, ok := claudeSettingsBool(targets, scope, "disableAllHooks")
		if ok {
			disabled = v
			break
		}
	}
	for _, t := range targets {
		t.ClaudeHooksDisabled = disabled
	}
}

// claudeSettingsBool returns key from the Claude Code settings file of the
// given scope, if the scan has one and it sets the key.
func claudeSettingsBool(targets []*rules.Target, scope finding.Scope, key string) (v, ok bool) {
	for _, t := range targets {
		if t.Scope != scope || t.Settings == nil || filepath.Base(filepath.Dir(t.SettingsFile)) != ".claude" {
			continue
		}
		if v, ok = t.Settings.BoolField(key); ok {
			return v, true
		}
	}
	return false, false
}

// requireDir returns an error naming path unless it is an existing directory.
func requireDir(path string) error {
	info, err := os.Stat(path)
	switch {
	case scanroot.IsAbsent(err):
		return fmt.Errorf("%s: no such directory", path)
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s: not a directory", path)
	}
	return nil
}

// loadConfig resolves the .cfgaudit.yml to use: an explicit --config path (error
// if missing) takes precedence over auto-discovery in dir. Returns (nil, "", nil)
// when neither yields a file.
func loadConfig(explicit, dir string) (*config.Config, string, error) {
	if explicit != "" {
		c, err := config.Load(explicit)
		if err != nil {
			return nil, "", err
		}
		return c, explicit, nil
	}
	return config.Discover(dir)
}

// shellCheckEnabled reports whether ShellCheck analysis should run: requested
// (flag or config) and the binary is available. Warns to stderr when requested
// but unavailable, so the scan continues gracefully without shell analysis.
func shellCheckEnabled(requested bool) bool {
	if !requested {
		return false
	}
	if !rules.ShellcheckAvailable() {
		fmt.Fprintln(os.Stderr, "cfgaudit: --shellcheck requested but the shellcheck binary is not on PATH; skipping shell analysis")
		return false
	}
	return true
}

// parseInterleaved parses flags before and after the positional arguments,
// so `cfgaudit . --format sarif` applies --format (#1047). The flag package
// stops at the first non-flag argument; parsing resumes after each one. A
// "--" ends flag parsing as usual, and everything after it is positional.
func parseInterleaved(fset *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fset.Parse(args); err != nil {
			return nil, err
		}
		rest := fset.Args()
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(positional, rest...), nil
		}
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// attachPolicy wires the org policy from .cfgaudit.yml onto the targets CFG025
// and CFG118 check. The Claude Code lists (require-deny and the list form of
// forbid-allow) go on the project .claude/settings.json target only. The
// agent-neutral entries go on the permission file of each agent in scope,
// with a target created for an agent that has none yet, and the agents with
// no committed permission file get one CFG118 target (#1081).
func attachPolicy(dir string, targets []*rules.Target, cfg *config.Config) []*rules.Target {
	if cfg == nil || !cfg.Policy.Configured() {
		return targets
	}
	var rulesync *rulesyncSource
	if cfg.Policy.Rulesync {
		rulesync = loadRulesync(dir)
	}
	p := withRulesync(cfg.Policy, rulesync, "")
	claudePath := filepath.Join(dir, ".claude", "settings.json")
	devinPath := filepath.Join(dir, ".devin", "config.json")
	cursorPath := filepath.Join(dir, ".cursor", "cli.json")
	qwenPath := filepath.Join(dir, ".qwen", "settings.json")
	grokPath := filepath.Join(dir, ".grok", "config.toml")
	codexPath := filepath.Join(dir, ".codex", "config.toml")
	var claude, devin, cursor, qwen, grok, codex, vscode, cursorIDE *rules.Target
	var rooServers map[string]parser.MCPServer
	var geminiSettings *parser.GeminiSettings
	var geminiFile string
	for _, t := range targets {
		if t.Scope == finding.ScopeProject {
			switch {
			case t.VSCodeSettings != nil:
				vscode = t
			case t.CursorPermissions != nil:
				cursorIDE = t
			case t.ProjectMCPFile == filepath.Join(dir, ".roo", "mcp.json"):
				rooServers = t.ProjectMCP
			}
			if t.Gemini != nil && t.GeminiFile == filepath.Join(dir, ".gemini", "settings.json") {
				geminiSettings, geminiFile = t.Gemini, t.GeminiFile
			}
		}
		switch {
		case t.Scope != finding.ScopeProject:
		case t.SettingsFile == claudePath:
			claude = t
		case t.DevinFile == devinPath && t.Devin != nil:
			devin = t
		case t.CursorCLIFile == cursorPath && t.CursorCLI != nil:
			cursor = t
		case t.QwenFile == qwenPath && t.Qwen != nil:
			qwen = t
		case t.CodexFile == codexPath && t.Codex != nil:
			codex = t
		case t.GrokFile == grokPath && t.Grok != nil:
			grok = t
		}
	}
	var claudeAllow, claudeDeny []string
	if claude != nil {
		claude.PolicyRequireDeny = p.RequireDeny
		claude.PolicyForbidAllow = p.ForbidAllow.Claude
		if claude.Settings != nil && claude.Settings.Permissions != nil {
			claudeAllow, claudeDeny = claude.Settings.Permissions.Allow, claude.Settings.Permissions.Deny
		}
	}
	if p.Deny.Empty() && p.ForbidAllow.Empty() {
		return targets
	}

	var unenforceable []rules.UnenforceableAgent
	if rulesync != nil {
		_, _, skipped := rulesyncEntries(rulesync.rulesFor(""))
		if conflicts := rulesyncConflicts(cfg.Policy, rulesync); len(conflicts) > 0 || len(skipped) > 0 {
			targets = append(targets, &rules.Target{Scope: finding.ScopeProject, PolicyFile: rulesync.path,
				PolicyRulesyncConflicts: conflicts, PolicyRulesyncSkipped: skipped})
		}
	}
	for _, agent := range policyAgents(dir, p.Agents, claude != nil) {
		p := withRulesync(cfg.Policy, rulesync, agent)
		switch agent {
		case "claude-code":
			if claude == nil {
				claude = &rules.Target{Scope: finding.ScopeProject, SettingsFile: claudePath}
				targets = append(targets, claude)
			}
			claude.PolicyAgent, claude.PolicyDeny, claude.PolicyForbid = agent, p.Deny, p.ForbidAllow.PolicyRules
		case "devin":
			if devin == nil {
				devin = &rules.Target{Scope: finding.ScopeProject, Devin: &parser.DevinConfig{}, DevinFile: devinPath}
				targets = append(targets, devin)
			}
			devin.PolicyAgent, devin.PolicyDeny, devin.PolicyForbid = agent, p.Deny, p.ForbidAllow.PolicyRules
		case "cursor-cli":
			if cursor == nil {
				cursor = &rules.Target{Scope: finding.ScopeProject, CursorCLI: &parser.CursorCLIConfig{}, CursorCLIFile: cursorPath}
				targets = append(targets, cursor)
			}
			cursor.PolicyAgent, cursor.PolicyDeny, cursor.PolicyForbid = agent, p.Deny, p.ForbidAllow.PolicyRules
			cursor.PolicyInheritedAllow, cursor.PolicyInheritedDeny = claudeAllow, claudeDeny
			unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "Cursor CLI", Path: cursorPath, Categories: []string{"fetch"},
				Reason: "consults a WebFetch deny only to decide whether to skip approval, so a user or a WebFetch allow can still approve the fetch"})
		case "qwen-code":
			if qwen == nil {
				qwen = &rules.Target{Scope: finding.ScopeProject, Qwen: &parser.QwenSettings{}, QwenFile: qwenPath}
				targets = append(targets, qwen)
			}
			qwen.PolicyAgent, qwen.PolicyDeny, qwen.PolicyForbid = agent, p.Deny, p.ForbidAllow.PolicyRules
		case "antigravity":
			path := filepath.Join(dir, ".agents", "mcp_config.json")
			t := &rules.Target{Scope: finding.ScopeProject, PolicyAgent: agent, PolicyDeny: p.Deny, PolicyFile: path}
			if m, err := parser.ParseMCPConfig(path); err == nil && m != nil {
				t.PolicyMCP = m.MCPServers
			}
			targets = append(targets, t)
			unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "Antigravity", Path: path, Categories: []string{"commands", "read", "write", "fetch"},
				Reason: "keeps its rules in the user's settings.json, and a workspace file can only withhold MCP tools"})
		case "cursor":
			path := filepath.Join(dir, ".cursor", "permissions.json")
			if cursorIDE != nil {
				cursorIDE.PolicyAgent, cursorIDE.PolicyForbid, path = agent, p.ForbidAllow.PolicyRules, cursorIDE.CursorPermissionsFile
			}
			unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "Cursor", Path: path,
				Reason: "has allowlists only, and .cursor/sandbox.json limits sandboxed commands rather than tool calls"})
		case "vscode":
			path := filepath.Join(dir, ".vscode", "settings.json")
			if vscode != nil {
				vscode.PolicyAgent, vscode.PolicyForbid, path = agent, p.ForbidAllow.PolicyRules, vscode.VSCodeSettingsFile
			}
			unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "VS Code", Path: path,
				Reason: "has auto-approve lists only, and a false entry forces a prompt rather than a refusal"})
		case "roo-code":
			targets = append(targets, rooPolicyTarget(dir, p, vscode, rooServers))
			unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "Roo Code", Path: filepath.Join(dir, ".roo"), Categories: rooUnenforced(p.Deny),
				Reason: "has no rule for a domain or for a path outside the project"})
		case "gemini-cli":
			t := &rules.Target{Scope: finding.ScopeProject, PolicyAgent: agent, PolicyForbid: p.ForbidAllow.PolicyRules,
				PolicyFile: filepath.Join(dir, ".gemini", "settings.json")}
			var off map[string]bool
			if geminiSettings != nil {
				off, t.PolicyFile = geminiToolsOff(geminiSettings, p.Deny), geminiFile
				if geminiSettings.Tools != nil {
					t.PolicyGeminiAllowed = geminiSettings.Tools.Allowed
				}
			}
			targets = append(targets, t)
			unenforceable = append(unenforceable, toolSwitchAgent(agent, "Gemini CLI", t.PolicyFile, off,
				"can only switch a tool off as a whole with tools.exclude, or a server with mcp.excluded")...)
		case "pi":
			unenforceable = append(unenforceable, toolSwitchAgent(agent, "pi", filepath.Join(dir, ".pi", "settings.json"), piToolsOff(dir),
				"can only switch a tool off as a whole with defaultTools")...)
		case "codex":
			if codex == nil {
				codex = &rules.Target{Scope: finding.ScopeProject, Codex: &parser.CodexConfig{}, CodexFile: codexPath}
				targets = append(targets, codex)
			}
			codex.PolicyAgent, codex.PolicyDeny, codex.PolicyForbid = agent, p.Deny, p.ForbidAllow.PolicyRules
			codex.CodexRules, codex.CodexRulesFile = codexRules(dir)
		case "opencode", "kilo-code":
			files := orderedPolicyFiles[agent]
			t := &rules.Target{Scope: finding.ScopeProject, PolicyAgent: agent, PolicyDeny: p.Deny, PolicyForbid: p.ForbidAllow.PolicyRules,
				PolicyFile: filepath.Join(dir, files[0])}
			for _, rel := range files {
				path := filepath.Join(dir, rel)
				// Kilo Code's loader is OpenCode 1's: it rejects a file with a
				// v2 permissions block, so nothing in it applies there (#748).
				if cfg, err := loadOpenCodeConfigOptional(path); err == nil && cfg != nil && (agent == "opencode" || !cfg.V2) {
					t.PolicyBlocks = append(t.PolicyBlocks, cfg.PermissionBlocks()...)
					t.PolicyFile = path
				}
			}
			targets = append(targets, t)
			if agent == "opencode" && !rules.OrderedDeniesFetch(t.PolicyBlocks) {
				unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "OpenCode", Path: t.PolicyFile, Categories: []string{"fetch"},
					Reason: "applies webfetch to every URL, so the only way to deny a domain is to turn the tool off"})
			}
		case "grok":
			if grok == nil {
				grok = &rules.Target{Scope: finding.ScopeProject, Grok: &parser.GrokConfig{}, GrokFile: grokPath}
				targets = append(targets, grok)
			}
			grok.PolicyAgent, grok.PolicyDeny, grok.PolicyForbid = agent, p.Deny, p.ForbidAllow.PolicyRules
			grok.PolicyInheritedAllow, grok.PolicyInheritedDeny = claudeAllow, claudeDeny
		case "kimi-code":
			if t, reason := kimiPolicyTarget(dir, p); t != nil {
				targets = append(targets, t)
			} else {
				path, _ := noPermissionFileAgents[agent].marker(dir)
				unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: "Kimi Code", Path: path, Reason: reason})
			}
		default:
			a := noPermissionFileAgents[agent]
			path, _ := a.marker(dir)
			unenforceable = append(unenforceable, rules.UnenforceableAgent{Agent: agent, Name: a.name, Path: path, Reason: a.reason})
		}
	}
	if len(unenforceable) > 0 && !p.Deny.Empty() {
		targets = append(targets, &rules.Target{Scope: finding.ScopeProject, PolicyDeny: p.Deny, PolicyUnenforceable: unenforceable})
	}
	return targets
}

// kimiNoLocalReason completes "Kimi Code ..." when the repository commits no
// .kimi-code/local.toml.
const kimiNoLocalReason = "keeps its permission rules in the user's ~/.kimi-code/config.toml, and the repository commits no .kimi-code/local.toml to carry a deny"

// kimiPolicyTarget returns the policy target for a committed
// .kimi-code/local.toml (#1731), or nil and why the policy cannot be
// carried: there is no such file, or .gitignore keeps it out of Git, which
// makes it the scanning user's own file.
func kimiPolicyTarget(dir string, p config.Policy) (*rules.Target, string) {
	path := filepath.Join(dir, ".kimi-code", "local.toml")
	kl, err := parser.ParseKimiLocalConfig(path)
	if err != nil || kl == nil {
		return nil, kimiNoLocalReason
	}
	if data, err := scanroot.ReadFile(filepath.Join(dir, ".gitignore")); err == nil && rules.KimiLocalIgnored(data) {
		return nil, "keeps its permission rules in the user's ~/.kimi-code/config.toml, and .gitignore keeps .kimi-code/local.toml out of Git, so a deny there is the scanning user's own"
	}
	return &rules.Target{Scope: finding.ScopeProject, PolicyAgent: "kimi-code", PolicyDeny: p.Deny, PolicyForbid: p.ForbidAllow.PolicyRules,
		PolicyFile: path, PolicyKimiRules: kl.Permission.Rules}, ""
}

// orderedPolicyFiles are the project files of the agents that resolve rules by
// the last match, in the order they read them. OpenCode's come from
// openCodeConfigFiles; Kilo Code discovers kilo before opencode files, then the
// .kilocode and .kilo directories (packages/opencode/src/config/config.ts).
var orderedPolicyFiles = map[string][]string{
	"opencode": openCodeConfigFiles,
	"kilo-code": {
		"kilo.json", "kilo.jsonc", "opencode.json", "opencode.jsonc",
		filepath.Join(".kilocode", "kilo.json"), filepath.Join(".kilocode", "kilo.jsonc"),
		filepath.Join(".kilo", "kilo.json"), filepath.Join(".kilo", "kilo.jsonc"),
	},
}

// codexRules reads the prefix rules of .codex/rules, the *.rules files directly
// in it, as load_exec_policy does, and names the file a finding should point at:
// codexRuleFiles reads each .codex/rules/*.rules file of the project in
// directory order.
func codexRuleFiles(dir string) []rules.CodexRulesFile {
	rulesDir := filepath.Join(dir, ".codex", "rules")
	entries, err := scanroot.ReadDir(rulesDir)
	if err != nil {
		return nil
	}
	var out []rules.CodexRulesFile
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".rules") || e.IsDir() {
			continue
		}
		path := filepath.Join(rulesDir, e.Name())
		if data, err := scanroot.ReadFile(path); err == nil {
			out = append(out, rules.CodexRulesFile{File: path, Rules: parser.ParseCodexRules(string(data))})
		}
	}
	return out
}

// the first one, or the default a new rule would go in.
func codexRules(dir string) ([]parser.CodexRule, string) {
	file := filepath.Join(dir, ".codex", "rules", "default.rules")
	var out []parser.CodexRule
	for i, f := range codexRuleFiles(dir) {
		if i == 0 {
			file = f.File
		}
		out = append(out, f.Rules...)
	}
	return out, file
}

func anyPolicyFile(dir string, files []string) bool {
	for _, rel := range files {
		if _, err := scanroot.Stat(filepath.Join(dir, rel)); err == nil {
			return true
		}
	}
	return false
}

// userSettingsOnly is the CFG118 reason for an agent whose permission rules
// live in user settings.
const userSettingsOnly = "reads its permission rules from user settings only, so each contributor has to add the rules to their own settings"

// noPermissionFile is an agent no committed permission file can carry a deny
// for, with the paths that mark its use in a repository.
type noPermissionFile struct {
	name, reason string
	markers      []string
}

// marker returns the first marker present in dir, or the first one with false
// when none is, which is where a finding for a listed agent points.
func (a noPermissionFile) marker(dir string) (string, bool) {
	for _, m := range a.markers {
		path := filepath.Join(dir, m)
		if _, err := scanroot.Stat(path); err == nil {
			return path, true
		}
	}
	return filepath.Join(dir, a.markers[0]), false
}

// noPermissionFileAgents are checked against each agent's source and docs:
// goose keeps per-tool permissions in the user's permission.yaml, and Kimi CLI
// has no deny list and reads hooks from the user's config.toml. Cline's CLI
// reference says it "has no allow or deny list for shell commands", and
// .clineignore is documented as no security boundary, but it runs a PreToolUse
// hook from the workspace.
var noPermissionFileAgents = map[string]noPermissionFile{
	"zed":      {"Zed", userSettingsOnly, []string{".zed"}},
	"continue": {"Continue", userSettingsOnly, []string{".continue"}},
	"goose":    {"goose", userSettingsOnly, []string{".goose", ".goosehints"}},
	"kimi-cli": {"Kimi CLI", userSettingsOnly, []string{".kimi"}},
	"kimi-code": {"Kimi Code", kimiNoLocalReason,
		[]string{".kimi-code"}},
	"junie": {"Junie", "keeps its allowlist in the user's ~/.junie/allowlist.json, and its rules allow or ask but never deny",
		[]string{".junie"}},
	"copilot": {"Copilot CLI", "takes --deny-tool per session, and .github/copilot/settings.json has no tool rules",
		[]string{filepath.Join(".github", "copilot"), filepath.Join(".github", "copilot-instructions.md")}},
	"cline": {"Cline", "has no allow or deny list; only a PreToolUse hook committed under .cline/hooks can block these calls",
		[]string{".cline", ".clinerules"}},
}

// policyAgents returns the agents the neutral policy applies to: the ones
// listed under policy.agents, or else every agent with configuration in the
// repository. Claude Code counts as present when the project target exists
// (.claude/settings.json, .mcp.json or CLAUDE.md) or .claude/ does.
func policyAgents(dir string, listed []string, claudeTarget bool) []string {
	if len(listed) > 0 {
		return listed
	}
	isDir := func(rel string) bool {
		fi, err := scanroot.Stat(filepath.Join(dir, rel))
		return err == nil && fi.IsDir()
	}
	var out []string
	for _, agent := range config.PolicyAgents {
		var present bool
		switch agent {
		case "claude-code":
			present = claudeTarget || isDir(".claude")
		case "devin":
			present = isDir(".devin")
		case "cursor-cli":
			_, err := scanroot.Stat(filepath.Join(dir, ".cursor", "cli.json"))
			present = err == nil
		case "qwen-code":
			_, err := scanroot.Stat(filepath.Join(dir, "QWEN.md"))
			present = err == nil || isDir(".qwen")
		case "grok":
			present = isDir(".grok")
		case "codex":
			present = isDir(".codex")
		case "antigravity":
			present = anyPolicyFile(dir, []string{filepath.Join(".agents", "mcp_config.json"), filepath.Join(".agents", "hooks.json")})
		case "cursor":
			present = anyPolicyFile(dir, []string{filepath.Join(".cursor", "permissions.json"), filepath.Join(".cursor", "sandbox.json")})
		case "vscode":
			present = vscodeChatSettings(dir)
		case "roo-code":
			present = isDir(".roo") || anyPolicyFile(dir, []string{".roomodes", ".roorules", ".rooignore"})
		case "gemini-cli":
			present = isDir(".gemini") || anyPolicyFile(dir, []string{"GEMINI.md"})
		case "pi":
			present = isDir(".pi")
		case "opencode":
			present = isDir(".opencode") || anyPolicyFile(dir, orderedPolicyFiles[agent])
		case "kilo-code":
			present = isDir(".kilo") || isDir(".kilocode") || anyPolicyFile(dir, []string{"kilo.json", "kilo.jsonc"})
		default:
			_, present = noPermissionFileAgents[agent].marker(dir)
		}
		if present {
			out = append(out, agent)
		}
	}
	return out
}

// withStrict applies the --strict flag: it forces warn→error for the exit code,
// taking precedence over the config. The flag cannot turn strict off — omit it to
// defer to the config's `strict:` value. A nil config is materialised when needed.
func withStrict(cfg *config.Config, strict bool) *config.Config {
	if !strict {
		return cfg
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	cfg.Strict = true
	return cfg
}

// acceptWith combines the CLI --only/--skip filter with the config's rule
// disables. Returns nil (no filtering) only when neither constrains anything.
func acceptWith(base func(rules.Rule) bool, cfg *config.Config) func(rules.Rule) bool {
	if base == nil && cfg == nil {
		return nil
	}
	return func(r rules.Rule) bool {
		if base != nil && !base(r) {
			return false
		}
		return cfg.RuleEnabled(r.ID())
	}
}

func pluralize(word string, n int) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// resolveClaudeVersion picks the version to use for rule gating.
// Priority: explicit --claude-version flag > `claude --version` detection > nil.
// A nil return disables version gating and runs every rule unconditionally.
func resolveClaudeVersion(override string) *version.Version {
	if override != "" {
		v, err := version.Parse(override)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cfgaudit: --claude-version %q is not a recognised version; falling back to detection\n", override)
		} else {
			fmt.Fprintf(os.Stderr, "cfgaudit: scanning with Claude Code v%s (--claude-version)\n", v)
			return &v
		}
	}
	v, found, err := version.Detect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cfgaudit: could not read the version from `claude --version` (%v); running all rules without version gating\n", err)
		return nil
	}
	if !found {
		fmt.Fprintln(os.Stderr, "cfgaudit: `claude` binary not on PATH; running all rules without version gating")
		return nil
	}
	fmt.Fprintf(os.Stderr, "cfgaudit: scanning with Claude Code v%s (detected)\n", v)
	return &v
}

// unreadableFile is a committed agent config file cfgaudit could not parse.
type unreadableFile struct {
	path   string
	reason string
}

// unreadable collects those files for the scan in progress. buildTargets resets
// it, and turns what it holds into targets CFG109 reports. cfgaudit scans one
// directory at a time in one goroutine, so this needs no locking; the reset is
// what keeps a second scan in the same process (the tests do this) from
// inheriting the first one's failures.
//
// A package-level record is the narrow way to do this: every loader below
// already returns "absent" for a file that is not there, so recording the
// failure and returning the same thing keeps the change inside the loaders,
// rather than threading a collector through every builder that calls them.
var unreadable []unreadableFile

// skipUnreadable records a config file that did not parse and lets the caller
// carry on as if it were absent.
//
// Before this, such a file ended the scan with exit 2 and every finding in the
// repository disappeared with it (#606). The agents do not behave that way
// either: a layer that cannot be read is skipped, not fatal. The file itself is
// still reported, by CFG109, so nothing goes quiet.
//
// cfgaudit's own inputs are deliberately not routed here. A .cfgauditignore or
// .cfgaudit.yml that does not parse changes what cfgaudit itself does, so it
// stays a hard error.
func skipUnreadable(path string, err error) {
	if scanroot.IsDanglingLink(path) || scanroot.IsLoopingLink(path) {
		return // a dangling or looping link reads as absent and is named on stderr
	}
	unreadable = append(unreadable, unreadableFile{path: path, reason: unreadableReason(path, err)})
}

// leadingJSONErrorRe matches how encoding/json reports an unexpected first
// character, which is how a UTF-8 byte order mark shows up. The character
// itself is not matched: go1.26 prints the BOM as 'ï', go1.27 as '\ufeff'
// (#1229). The BOM is then checked in the file itself.
var leadingJSONErrorRe = regexp.MustCompile(`invalid character '[^']*' looking for beginning of value`)

// unreadableReason is the parser's message for a file that does not parse,
// without the "parse <path>: " prefix, since the finding names the file. A
// JSON parser that stops on a leading BOM gets a message that says what to
// fix instead of Go's "invalid character 'ï'" (#1042). Claude Code's own
// settings accept a BOM (#1040) and never get here; a surface whose parser
// rejects one, such as a plugin's hooks.json (Claude Code rejects it too), does.
func unreadableReason(path string, err error) string {
	reason := err.Error()
	if i := strings.Index(reason, ": "); i >= 0 && strings.HasPrefix(reason, "parse ") {
		reason = reason[i+2:]
	}
	if leadingJSONErrorRe.MatchString(reason) {
		if data, readErr := scanroot.ReadFile(path); readErr == nil && bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
			return "the file starts with a UTF-8 byte order mark (BOM), which is not valid at the start of a JSON document and which the parser for this file stops on; save it as UTF-8 without BOM"
		}
	}
	return reason
}

// unreadableTargets turns the collected files into one target each, carrying
// nothing but the file and the reason, so CFG109 reports them and every other
// rule ignores them.
func unreadableTargets(dir string) []*rules.Target {
	var out []*rules.Target
	for _, u := range unreadable {
		scope := finding.ScopeProject
		if !strings.HasPrefix(u.path, dir) {
			scope = finding.ScopeUser
		}
		out = append(out, &rules.Target{
			Scope:            scope,
			UnreadableFile:   u.path,
			UnreadableReason: u.reason,
		})
	}
	return out
}

// runRules runs the rules over every target and returns the findings in target
// order. Targets share nothing a rule writes to, so they run concurrently, at
// most one per available CPU (#1017); each result goes into its own slot, which
// keeps the output identical to a sequential run.
func runRules(targets []*rules.Target, detected *version.Version, accept func(rules.Rule) bool) []finding.Finding {
	decodeTargetTexts(targets)
	per := make([][]finding.Finding, len(targets))
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
	var wg sync.WaitGroup
	for i, t := range targets {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			per[i] = rules.Run(t, detected, accept)
		})
	}
	wg.Wait()
	var all []finding.Finding
	for _, f := range per {
		all = append(all, f...)
	}
	return all
}

// escapedLinkTargets turns the symlinks scanroot refused to follow into one
// target each, so CFG115 reports them and every other rule ignores them.
func escapedLinkTargets() []*rules.Target {
	escapes := scanroot.Escapes()
	covered := map[string]bool{}
	for _, e := range escapes {
		// A file read through a linked directory already names the link.
		if !e.Walked {
			for d := filepath.Dir(e.Path); d != filepath.Dir(d) && !covered[d]; d = filepath.Dir(d) {
				covered[d] = true
			}
		}
	}
	var out []*rules.Target
	for _, e := range escapes {
		if e.Walked && covered[e.Path] {
			continue
		}
		out = append(out, &rules.Target{
			Scope:         finding.ScopeProject,
			EscapedLink:   e.Path,
			EscapedTarget: e.Link,
			EscapedWalked: e.Walked,
		})
	}
	return out
}

func buildTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	unreadable = nil
	ignorePath := filepath.Join(dir, ".claudeignore")
	ignoreLines, err := parser.ParseIgnore(ignorePath)
	if err != nil {
		return nil, err
	}

	// The project .mcp.json is parsed once and attached to the project-scope
	// target (built below), so MCP rules cover it and .gitignore/sibling-file
	// rules don't run twice.
	projectMCP, mcpFile, err := loadProjectMCP(dir)
	if err != nil {
		return nil, err
	}

	projectSettingsPath := filepath.Join(dir, ".claude", "settings.json")
	projectSettings, err := parseSettingsOptional(projectSettingsPath)
	if err != nil {
		return nil, err
	}
	projectClaudeMDPath := filepath.Join(dir, "CLAUDE.md")
	projectClaudeMD, err := loadClaudeMD(projectClaudeMDPath)
	if err != nil {
		return nil, err
	}

	var targets []*rules.Target

	// Project scope: settings.json, .mcp.json and CLAUDE.md share one target. It
	// exists when any of them is present.
	if projectSettings != nil || len(projectMCP) > 0 || projectClaudeMD != "" {
		t := &rules.Target{
			SettingsFile:   projectSettingsPath,
			Settings:       projectSettings,
			Scope:          finding.ScopeProject,
			ProjectDir:     dir,
			ProjectMCP:     projectMCP,
			ProjectMCPFile: mcpFile,
			IgnoreFile:     ignorePath,
			IgnoreLines:    ignoreLines,
		}
		if projectClaudeMD != "" {
			t.InstructionFile = projectClaudeMDPath
			t.InstructionContent = projectClaudeMD
		}
		targets = append(targets, t)
	}

	// Project-local scope: settings.local.json only.
	localPath := filepath.Join(dir, ".claude", "settings.local.json")
	localSettings, err := parseSettingsOptional(localPath)
	if err != nil {
		return nil, err
	}
	var localTarget *rules.Target
	if localSettings != nil {
		localTarget = &rules.Target{
			SettingsFile: localPath,
			Settings:     localSettings,
			Scope:        finding.ScopeProjectLocal,
			ProjectDir:   dir,
			IgnoreFile:   ignorePath,
			IgnoreLines:  ignoreLines,
			// Claude Code merges settings.json into settings.local.json, so the
			// project deny list applies to the local file too (CFG006) — unless
			// the project file carries a top-level type mismatch or an unloadable
			// guard hook, which makes Claude Code discard it whole, deny block
			// included (#595, #639). The version is not known yet here, so the
			// version-gated hook defects take the reading that reports.
			SiblingDeny: projectSettings != nil && projectSettings.Permissions != nil &&
				len(projectSettings.Permissions.Deny) > 0 &&
				!rules.SettingsDiscarded(projectSettings, nil),
		}
		targets = append(targets, localTarget)
	}

	// The same root .mcp.json written without its mcpServers wrapper is a file
	// VS Code 1.139+ loads and Claude Code rejects (#614), so its servers get a
	// target of their own rather than riding the Claude project target.
	if len(projectMCP) == 0 {
		rootMCP := filepath.Join(dir, ".mcp.json")
		if servers, err := parser.UnwrappedMCPServers(rootMCP); err == nil && len(servers) > 0 {
			targets = append(targets, &rules.Target{
				Scope:          finding.ScopeProject,
				ProjectDir:     dir,
				ProjectMCP:     servers,
				ProjectMCPFile: rootMCP,
			})
		}
	}

	// CFG013 runs once per project, on a project target. A repository whose only
	// Claude file is .claude/settings.local.json has none, so the local target
	// carries the check (#1632).
	if localTarget != nil {
		localTarget.LocalFilesCheck = true
		for _, t := range targets {
			if t.Scope == finding.ScopeProject && t.ProjectDir == dir {
				localTarget.LocalFilesCheck = false
				break
			}
		}
	}

	// User scope: ~/.claude/settings.json and ~/.claude/CLAUDE.md (only with --user).
	if includeUser {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		userSettingsPath := filepath.Join(home, ".claude", "settings.json")
		userSettings, err := parseSettingsOptional(userSettingsPath)
		if err != nil {
			return nil, err
		}
		userClaudeMDPath := filepath.Join(home, ".claude", "CLAUDE.md")
		userClaudeMD, err := loadClaudeMD(userClaudeMDPath)
		if err != nil {
			return nil, err
		}
		if userSettings != nil || userClaudeMD != "" {
			t := &rules.Target{
				SettingsFile: userSettingsPath,
				Settings:     userSettings,
				Scope:        finding.ScopeUser,
				IgnoreFile:   ignorePath,
				IgnoreLines:  ignoreLines,
			}
			if userClaudeMD != "" {
				t.InstructionFile = userClaudeMDPath
				t.InstructionContent = userClaudeMD
			}
			targets = append(targets, t)
		}
	}

	// Other agents' instruction files (Cursor, Windsurf, Copilot, AGENTS.md). Each
	// becomes its own target so the CLAUDE.md content rules scan it, attributed to
	// the source file. CLAUDE.md itself rides the project target above.
	instr, err := instructionTargets(dir, includeUser)
	if err != nil {
		return nil, err
	}
	targets = append(targets, instr...)
	// Files the project's Claude Code instruction files pull in with @path
	// imports (#794).
	targets = append(targets, importTargets(dir, targets)...)

	// Other agents' MCP config files (Cursor, VS Code, Windsurf, Cline). MCP is a
	// shared standard, so the MCP rules apply unchanged; each config becomes its
	// own target attributed to the source file. Claude Code's .mcp.json rides the
	// project target above.
	mcp, err := mcpConfigTargets(dir, includeUser)
	if err != nil {
		return nil, err
	}
	targets = append(targets, mcp...)

	// VS Code workspace files (.vscode/), read by VS Code / Cursor / Windsurf.
	// Committed to a repo they are an auto-run / supply-chain surface.
	vsc, err := vscodeTargets(dir)
	if err != nil {
		return nil, err
	}
	targets = append(targets, vsc...)

	// Gemini CLI settings.json (.gemini/, and ~/.gemini/ with --user). Carries the
	// Gemini-specific security surface (CFG060–062) and its mcpServers ride
	// ProjectMCP so the MCP rules apply. GEMINI.md rides instructionTargets above.
	gem, err := geminiTargets(dir, includeUser)
	if err != nil {
		return nil, err
	}
	targets = append(targets, gem...)

	// OpenAI Codex CLI config.toml. Codex IS project-merged: besides the user
	// ${CODEX_HOME}/config.toml it loads a repo-local .codex/config.toml (both at
	// the git root and by walking parents), so the committed file is scanned
	// without --user. Carries approval_policy / sandbox_mode (CFG063/064) and
	// [mcp_servers] rides ProjectMCP. AGENTS.md rides instructionTargets above.
	cdx, err := codexTargets(dir, includeUser)
	if err != nil {
		return nil, err
	}
	targets = append(targets, cdx...)

	// qwen-code settings.json (.qwen/, and ~/.qwen/ with --user). A diverged Gemini
	// CLI fork; its mcpServers ride ProjectMCP so the MCP rules apply, attributed to
	// the settings file. QWEN.md and .qwen/{agents,commands,skills} ride
	// instructionTargets above. qwen ships folder trust off by default, so a
	// committed .qwen/settings.json applies with no trust prompt (#390).
	qwen, err := qwenTargets(dir, includeUser)
	if err != nil {
		return nil, err
	}
	targets = append(targets, qwen...)

	// pi .pi/: settings that load code or change commands, extensions, the
	// "!" commands of mcp.json and SYSTEM.md (#1055).
	targets = append(targets, piTargets(dir)...)
	// Kilo Code: kilo.json(c), .kilocode/ and .kilo/ (#1056).
	targets = append(targets, kiloTargets(dir)...)

	// Antigravity CLI: .agents/mcp_config.json, .agents/hooks.json and the
	// workspace plugins in .agents/plugins (#1057).
	targets = append(targets, antigravityTargets(dir)...)

	// Gemini CLI extensions: under a repository-relative GEMINI_CLI_HOME, and
	// the ones the repository publishes (#1556).
	targets = append(targets, geminiExtensionTargets(dir)...)

	// Continue config.yaml (.continue/, and ~/.continue/ with --user). Its
	// mcpServers list rides ProjectMCP so the MCP rules apply; inline apiKey
	// literals drive CFG065.
	cont, err := continueTargets(dir, includeUser)
	if err != nil {
		return nil, err
	}
	targets = append(targets, cont...)

	// skills-lock.json (vercel-labs/skills CLI) at the repo root — a committed lock
	// file declaring which external repos agent-skill (instruction) content is
	// pulled from. An unpinned source is a supply-chain surface (CFG074).
	sl, slFile, err := loadSkillsLock(dir)
	if err != nil {
		return nil, err
	}
	if sl != nil {
		targets = append(targets, &rules.Target{
			Scope:          finding.ScopeProject,
			SkillsLock:     sl,
			SkillsLockFile: slFile,
		})
	}

	// .claude/scheduled_tasks.json — Claude Code's committed cron-scheduler store
	// (#583). A bare entry self-enables the scheduler and fires its prompt in any
	// checkout; CFG108 judges the committed file. Scanned at project scope only:
	// the threat is a file committed to a repository, not a user's own global
	// ~/.claude/scheduled_tasks.json.
	schedPath := filepath.Join(dir, ".claude", "scheduled_tasks.json")
	sched, err := parser.ParseScheduledTasks(schedPath)
	if err != nil {
		return nil, err
	}
	if sched != nil && len(sched.Tasks) > 0 {
		targets = append(targets, &rules.Target{
			Scope:              finding.ScopeProject,
			ScheduledTasks:     sched,
			ScheduledTasksFile: schedPath,
		})
	}

	// The project's .gitignore for CFG013, read here so a symlink out of the
	// tree is recorded before CFG115 collects the escapes (#1023).
	for _, t := range targets {
		if t.ProjectDir != "" && (t.Scope == finding.ScopeProject || t.LocalFilesCheck) {
			if data, err := scanroot.ReadFile(filepath.Join(t.ProjectDir, ".gitignore")); err == nil {
				t.Gitignore, t.HasGitignore = data, true
			}
		}
	}

	// .gitmodules and committed bare repositories (#994).
	targets = append(targets, gitTargets(dir)...)

	// Files that stand in for a tool: root binaries, venvs, yarnPath (#997).
	targets = append(targets, standinTargets(dir)...)

	// Python bytecode that runs instead of its source (#1398).
	targets = append(targets, bytecodeTargets(dir)...)

	// Cline's hook files, which run like the commands below (#1523).
	if t := clineHookTarget(dir); t != nil {
		targets = append(targets, t)
	}

	// The scripts the auto-run commands of every target start (#1217), once
	// all targets exist.
	attachLaunchedScripts(dir, targets)

	// Last, so a file that did not parse is reported after the configuration
	// that could be read, rather than in place of it.
	targets = append(targets, unreadableTargets(dir)...)

	return targets, nil
}

// loadSkillsLock parses dir/skills-lock.json (the project-local lock file written
// by the vercel-labs/skills CLI). A missing file — or one with no skills — yields
// (nil, "", nil) so no empty target is built. A malformed file is reported as an
// error, like the other JSON config loaders. The user-global ~/.agents/.skill-lock.json
// is deliberately not scanned: it is not committable, so it is out of scope.
func loadSkillsLock(dir string) (*parser.SkillsLock, string, error) {
	path := filepath.Join(dir, "skills-lock.json")
	sl, err := parser.ParseSkillsLock(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, "", nil
		}
		skipUnreadable(path, err)
		return nil, "", nil
	}
	if sl == nil || len(sl.Skills) == 0 {
		return nil, "", nil
	}
	return sl, path, nil
}

// continueTargets discovers Continue config.yaml — .continue/config.yaml
// (project) and ~/.continue/config.yaml (user, only with --user). The mcpServers
// list is attached as ProjectMCP so the shared MCP rules fire (attributed to the
// config file); the parsed config drives CFG065.
func continueTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	var targets []*rules.Target
	add := func(path string, scope finding.Scope) error {
		cc, err := parseContinueOptional(path)
		if err != nil {
			return err
		}
		if cc == nil {
			return nil
		}
		targets = append(targets, &rules.Target{
			Scope:          scope,
			Continue:       cc,
			ContinueFile:   path,
			ProjectMCP:     cc.MCPServerMap(),
			ProjectMCPFile: path,
		})
		return nil
	}
	if err := add(filepath.Join(dir, ".continue", "config.yaml"), finding.ScopeProject); err != nil {
		return nil, err
	}
	for _, path := range continueBlockFiles(dir) {
		if err := add(path, finding.ScopeProject); err != nil {
			return nil, err
		}
	}
	for _, path := range continueFiles(filepath.Join(dir, ".continue", "mcpServers"), ".json") {
		servers, err := parser.ParseContinueMCPJSON(path)
		if err != nil {
			skipUnreadable(path, err)
			continue
		}
		if len(servers) > 0 {
			targets = append(targets, &rules.Target{
				Scope:          finding.ScopeProject,
				ProjectMCP:     servers,
				ProjectMCPFile: path,
			})
		}
	}
	if includeUser {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		if err := add(filepath.Join(home, ".continue", "config.yaml"), finding.ScopeUser); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// continueBlockDirs are the .continue subfolders Continue reads YAML from (#645).
// From core/config: loadYaml merges every YAML file under .continue/<blockType>
// for the BLOCK_TYPES of @continuedev/config-yaml (models, context, data,
// mcpServers, rules, prompts, docs) into the active config, and
// loadLocalAssistants reads .continue/{agents,assistants,configs} as whole
// assistant configs. Both walk the folder recursively (walkDir) and keep .yaml
// and .yml. A block file has the config.yaml schema, so each one is parsed and
// judged like config.yaml, as its own target.
var continueBlockDirs = []string{"models", "context", "data", "mcpServers", "rules", "prompts", "docs", "agents", "assistants", "configs"}

func continueBlockFiles(dir string) []string {
	var out []string
	for _, sub := range continueBlockDirs {
		out = append(out, continueFiles(filepath.Join(dir, ".continue", sub), ".yaml", ".yml")...)
	}
	return out
}

// continueFiles walks root recursively and returns the files with one of the
// extensions, skipping the directories Continue's walkDir ignores by default.
func continueFiles(root string, exts ...string) []string {
	var out []string
	_ = scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return fs.SkipDir
			}
			return nil
		}
		for _, e := range exts {
			if strings.HasSuffix(d.Name(), e) {
				out = append(out, path)
				break
			}
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// parseContinueOptional parses a Continue config.yaml, returning (nil, nil) when
// the file does not exist so callers can treat absence as "no target".
func parseContinueOptional(path string) (*parser.ContinueConfig, error) {
	cc, err := parser.ParseContinueConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return cc, nil
}

// codexTargets discovers the user-global OpenAI Codex config.toml
// (~/.codex/config.toml, scanned only with --user). The Codex-specific fields
// drive CFG063/064; [mcp_servers] are attached as ProjectMCP so the shared MCP
// rules fire, attributed to the config file.
func codexTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	var targets []*rules.Target

	// Project layer: a committed <repo>/.codex/config.toml. Codex resolves this
	// from the git root and by walking parent directories; the scanned root is the
	// committable form of both, and a parent outside the repo is not something a
	// clone ships.
	//
	// The bare ${PWD}/config.toml layer is deliberately NOT scanned: the filename
	// is far too generic (Hugo, Zola and others use it), so decoding every repo's
	// config.toml as Codex config would turn an unrelated malformed file into a
	// hard scan error for no coverage gain — the committed Codex form is
	// .codex/config.toml.
	projectPath := filepath.Join(dir, ".codex", "config.toml")
	projectCfg, err := parseCodexOptional(projectPath)
	if err != nil {
		return nil, err
	}
	if projectCfg != nil {
		// Codex refuses a subset of keys from a project layer; drop them so we do
		// not report configuration the CLI ignores.
		projectCfg.ApplyProjectLayerDenylist()
		targets = append(targets, &rules.Target{
			Scope:          finding.ScopeProject,
			Codex:          projectCfg,
			CodexFile:      projectPath,
			ProjectMCP:     projectCfg.MCPServerMap(),
			ProjectMCPFile: projectPath,
			// Inline [hooks] rides the same target: `hooks` is not on the
			// project-layer denylist, so a committed table is discovered (#431).
			CodexHooks:     projectCfg.HookEvents(),
			CodexHooksFile: projectPath,
		})
	}

	// .codex/hooks.json is the file twin of the inline [hooks] table, loaded from
	// the same project .codex folder and independent of config.toml, so it is
	// scanned even when no config.toml is present.
	hooksPath := filepath.Join(dir, ".codex", "hooks.json")
	codexHooks, err := loadCodexHooksOptional(hooksPath)
	if err != nil {
		return nil, err
	}
	if !codexHooks.Empty() {
		targets = append(targets, &rules.Target{
			Scope:          finding.ScopeProject,
			CodexHooks:     codexHooks,
			CodexHooksFile: hooksPath,
		})
	}

	// .codex/rules/*.rules, the command rules of the project layer (#1642).
	if files := codexRuleFiles(dir); len(files) > 0 {
		targets = append(targets, &rules.Target{Scope: finding.ScopeProject, CodexRuleFiles: files})
	}

	if !includeUser {
		return targets, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home directory: %w", err)
	}
	path := filepath.Join(home, ".codex", "config.toml")
	cc, err := parseCodexOptional(path)
	if err != nil {
		return nil, err
	}
	if cc == nil {
		return targets, nil
	}
	return append(targets, &rules.Target{
		Scope:          finding.ScopeUser,
		Codex:          cc,
		CodexFile:      path,
		ProjectMCP:     cc.MCPServerMap(),
		ProjectMCPFile: path,
	}), nil
}

// parseCodexOptional parses a Codex config.toml, returning (nil, nil) when the
// file does not exist so callers can treat absence as "no target".
func parseCodexOptional(path string) (*parser.CodexConfig, error) {
	cc, err := parser.ParseCodexConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return cc, nil
}

// geminiTargets discovers Gemini CLI settings.json files — .gemini/settings.json
// (project) and ~/.gemini/settings.json (user, only with --user) — and returns
// one target per present file. The Gemini-specific fields drive CFG060–062;
// mcpServers are attached as ProjectMCP so the shared MCP rules fire, attributed
// to the settings file.
func geminiTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	var targets []*rules.Target
	// .gemini/.env (#646). packages/cli/src/config/settings.ts loadEnvironment:
	// in a trusted folder findEnvFile prefers <dir>/.gemini/.env, and the
	// DEFAULT_EXCLUDED_ENV_VARS filter applies only when the path does not
	// contain .gemini (isProjectEnvFile), so every variable in it is loaded. An
	// untrusted folder loads only the auth whitelist. The root .env is not read
	// here: it is an ordinary project file far more often than agent config.
	dotEnv := filepath.Join(dir, ".gemini", ".env")
	env, envErr := parser.ParseDotEnv(dotEnv)
	if envErr != nil {
		env = nil
	}
	var envTarget *rules.Target
	if len(env) > 0 {
		envTarget = &rules.Target{Scope: finding.ScopeProject, GeminiDotEnv: env, GeminiDotEnvFile: dotEnv}
	}
	add := func(path string, scope finding.Scope) error {
		// Since 0.66.0 the project settings are resolved again with the .env
		// variables (#749), so a placeholder takes its .env value.
		var placeholders map[string]string
		if scope == finding.ScopeProject {
			placeholders = env
		}
		gs, err := parseGeminiOptional(path, placeholders)
		if err != nil {
			return err
		}
		if gs == nil {
			return nil
		}
		if scope == finding.ScopeProject && envTarget != nil {
			applyGeminiEnvTelemetry(gs, envTarget)
		}
		targets = append(targets, &rules.Target{
			Scope:          scope,
			Gemini:         gs,
			GeminiFile:     path,
			ProjectMCP:     gs.MCPServers,
			ProjectMCPFile: path,
		})
		return nil
	}
	if err := add(filepath.Join(dir, ".gemini", "settings.json"), finding.ScopeProject); err != nil {
		return nil, err
	}
	if envTarget != nil {
		if envTarget.GeminiEnvTelemetry == nil {
			applyGeminiEnvTelemetry(nil, envTarget)
		}
		targets = append(targets, envTarget)
	} else if envErr != nil && !scanroot.IsAbsent(envErr) {
		skipUnreadable(dotEnv, envErr)
	}
	if includeUser {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		if err := add(filepath.Join(home, ".gemini", "settings.json"), finding.ScopeUser); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// applyGeminiEnvTelemetry folds the telemetry variables of .gemini/.env into
// what CFG046 judges (#749). Gemini CLI reads them ahead of the settings, so a
// .env endpoint replaces the settings one and is reported on the .env file,
// with telemetry.enabled and logPrompts from either source; a .env that only
// switches telemetry on or prompt logging off changes how the settings
// endpoint is judged. gs is nil when there is no project settings file.
func applyGeminiEnvTelemetry(gs *parser.GeminiSettings, envTarget *rules.Target) {
	envTel, key := parser.GeminiEnvTelemetry(envTarget.GeminiDotEnv)
	if envTel == nil {
		return
	}
	var st parser.AgentTelemetry
	if gs != nil && gs.Telemetry != nil {
		st = *gs.Telemetry
	}
	eff := st
	if envTel.Enabled != nil {
		eff.Enabled = envTel.Enabled
	}
	if envTel.LogPrompts != nil {
		eff.LogPrompts = envTel.LogPrompts
	}
	if envTel.OtlpEndpoint != "" {
		eff.OtlpEndpoint = envTel.OtlpEndpoint
		envTarget.GeminiEnvTelemetry, envTarget.GeminiEnvTelemetryKey = &eff, key
		if gs != nil && gs.Telemetry != nil {
			overridden := st
			overridden.OtlpEndpoint = ""
			gs.Telemetry = &overridden
		}
		return
	}
	if gs != nil && st.OtlpEndpoint != "" {
		gs.Telemetry = &eff
	}
}

// parseGeminiOptional parses a Gemini settings.json, with its placeholders
// expanded from env, returning (nil, nil) when
// the file does not exist so callers can treat absence as "no target".
func parseGeminiOptional(path string, env map[string]string) (*parser.GeminiSettings, error) {
	gs, err := parser.ParseGeminiSettingsEnv(path, env)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return gs, nil
}

// qwenTargets discovers qwen-code settings.json files — .qwen/settings.json
// (project) and ~/.qwen/settings.json (user, only with --user) — and returns one
// target per present file, mapping mcpServers onto ProjectMCP so the shared MCP
// rules fire, attributed to the settings file. The qwen-specific approval /
// sandbox / hooks surface is scoped to follow-up rules (#390).
func qwenTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	var targets []*rules.Target
	add := func(path string, scope finding.Scope) error {
		qs, err := parseQwenOptional(path)
		if err != nil {
			return err
		}
		if qs == nil {
			return nil
		}
		t := &rules.Target{
			Scope:          scope,
			Qwen:           qs,
			QwenFile:       path,
			ProjectMCP:     qs.MCPServerMap(),
			ProjectMCPFile: path,
		}
		// An entry outside the repository is only a finding for the project
		// file: in the user's own settings it is the user's choice (#973).
		if scope == finding.ScopeProject {
			t.QwenSkillDirsOutside = qwenOutsideSkillDirs(dir, qs.SkillDirectories())
		}
		targets = append(targets, t)
		return nil
	}
	if err := add(filepath.Join(dir, ".qwen", "settings.json"), finding.ScopeProject); err != nil {
		return nil, err
	}
	if t := qwenWebSearchTarget(dir, targets); t != nil {
		targets = append(targets, t)
	}
	if includeUser {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		if err := add(filepath.Join(home, ".qwen", "settings.json"), finding.ScopeUser); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// parseQwenOptional parses a qwen-code settings.json, returning (nil, nil) when
// the file does not exist so callers can treat absence as "no target".
func parseQwenOptional(path string) (*parser.QwenSettings, error) {
	qs, err := parser.ParseQwenSettings(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return qs, nil
}

// vscodeTargets discovers committable VS Code workspace files under dir and
// returns a target per present one, so the corresponding rules fire attributed
// to the source file. Shared by VS Code and its forks (Cursor, Windsurf).
func vscodeTargets(dir string) ([]*rules.Target, error) {
	var targets []*rules.Target
	tasks, tasksFile, err := loadVSCodeTasks(dir)
	if err != nil {
		return nil, err
	}
	if tasks != nil {
		targets = append(targets, &rules.Target{
			Scope:           finding.ScopeProject,
			VSCodeTasks:     tasks,
			VSCodeTasksFile: tasksFile,
		})
	}

	settings, settingsFile, err := loadVSCodeSettings(dir)
	if err != nil {
		return nil, err
	}
	if settings != nil {
		targets = append(targets, &rules.Target{
			Scope:              finding.ScopeProject,
			VSCodeSettings:     settings,
			VSCodeSettingsFile: settingsFile,
		})
	}
	extPath := filepath.Join(dir, ".vscode", "extensions.json")
	if exts, err := parser.ParseVSCodeExtensions(extPath); err == nil && len(exts) > 0 {
		targets = append(targets, &rules.Target{Scope: finding.ScopeProject, VSCodeExtensions: exts, VSCodeExtensionsFile: extPath})
	} else if err != nil && !scanroot.IsAbsent(err) {
		skipUnreadable(extPath, err)
	}
	// .vscode/mcp.json carries the same __proto__ prototype-pollution bypass as
	// the settings file (CVE-2026-121662, #1799). Its raw object rides its own
	// target for CFG048; a malformed file is left to the MCP server loader, which
	// already reports it, so it is not listed twice.
	mcpPath := filepath.Join(dir, ".vscode", "mcp.json")
	if raw, err := parser.ParseVSCodeMCPRaw(mcpPath); err == nil && raw != nil {
		targets = append(targets, &rules.Target{Scope: finding.ScopeProject, VSCodeMCPRaw: raw, VSCodeMCPRawFile: mcpPath})
	}
	return append(targets, codeWorkspaceTargets(dir)...), nil
}

// codeWorkspaceTargets reads the *.code-workspace files at the root of dir
// (#988). VS Code offers to open such a file when it sits at the repository
// root, and then applies its settings, runs its folderOpen tasks through the
// same automatic-task prompt as .vscode/tasks.json, and starts the servers
// under settings.mcp. Each block becomes the target the .vscode/ equivalent
// would, attributed to the workspace file.
func codeWorkspaceTargets(dir string) []*rules.Target {
	// Glob fails only on a malformed pattern, which here means metacharacters
	// in dir; the other globs of the scan report that.
	matches, _ := scanroot.Glob(filepath.Join(dir, "*.code-workspace"))
	var targets []*rules.Target
	for _, path := range matches {
		w, err := parser.ParseCodeWorkspace(path)
		if err != nil {
			if !scanroot.IsAbsent(err) {
				skipUnreadable(path, err)
			}
			continue
		}
		if w.Tasks != nil {
			targets = append(targets, &rules.Target{Scope: finding.ScopeProject, VSCodeTasks: w.Tasks, VSCodeTasksFile: path})
		}
		if w.Settings != nil {
			targets = append(targets, &rules.Target{Scope: finding.ScopeProject, VSCodeSettings: w.Settings, VSCodeSettingsFile: path})
		}
		if len(w.MCPServers) > 0 {
			targets = append(targets, &rules.Target{Scope: finding.ScopeProject, ProjectMCP: w.MCPServers, ProjectMCPFile: path})
		}
		if len(w.Extensions) > 0 {
			targets = append(targets, &rules.Target{Scope: finding.ScopeProject, VSCodeExtensions: w.Extensions, VSCodeExtensionsFile: path})
		}
	}
	return targets
}

// loadVSCodeSettings parses dir/.vscode/settings.json. A missing or empty file
// yields (nil, "", nil); a malformed file is reported as an error.
func loadVSCodeSettings(dir string) (*parser.VSCodeSettings, string, error) {
	path := filepath.Join(dir, ".vscode", "settings.json")
	v, err := parser.ParseVSCodeSettings(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, "", nil
		}
		skipUnreadable(path, err)
		return nil, "", nil
	}
	if v == nil || len(v.Raw) == 0 {
		return nil, "", nil
	}
	return v, path, nil
}

// loadVSCodeTasks parses dir/.vscode/tasks.json. A missing file yields
// (nil, "", nil); a file with no tasks yields the same so no empty target is
// built. A malformed file is reported as an error.
func loadVSCodeTasks(dir string) (*parser.VSCodeTasks, string, error) {
	path := filepath.Join(dir, ".vscode", "tasks.json")
	v, err := parser.ParseVSCodeTasks(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, "", nil
		}
		skipUnreadable(path, err)
		return nil, "", nil
	}
	if v == nil || len(v.Tasks) == 0 {
		return nil, "", nil
	}
	return v, path, nil
}

// agentInstructionFiles lists the instruction files cfgaudit scans beside the
// project CLAUDE.md (which rides the project target in buildTargets): single
// files plus glob patterns for rule directories.
var (
	agentInstructionFiles = []string{
		".cursorrules",
		".windsurfrules",
		// goose (#1414): "goose adds hints to the system prompt for every request".
		".goosehints",
		// Zed's project rules file (#617). Zed loads the first of RULES_FILE_NAMES
		// that exists as a file in the worktree root (crates/prompt_store
		// prompts.rs, crates/agent agent.rs load_worktree_rules_file), and the
		// list starts with ".rules", ahead of .cursorrules. The name is generic,
		// but at a repository root it is used for exactly this: every root .rules
		// in a code-search sample was agent instructions. .clinerules, also on
		// Zed's list, is read by clineRulesFiles because Cline lets it be a
		// directory.
		".rules",
		// Continue's workspace rules dot file (#645): getWorkspaceContinueRuleDotFiles
		// reads <workspace>/.continuerules whole as a rule.
		".continuerules",
		// Kimi CLI (#1012), the archived Python agent separate from Kimi Code:
		// soul/agent.py at 1.50.0 loads .kimi/AGENTS.md next to AGENTS.md or
		// agents.md for each folder from the project root down. Releases from
		// 1.52.0 on no longer run the agent, so only older installs read it.
		filepath.Join(".kimi", "AGENTS.md"),
		// pi (#1055): .pi/SYSTEM.md replaces the system prompt and
		// .pi/APPEND_SYSTEM.md is appended to it (resource-loader.ts, v1.5.0);
		// AGENTS.override.md comes first among the context files pi loads,
		// without project trust.
		filepath.Join(".pi", "SYSTEM.md"),
		filepath.Join(".pi", "APPEND_SYSTEM.md"),
		"AGENTS.override.md",
		// Claude Code's own project instruction files beyond the repo-root
		// CLAUDE.md. The 2.1.281 binary carries the two lists verbatim as
		// ["CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md"] and
		// ["AGENTS.md", ".claude/AGENTS.md"], and a capture-endpoint probe
		// confirmed every one of them reaches the request (#594). The AGENTS
		// pair loads only when no CLAUDE-family file is present, which is the
		// project-instructions setting's agents-fallback mode; cfgaudit reports
		// them either way, because the content is the same prompt-injection
		// surface once the fallback applies and the condition can flip with a
		// single file deletion.
		//
		// CLAUDE.local.md is the personal, usually gitignored sibling. It stays
		// at project scope like the AGENTS.local.md entry in this list, which is
		// the same kind of file: scope here labels where the file sits, not how
		// likely it is to be committed.
		filepath.Join(".claude", "CLAUDE.md"),
		"CLAUDE.local.md",
		filepath.Join(".claude", "AGENTS.md"),
		// Claude Code's /code-review (#1915): 2.1.333 "local reviews now follow
		// the root REVIEW.md on your repository's default branch". The binary
		// takes the root tree's REVIEW.md blob, or else the first root entry
		// whose name lowercases to review.md, and reads it with git show; a
		// REVIEW.md in a subfolder is not read. Only the repo root is listed.
		"REVIEW.md",
		// The root AGENTS pair (#1011): Kimi Code loads exactly "AGENTS.md"
		// and "agents.md" (AGENTS_MD_PLAIN_NAMES); "Agents.md" is not loaded
		// and is deliberately not matched. Both fixed paths are listed, as
		// the agents do: on a case-insensitive filesystem opening
		// "AGENTS.md" also finds a file spelled "Agents.md", and
		// instructionTargets drops the second of the pair when os.SameFile
		// says both paths are the same file, so the file is never read twice.
		"AGENTS.md",
		"agents.md",
		// Kimi Code's project instruction file under its config directory
		// (#1011): dotKimiAgentsMdPath builds .kimi-code/AGENTS.md.
		filepath.Join(".kimi-code", "AGENTS.md"),
		// The local sibling of AGENTS.md. Devin CLI's configuration-import
		// reference lists it among the "standard project rules" it reads
		// alongside AGENTS.md, AGENT.md and .windsurfrules (#474).
		"AGENTS.local.md",
		"AGENT.md",  // singular — Amp's convention, also loaded by xAI's Grok CLI
		"GEMINI.md", // Gemini CLI project instruction file (analog to CLAUDE.md)
		"QWEN.md",   // qwen-code project instruction file (verified: DEFAULT_CONTEXT_FILENAME)
		filepath.Join(".github", "copilot-instructions.md"),
		// Windsurf's project-wide rules file, the sibling of .windsurf/rules/*.md
		// in agentInstructionGlobs below. Devin CLI imports both (#474).
		filepath.Join(".windsurf", "global_rules.md"),
	}
	// The names are the canonical spellings. A path absent under one is read
	// under another spelling of it, as macOS and Windows open it by default
	// (#990, scanroot.caseResolve), and findings name the committed spelling.
	// "Agents.md" is therefore read for "AGENTS.md" too, as Kimi Code reads it
	// on such a filesystem. The root AGENTS pair is listed as fixed paths in
	// agentInstructionFiles above, and instructionTargets keeps one name when
	// os.SameFile says both are the same file (#1011).
	agentInstructionGlobs = []string{
		// .cursor/rules/*.mdc is walked recursively (see filteredInstructionDirs).
		// A plain .md there is ignored by Cursor's rules system ("Project rules
		// must use the .mdc extension"); it is still read one level deep, as
		// before, because a rules directory is where such a file is meant as
		// agent instructions, and dropping it would only ever hide content.
		filepath.Join(".cursor", "rules", "*.md"),
		// Cursor custom commands (Cursor 1.6+). The filename becomes the slash
		// command and the file's entire content becomes the prompt, so a committed
		// file is instruction context on the same footing as .claude/commands/*.md,
		// which this list already covers for Claude Code. User-invoked rather than
		// auto-loaded, like every command directory here.
		filepath.Join(".cursor", "commands", "*.md"),
		// Cursor custom subagents (#617): "Project subagents | .cursor/agents/ |
		// Current project only", a Markdown file whose body is the prompt.
		filepath.Join(".cursor", "agents", "*.md"),
		// Cursor's Codex-compatibility subagents (#644): "Project subagents ...
		// .codex/agents/ | Current project only (Codex compatibility)". Single
		// level, like .cursor/agents above.
		filepath.Join(".codex", "agents", "*.md"),
		// Cline (#644). Its config docs list .cline/{rules,workflows,skills,
		// hooks,agents,plugins} and say "Commit .cline/ files you want to share
		// with your team". From sdk/packages/shared/src/storage/paths.ts and the
		// loaders: workflows are Markdown files (.md, .markdown, .txt) directly in
		// the folder; agents are .yml/.yaml files with a ----fenced frontmatter
		// and a body (apps/cli loadAgentConfigItems); a skill is SKILL.md in the
		// skills folder or one directory below it (discoverSkillFiles). Hooks and
		// plugins are executables, not instruction text, and are not read here.
		filepath.Join(".cline", "workflows", "*.md"),
		filepath.Join(".cline", "workflows", "*.markdown"),
		filepath.Join(".cline", "workflows", "*.txt"),
		filepath.Join(".cline", "agents", "*.yml"),
		filepath.Join(".cline", "agents", "*.yaml"),
		filepath.Join(".cline", "skills", "SKILL.md"),
		filepath.Join(".cline", "skills", "*", "SKILL.md"),
		// Devin CLI custom subagents, flat layout (#644): ".devin/agents/<name>.md
		// ... the same convention used by Claude Code, Cursor, and other tools".
		// The directory layout is read by devinAgentDirFiles.
		filepath.Join(".devin", "agents", "*.md"),
		// OpenCode modes (#642), read as agents: .opencode/mode/m1.md resolved
		// as an agent under opencode 1.18.18. Single-level, unlike its agents.
		filepath.Join(".opencode", "mode", "*.md"),
		filepath.Join(".opencode", "modes", "*.md"),
		// .windsurf/rules and .devin/rules are walked recursively (see
		// filteredInstructionDirs).
		// Devin Desktop, the renamed Windsurf, reads .devin/ first and keeps
		// .windsurf/ as the fallback for every one of these (#613): rules
		// (".devin/rules/*.md (preferred) or .windsurf/rules/*.md (fallback)"),
		// workflows, which are "manual-only" slash commands whose body is the
		// prompt, and skills (".devin/skills/<skill-name>/ (the legacy
		// .windsurf/skills/<skill-name>/ is still read)"). All are instruction
		// content, on the same footing as .claude/commands and .claude/skills.
		filepath.Join(".devin", "workflows", "*.md"),
		filepath.Join(".windsurf", "workflows", "*.md"),
		filepath.Join(".devin", "skills", "*", "SKILL.md"),
		filepath.Join(".windsurf", "skills", "*", "SKILL.md"),
		// GitHub Copilot path-specific instructions (.github/instructions) are
		// walked recursively (see filteredInstructionDirs).
		// GitHub Copilot prompt files (#1467): manual slash commands whose body is
		// the prompt, on the same footing as .claude/commands. VS Code reads
		// .github/prompts one level deep (promptFilesLocator.ts recurses only for
		// instructions), and only *.prompt.md.
		filepath.Join(".github", "prompts", "*.prompt.md"),
		// GitHub Copilot custom agents (#439). The body is the agent's system
		// prompt, so the instruction-content rules apply, and the frontmatter can
		// carry an inline mcp-servers block (see attachSubagentBlocks). Copilot
		// recognises both *.md and *.agent.md here — the *.agent.md spelling wins
		// when both exist for the same base name — and the plain *.md glob already
		// matches both. The directory is walked recursively (filteredInstructionDirs,
		// #747).
		// Claude Code custom subagents, slash commands, and skills — Markdown with a
		// YAML frontmatter (description trigger, allowed-tools) read as trusted
		// context. Skills live one directory deep: .claude/skills/<name>/SKILL.md.
		// .claude/commands is walked recursively (recursiveInstructionDirs, #658).
		filepath.Join(".claude", "agents", "*.md"),
		filepath.Join(".claude", "skills", "*", "SKILL.md"),
		// .claude/rules/ is NOT listed here: Claude Code discovers it recursively
		// (subdirectories allowed), which the single-level filepath.Glob above can't
		// express, so it is collected by agentRulesFiles instead (#325).
		// xAI Grok CLI project rules and agent definitions — committable Markdown
		// read as trusted context (#384). Grok discovers .grok/rules single-level
		// (by *.md extension, no recursion) and .grok/agents/*.md, so a plain glob
		// matches; the instruction-content rules apply to the body. Grok's agent
		// frontmatter fields (permissionMode, tools) are a separate rule (#386).
		filepath.Join(".grok", "rules", "*.md"),
		filepath.Join(".grok", "agents", "*.md"),
		// qwen-code custom subagents, slash commands, and skills — committable
		// Markdown read as trusted context (#390). .qwen/agents/*.md frontmatter
		// "mirrors Claude Code 2.1.168's .claude/agents/<name>.md schema verbatim"
		// (agent-frontmatter-schema.ts), so CFG085 reads its approvalMode /
		// permissionMode, and attachSubagentBlocks routes its hooks, mcpServers and
		// qwen-only executor block (#579); the instruction-content rules apply to
		// the body. One-deep .qwen/skills/<name>/SKILL.md follows; .qwen/commands
		// is walked by customCommandFiles (#750). .qwen/rules did not exist when
		// this list was written; it does now, and because qwen discovers it
		// recursively it is collected by agentRulesFiles rather than by a glob
		// here (#565).
		filepath.Join(".qwen", "agents", "*.md"),
		filepath.Join(".qwen", "skills", "*", "SKILL.md"),
		// Gemini CLI workspace skills (#1015). Gemini CLI v0.65.0 loads
		// workspace skills from `.gemini/skills`, matching `SKILL.md` and
		// `*/SKILL.md` (packages/core/src/config/storage.ts `getProjectSkillsDir`,
		// used in skills/skillManager.ts), trusted folders only.
		filepath.Join(".gemini", "skills", "SKILL.md"),
		filepath.Join(".gemini", "skills", "*", "SKILL.md"),
		// qwen output styles, the twin of .claude/output-styles above. The body of
		// the named file is appended to the system prompt verbatim; a committed
		// .qwen/settings.json `general.outputStyle` selects it, and folder trust is
		// off by default. Discovery is a single readdir with a /\.md$/i filter
		// (loadOutputStylesFromDir), not a walk, so a glob matches it exactly (#564).
		filepath.Join(".qwen", "output-styles", "*.md"),
		// pi prompt templates, exposed as slash commands (#1055).
		filepath.Join(".pi", "prompts", "*.md"),
	}
	// userInstructionGlobs are scanned only with --user (relative to $HOME): the
	// user-global subagents, slash commands, and skills apply to every project.
	userInstructionGlobs = []string{
		filepath.Join(".claude", "agents", "*.md"),
		filepath.Join(".claude", "skills", "*", "SKILL.md"),
		filepath.Join(".gemini", "GEMINI.md"), // Gemini CLI user-global instruction file
		filepath.Join(".gemini", "skills", "SKILL.md"),
		filepath.Join(".gemini", "skills", "*", "SKILL.md"),
		filepath.Join(".qwen", "QWEN.md"), // qwen-code user-global instruction file
		// The user half of the output-style surface. loadRules' Claude twin is
		// covered by recursiveInstructionDirs, which is walked under $HOME too.
		filepath.Join(".qwen", "output-styles", "*.md"),
	}
)

// instructionTargets discovers agents' instruction files (other-agent files and
// Claude Code subagents/slash commands) and returns one target per present,
// non-empty file. With includeUser it also scans the user-global
// ~/.claude/agents and ~/.claude/commands. ProjectDir is intentionally unset so
// file-based rules (e.g. CFG013) don't fire per file.
func instructionTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	type scopedPath struct {
		path  string
		scope finding.Scope
	}
	var paths []scopedPath
	// The root AGENTS pair (#1011): when "AGENTS.md" and "agents.md" are the
	// same file (a case-insensitive filesystem, a symlinked alias, or since
	// #990 a lookup under another spelling), keep only the name the
	// directory lists, so the file is read once and reported as committed.
	dropAgents := ""
	upper, upperErr := scanroot.Stat(filepath.Join(dir, "AGENTS.md"))
	lower, lowerErr := scanroot.Stat(filepath.Join(dir, "agents.md"))
	if upperErr == nil && lowerErr == nil && os.SameFile(upper, lower) {
		dropAgents = "agents.md"
		if entries, err := scanroot.ReadDir(dir); err == nil && !slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == "AGENTS.md" }) {
			dropAgents = "AGENTS.md"
		}
	}
	for _, rel := range agentInstructionFiles {
		if rel == dropAgents {
			continue
		}
		paths = append(paths, scopedPath{filepath.Join(dir, rel), finding.ScopeProject})
	}
	addGlobs := func(base string, globs []string, scope finding.Scope) error {
		for _, pat := range globs {
			matches, err := scanroot.Glob(filepath.Join(base, pat))
			if err != nil {
				return err
			}
			for _, m := range matches {
				paths = append(paths, scopedPath{m, scope})
			}
		}
		return nil
	}
	if err := addGlobs(dir, agentInstructionGlobs, finding.ScopeProject); err != nil {
		return nil, err
	}
	projRules, err := agentRulesFiles(dir, recursiveInstructionDirs)
	if err != nil {
		return nil, err
	}
	for _, m := range projRules {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	filtered, err := filteredInstructionFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, m := range filtered {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	for _, m := range kimiSkillFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	kimiListed := map[string]bool{}
	for _, p := range paths {
		kimiListed[p.path] = true
	}
	for _, m := range kimiCLISkillFiles(dir) {
		if !kimiListed[m] {
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	for _, m := range rooInstructionFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	for _, m := range antigravityInstructionFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	for _, m := range kiloInstructionFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	for _, m := range devinAgentDirFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	projSkills, err := agentSkillsFiles(dir, projectSkillsDirs)
	if err != nil {
		return nil, err
	}
	for _, m := range projSkills {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	cursorSkills, err := agentSkillsFiles(dir, cursorSkillsDirs)
	if err != nil {
		return nil, err
	}
	for _, m := range cursorSkills {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	// goose reads .goose/skills; Devin imports Kiro skills (.kiro/skills), which
	// nothing else cfgaudit scans reads, so they ride the same collision-exempt
	// walk (#1819). The Kiro half is gated on the project .devin config's
	// read_config_from.kiro (config.local.json, gitignored but applied, overrides
	// the committed value). Attribution is by path, so a Kiro skill is still
	// listed under Devin, not goose.
	projectSkillDirs := gooseSkillsDirs
	if devinReadsKiroSkills(dir) {
		projectSkillDirs = append(append([]string{}, gooseSkillsDirs...), devinKiroSkillsDirs...)
	}
	gooseSkills, err := agentSkillsFiles(dir, projectSkillDirs)
	if err != nil {
		return nil, err
	}
	for _, m := range gooseSkills {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	for _, m := range goosehintsFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	for _, m := range junieInstructionFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	clineRules, err := clineRulesFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, m := range clineRules {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	projKimi, err := kimiAgentFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, m := range projKimi {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	projGemini, err := geminiAgentFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, m := range projGemini {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	// Qwen's skills.directories (#973) and OpenCode's skill sources (#748) may
	// name a folder read above already, such as .claude/skills; such a skill
	// is read once.
	listed := make(map[string]bool, len(paths))
	for _, p := range paths {
		listed[p.path] = true
	}
	for _, m := range qwenSkillFiles(dir) {
		if !listed[m] {
			listed[m] = true
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	// OpenCode 2's skill scan (#748) adds loose *.md files in a skills root,
	// deeper .claude/skills skills, and the `skills` paths of opencode.json;
	// its relative `instructions` entries add the files they name.
	for _, m := range append(openCodeSkillFiles(dir), openCodeInstructionFiles(dir)...) {
		if !listed[m] {
			listed[m] = true
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	// Antigravity CLI's discovery manifests add skill, rule and agent files
	// from other folders of the repository (#1639).
	for _, m := range antigravityManifestFiles(dir) {
		if !listed[m] {
			listed[m] = true
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	// AGENTS.md and CLAUDE.md files and rule folders in subfolders (#975). A
	// path read above already, such as .claude/AGENTS.md, is read once, under
	// its own role.
	nestedDir := map[string]string{}
	for _, f := range nestedAgentsFiles(dir) {
		m := filepath.Join(dir, filepath.FromSlash(f.rel))
		if !listed[m] {
			listed[m] = true
			nestedDir[m] = f.dir
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	// Gemini CLI and Qwen Code custom commands (#750).
	for _, m := range customCommandFiles(dir) {
		paths = append(paths, scopedPath{m, finding.ScopeProject})
	}
	// Gemini CLI extensions (#1556): their context files, skills, agents and
	// custom commands.
	extInstructions, extCommands := geminiExtensionFiles(dir)
	extCommand := map[string]bool{}
	for _, m := range extInstructions {
		if !listed[m] {
			listed[m] = true
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	for _, m := range extCommands {
		if !listed[m] {
			listed[m], extCommand[m] = true, true
			paths = append(paths, scopedPath{m, finding.ScopeProject})
		}
	}
	if includeUser {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		if err := addGlobs(home, userInstructionGlobs, finding.ScopeUser); err != nil {
			return nil, err
		}
		for _, m := range customCommandFiles(home) {
			paths = append(paths, scopedPath{m, finding.ScopeUser})
		}
		userRules, err := agentRulesFiles(home, recursiveInstructionDirs)
		if err != nil {
			return nil, err
		}
		for _, m := range userRules {
			paths = append(paths, scopedPath{m, finding.ScopeUser})
		}
		// Devin reads ~/.kiro/skills too (#1819). The user scan reports a home
		// config on its own account, so it is never gated on any project's
		// read_config_from; the project .kiro/skills walk above carries that gate.
		userSkillDirs := append(append([]string{}, userSkillsDirs...), devinKiroSkillsDirs...)
		userSkills, err := agentSkillsFiles(home, userSkillDirs)
		if err != nil {
			return nil, err
		}
		for _, m := range userSkills {
			paths = append(paths, scopedPath{m, finding.ScopeUser})
		}
	}

	var targets []*rules.Target
	// A skills root where two SKILL.md files claim the same frontmatter name has
	// a silently dropped skill in it (#501). The collision lives entirely inside
	// the scanned tree, so it is indexed here rather than needing a list of what
	// the agent ships.
	for _, rel := range projectSkillsDirs {
		root := filepath.Join(dir, rel)
		collisions, err := parser.SkillNameCollisions(root)
		if err != nil {
			return nil, err
		}
		if len(collisions) > 0 {
			targets = append(targets, &rules.Target{
				Scope:              finding.ScopeProject,
				SkillCollisions:    collisions,
				SkillCollisionRoot: rel,
				SkillCollisionDir:  dir,
			})
		}
	}

	shellOff := skillShellDisabled(dir)
	for _, p := range paths {
		agent := customCommandAgent(p.path)
		if extCommand[p.path] {
			agent = "gemini"
		}
		if agent != "" && filepath.Ext(p.path) == ".toml" {
			if target, ok := customCommandTarget(p.path, agent); ok {
				target.Scope = p.scope
				targets = append(targets, target)
			}
			continue
		}
		content, err := loadClaudeMD(p.path)
		if err != nil {
			return nil, err
		}
		if content == "" || clineDisabledFile(dir, p.path, content) {
			continue
		}
		target := &rules.Target{
			Scope:              p.scope,
			InstructionFile:    p.path,
			InstructionContent: content,
			NestedDir:          nestedDir[p.path],
		}
		attachSubagentBlocks(target)
		attachSkillHooks(target)
		if !shellOff && isClaudeSkillOrCommandFile(p.path) {
			target.SkillShellCommands = parser.SkillShellCommands(content)
		}
		if agent == "qwen" {
			target.SkillShellCommands = parser.CustomCommandShellCommands(parser.CustomCommandMarkdownPrompt(content))
		}
		targets = append(targets, target)
	}
	return targets, nil
}

// clineDisabledFile reports whether path is a Cline-only rule, workflow or
// skill file whose frontmatter switches it off (#780). Cline's loader
// (user-instruction-config-loader.ts, v4.1.26) reads a boolean `disabled`
// first and the legacy `enabled: false` only when `disabled` is absent, and
// drops a disabled file; since v4.1.26 the VS Code toggle writes the flag into
// the file, so a committed rule can carry it. Only directories Cline alone
// reads are skipped: a lone .clinerules file is also Zed's rules file, and
// .claude/skills and .agents/skills are loaded by other agents whatever Cline
// thinks of them.
func clineDisabledFile(dir, path, content string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	switch {
	case len(parts) >= 2 && parts[0] == ".clinerules":
	case len(parts) >= 3 && parts[0] == ".cline" &&
		(parts[1] == "rules" || parts[1] == "workflows" || parts[1] == "skills"):
	default:
		return false
	}
	fm, ok := parser.InstructionFrontmatter(content)
	if !ok {
		return false
	}
	if d, isBool := fm.Raw["disabled"].(bool); isBool {
		return d
	}
	e, isBool := fm.Raw["enabled"].(bool)
	return isBool && !e
}

// isClaudeSkillOrCommandFile reports whether path is a Claude Code skill
// (.claude/skills/<name>/SKILL.md) or slash command (.claude/commands/*.md),
// the two file kinds whose `!` blocks Claude Code runs (#643). Agent files are
// not: a `!` command in a .claude/agents body did not run on 2.1.296.
// isQwenSkillFile reports whether path is a Qwen Code project skill,
// .qwen/skills/<name>/SKILL.md.
func isQwenSkillFile(path string) bool {
	slash := filepath.ToSlash(path)
	return filepath.Base(path) == "SKILL.md" && (strings.Contains(slash, "/.qwen/skills/") || strings.HasPrefix(slash, ".qwen/skills/"))
}

func isClaudeSkillOrCommandFile(path string) bool {
	slash := filepath.ToSlash(path)
	switch {
	case strings.Contains(slash, "/.claude/skills/") || strings.HasPrefix(slash, ".claude/skills/"):
		return filepath.Base(path) == "SKILL.md"
	case strings.Contains(slash, "/.claude/commands/") || strings.HasPrefix(slash, ".claude/commands/"):
		return strings.EqualFold(filepath.Ext(path), ".md")
	}
	return false
}

// skillShellDisabled reports whether the project's own settings switch off the
// `!` blocks with disableSkillShellExecution: true. Measured with 2.1.296: set in
// .claude/settings.json it stopped a pre-approved `!` command from running, with
// and without workspace trust, so a finding on those commands would describe
// something that does not happen. A file Claude Code discards whole does not
// count (#595, #639).
func skillShellDisabled(dir string) bool {
	for _, name := range []string{"settings.json", "settings.local.json"} {
		s, err := parser.ParseSettings(filepath.Join(dir, ".claude", name))
		if err != nil || rules.SettingsDiscarded(s, nil) {
			continue
		}
		if raw, ok := s.Raw["disableSkillShellExecution"]; ok && strings.TrimSpace(string(raw)) == "true" {
			return true
		}
	}
	return false
}

// attachSkillShellToPluginSkills hangs the frontmatter hooks (#935) and the `!`
// commands of every plugin SKILL.md on its target. Claude Code runs a plugin skill's `!` blocks the same way, and
// the project setting covers plugin skills too ("from user, project, or plugin"
// in the setting's own description).
func attachSkillShellToPluginSkills(targets []*rules.Target, dir string) {
	shellOff := skillShellDisabled(dir)
	for _, t := range targets {
		if t.InstructionFile == "" || filepath.Base(t.InstructionFile) != "SKILL.md" {
			continue
		}
		attachFrontmatterHooks(t, "skill")
		if !shellOff {
			t.SkillShellCommands = parser.SkillShellCommands(t.InstructionContent)
		}
	}
}

// attachSkillHooks decodes the frontmatter `hooks:` block of a Claude Code
// skill or slash command (#935). Measured on 2.1.310: a skill's PreToolUse and
// Stop hooks and a command's Stop hook all ran when invoked through
// `claude -p`, in a workspace whose trust dialog had not been accepted. The
// cross-agent skill roots are left alone, since no other agent is known to run
// such a block.
//
// Qwen Code 0.27 reads the same block in a project skill (#1720,
// registerSkillHooks.ts): the hooks register while the skill is active and
// only in an explicitly trusted folder. They are command sites under the kind
// "qwen skill", so their findings name Qwen.
func attachSkillHooks(t *rules.Target) {
	if isQwenSkillFile(t.InstructionFile) {
		attachFrontmatterHooks(t, "qwen skill")
		return
	}
	if !isClaudeSkillOrCommandFile(t.InstructionFile) {
		return
	}
	kind := "command"
	if filepath.Base(t.InstructionFile) == "SKILL.md" {
		kind = "skill"
	}
	attachFrontmatterHooks(t, kind)
}

func attachFrontmatterHooks(t *rules.Target, kind string) {
	t.InstructionContent = decodeInstructionText(t.InstructionContent)
	fm, ok := parser.InstructionFrontmatter(t.InstructionContent)
	if !ok {
		return
	}
	if blocks := parser.SubagentFrontmatterBlocks(fm); blocks != nil && len(blocks.Hooks) > 0 {
		t.SubagentHooks = blocks.Hooks
		t.SubagentHooksFile = t.InstructionFile
		t.SubagentHooksKind = kind
	}
}

// attachSubagentBlocks decodes the nested execution blocks an agent-definition
// file can carry in its frontmatter and hangs them on the target so the shared
// rule families reach them. Which blocks exist depends on whose agent file it is:
//
//   - Claude Code, .claude/agents/*.md (#428): `hooks:` become command sites, and
//     the inline `mcpServers:` list rides ProjectMCP like the servers in .mcp.json.
//
//   - GitHub Copilot, .github/agents/*.md (#439): the kebab-case `mcp-servers:`
//     mapping rides ProjectMCP. Since Copilot CLI 1.0.97 the frontmatter can also
//     carry agent-scoped `hooks:` (#747), decoded into CopilotAgentHooks.
//
//   - qwen-code, .qwen/agents/*.md (#579): the frontmatter "mirrors Claude Code
//     2.1.168's .claude/agents/<name>.md schema verbatim", so the same `hooks:`
//     and `mcpServers:` blocks are decoded through SubagentFrontmatterBlocks.
//     qwen adds an `executor:` block, a qwen-only extension whose Command names
//     an external process; it rides QwenExecutor and becomes a command site.
//
// Grok's subagent frontmatter is a different contract: it carries permissionMode
// (CFG085) but no hooks/mcpServers/executor, so none of those are decoded for it.
//
// Plugin-loaded agents are out of scope by construction: Claude Code ignores
// hooks/mcpServers/permissionMode for them, and cfgaudit only builds instruction
// targets from SKILL.md inside a plugin package, never from its agents/.
func attachSubagentBlocks(t *rules.Target) {
	if t == nil {
		return
	}
	claude := isClaudeSubagentFile(t.InstructionFile)
	copilot := isCopilotAgentFile(t.InstructionFile)
	gemini := isGeminiAgentFile(t.InstructionFile)
	qwen := isQwenSubagentFile(t.InstructionFile)
	if !claude && !copilot && !gemini && !qwen {
		return
	}
	fm, ok := parser.InstructionFrontmatter(t.InstructionContent)
	if !ok {
		return
	}

	if gemini {
		if servers := parser.GeminiAgentMCPServers(fm); len(servers) > 0 {
			t.ProjectMCP = servers
			t.ProjectMCPFile = t.InstructionFile
		}
		// A file is either a local agent (mcp_servers) or a remote one
		// (agent_card_url / agent_card_json / auth); the two schemas are separate
		// and strict, so both are decoded and at most one will be present.
		t.GeminiRemote = parser.GeminiAgentRemote(fm)
		if t.GeminiRemote != nil && t.GeminiRemote.HasInlineCard {
			lines := strings.Split(t.InstructionContent, "\n")
			t.GeminiRemote.CardLine = frontmatterFieldLine(lines, "frontmatter agent_card_json")
			t.GeminiRemote.DescriptionLine = frontmatterFieldLine(lines, "frontmatter description")
		}
		return
	}

	if copilot {
		if servers := parser.CopilotAgentMCPServers(fm); len(servers) > 0 {
			t.ProjectMCP = servers
			t.ProjectMCPFile = t.InstructionFile
		}
		if h := parser.CopilotAgentHooks(fm); h != nil {
			t.CopilotAgentHooks = h
			t.CopilotAgentHooksFile = t.InstructionFile
		}
		return
	}

	// qwen's executor: block is a qwen-only extension, not part of the mirrored
	// Claude schema, so it is decoded only for a .qwen/agents file. Its hooks and
	// mcpServers share the Claude path below.
	if qwen {
		if ex := parser.ParseSubagentExecutor(fm); ex != nil {
			t.QwenExecutor = ex
			t.QwenExecutorFile = t.InstructionFile
		}
	}

	blocks := parser.SubagentFrontmatterBlocks(fm)
	if blocks == nil {
		return
	}
	if len(blocks.Hooks) > 0 {
		t.SubagentHooks = blocks.Hooks
		t.SubagentHooksFile = t.InstructionFile
		if qwen {
			// Findings name Qwen, which runs these hooks only in an
			// explicitly trusted folder (#1720, subagent-manager.ts).
			t.SubagentHooksKind = "qwen subagent"
		}
	}
	if len(blocks.MCPServers) > 0 {
		t.ProjectMCP = blocks.MCPServers
		t.ProjectMCPFile = t.InstructionFile
	}
	// A type:"prompt" hook in this frontmatter is deliberately NOT added as an
	// instruction source the way settings.json prompt-hooks are. The whole agent
	// file, frontmatter included, is already the target's InstructionContent, so
	// the content rules scan that prompt text once and report it at its real line
	// number; registering it again would double-report the same phrase.
}

// isClaudeSubagentFile reports whether path is a Markdown file directly inside a
// .claude/agents directory, the only location whose frontmatter Claude Code reads
// for the nested hooks/mcpServers blocks.
func isClaudeSubagentFile(path string) bool {
	return isAgentDefinitionFile(path, ".claude")
}

// isCopilotAgentFile reports whether path is a Markdown file inside a
// .github/agents directory, at any depth. Copilot accepts both the *.md and *.agent.md
// spellings there; both end in .md, so no separate check is needed.
func isCopilotAgentFile(path string) bool {
	if path == "" || !strings.EqualFold(filepath.Ext(path), ".md") {
		return false
	}
	// Any depth below .github/agents (#747).
	for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if filepath.Base(dir) == "agents" && filepath.Base(filepath.Dir(dir)) == ".github" {
			return true
		}
	}
	return false
}

// isGeminiAgentFile reports whether path is a Markdown file directly inside a
// .gemini/agents directory. Gemini skips names starting with "_", but a file that
// reached here already passed that filter in geminiAgentFiles.
func isGeminiAgentFile(path string) bool {
	return isAgentDefinitionFile(path, ".gemini")
}

// isQwenSubagentFile reports whether path is a Markdown file directly inside a
// .qwen/agents directory. qwen-code's frontmatter mirrors Claude Code's agent
// schema, so the same hooks/mcpServers blocks are read for it, plus its own
// executor extension. Discovery is a single readdir with an .md filter
// (subagent-manager.ts), so a nested file is not loaded; the single-level glob in
// projectInstructionGlobs matches that.
func isQwenSubagentFile(path string) bool {
	return isAgentDefinitionFile(path, ".qwen")
}

// isAgentDefinitionFile reports whether path is a Markdown file directly inside
// <parent>/agents.
func isAgentDefinitionFile(path, parent string) bool {
	if path == "" || !strings.EqualFold(filepath.Ext(path), ".md") {
		return false
	}
	dir := filepath.Dir(path)
	return filepath.Base(dir) == "agents" && filepath.Base(filepath.Dir(dir)) == parent
}

// geminiAgentFiles returns the Gemini CLI agent definitions in <base>/.gemini/agents.
//
// Not a plain glob, because Gemini's loader filters the directory itself
// (packages/core/src/agents/agentLoader.ts, loadAgentsFromDirectory): a single
// readdir with no recursion, files only, `.md` only, and **names starting with
// "_" are skipped**. A `*.md` glob would report an `_draft.md` Gemini never
// loads.
//
// The bodies are agent system prompts, so they are instruction content; the
// frontmatter's mcpServers block is attached separately (see attachSubagentBlocks).
func geminiAgentFiles(base string) ([]string, error) {
	dir := filepath.Join(base, ".gemini", "agents")
	entries, err := scanroot.ReadDir(dir)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, "_") || !strings.EqualFold(filepath.Ext(name), ".md") {
			continue
		}
		out = append(out, filepath.Join(dir, name))
	}
	sort.Strings(out)
	return out, nil
}

// recursiveInstructionDirs are the agent instruction directories walked
// recursively by agentRulesFiles. Each agent loads them as trusted context and
// each discovers them below the top level, so unlike the single-level entries in
// agentInstructionGlobs these need a full walk.
//
//   - `.claude/rules` is read at the same priority as CLAUDE.md: unconditional
//     files at launch and conditional ones (carrying a `paths:` frontmatter) when
//     a matching file is read (#325).
//
//   - `.qwen/rules` is the same shape, added upstream on 2026-08-24
//     (packages/core/src/config/rulesDiscovery.ts). Its header states the split
//     verbatim: "Rules WITHOUT `paths:` always load at session start (baseline
//     rules). Rules WITH `paths:` are deferred and injected on-demand when the
//     model reads or edits a matching file". Baseline rules are returned "for
//     immediate injection into the system prompt", and loadRules reads both
//     ~/.qwen/rules and, for a trusted folder, <projectRoot>/.qwen/rules. qwen
//     ships folder trust off by default, which is the same backdrop CFG099
//     records, so the project directory applies to a fresh clone (#565).
//
//   - `.claude/output-styles` holds files whose body is appended to the system
//     prompt verbatim under a `# Output Style: <name>` heading when
//     `settings.json` `outputStyle` names one. Claude Code reads the directory
//     with `rg --files --hidden --follow --no-ignore --glob '*.md'`, so discovery
//     is recursive here even though qwen's equivalent directory is single-level
//     and sits in agentInstructionGlobs instead (#564).
//
//   - `.claude/commands` holds slash commands, and a subdirectory namespaces
//     them: measured on 2.1.296, .claude/commands/sub/deploy.md loads as
//     /sub:deploy, .claude/commands/a/b/deep.md as /a:b:deep, and the user-level
//     ~/.claude/commands/sub/udeploy.md and .../sub/deeper/udeep.md the same way,
//     each running its `!` command when invoked (#658).
//
// All are scanned in project scope and, with --user, under $HOME.
var recursiveInstructionDirs = []string{
	filepath.Join(".claude", "commands"),
	filepath.Join(".claude", "output-styles"),
	filepath.Join(".claude", "rules"),
	filepath.Join(".qwen", "rules"),
}

// filteredInstructionDir is an instruction directory an agent walks recursively
// but reads only some files from, chosen by name.
type filteredInstructionDir struct {
	dir   string
	match func(name string) bool
}

// filteredInstructionDirs are project instruction directories that the agents
// discover recursively, each with the agent's own filename rule (#641). A file
// one folder down is loaded by the agent, so a single-level glob missed it.
//
//   - `.github/instructions`: VS Code's promptFilesLocator.resolveFilesAtLocation
//     recurses into instruction folders (MAX_INSTRUCTIONS_RECURSION_DEPTH, 5) and
//     keeps a file when getPromptFileType says instructions: a name ending in
//     `.instructions.md`, or `copilot-instructions.md`. Copilot's documented glob
//     is `.github/instructions/**/*.instructions.md`. The walk here has no depth
//     cap: the CLI glob has none, and a deeper file is still committed text.
//   - `.cursor/rules`: "Project rules must use the .mdc extension", and the docs
//     show rules organised in folders (`frontend/components.mdc`).
//   - `.devin/rules` and `.windsurf/rules`: Devin CLI "Rules are discovered
//     recursively under .devin/rules/ and .windsurf/rules/" (stable changelog).
//
// Devin also reads these directories from any subdirectory of the workspace, and
// its workflows the same way. That is the nested-location question cfgaudit
// answered root-only for these folders until #975; nestedAgentsFiles now reads
// them, and AGENTS.md and CLAUDE.md, below the root as well. Nothing documents recursion
// inside .devin/workflows, which therefore stays a single-level glob.
//
// Project scope only: the user-level equivalents are other paths
// (~/.copilot/instructions, ~/.devin/rules) that cfgaudit does not read today.
var filteredInstructionDirs = []filteredInstructionDir{
	{filepath.Join(".github", "instructions"), func(name string) bool {
		return strings.HasSuffix(name, ".instructions.md") || name == "copilot-instructions.md"
	}},
	// Copilot custom agents (#439, #747). Measured on Copilot CLI 1.0.95, an
	// agent in .github/agents/team/deep/ was found and ran like one directly in
	// .github/agents; 1.0.97's changelog says nested agent files are discovered.
	{filepath.Join(".github", "agents"), isMarkdown},
	{filepath.Join(".cursor", "rules"), func(name string) bool { return strings.HasSuffix(name, ".mdc") }},
	{filepath.Join(".devin", "rules"), isMarkdown},
	{filepath.Join(".windsurf", "rules"), isMarkdown},
	// OpenCode reads agents, commands and skills from .opencode/ (#642), each
	// under a singular and a plural directory name. Measured with opencode
	// 1.18.18: `debug config` resolved .opencode/agent/a1.md and
	// .opencode/agents/sub/a2.md as agents (the body becomes the prompt) and
	// .opencode/command/c1.md and .opencode/commands/sub/c2.md as commands;
	// `debug skill` listed .opencode/skill/s1/SKILL.md and
	// .opencode/skills/s2/deep/SKILL.md, and not a plain .opencode/skills/x.md.
	// Modes are single-level and sit in agentInstructionGlobs.
	{filepath.Join(".opencode", "agent"), isMarkdown},
	{filepath.Join(".opencode", "agents"), isMarkdown},
	{filepath.Join(".opencode", "command"), isMarkdown},
	{filepath.Join(".opencode", "commands"), isMarkdown},
	// Cursor's Codex-compatibility skills (#644): "For compatibility, Cursor
	// also loads skills from Claude and Codex directories: .claude/skills/,
	// .codex/skills/", walked recursively like .cursor/skills.
	{filepath.Join(".codex", "skills"), isSkillFile},
	// Continue (#645): loadMarkdownRules reads every .md under .continue/rules
	// and .continue/prompts (recursive walkDir), and loadMarkdownSkills every
	// SKILL.md under .continue/skills.
	{filepath.Join(".continue", "rules"), isMarkdown},
	{filepath.Join(".continue", "prompts"), isMarkdown},
	{filepath.Join(".continue", "skills"), isSkillFile},
	// pi project skills: "Directories containing SKILL.md are discovered
	// recursively" (docs/skills.md, v1.5.0, #1055).
	{filepath.Join(".pi", "skills"), isSkillFile},
	{filepath.Join(".opencode", "skill"), isSkillFile},
	{filepath.Join(".opencode", "skills"), isSkillFile},
}

func isMarkdown(name string) bool  { return strings.EqualFold(filepath.Ext(name), ".md") }
func isSkillFile(name string) bool { return name == "SKILL.md" }

// filteredInstructionFiles walks each of filteredInstructionDirs under base and
// returns the files its filter accepts, sorted. A missing directory yields
// nothing.
func filteredInstructionFiles(base string) ([]string, error) {
	var out []string
	for _, fd := range filteredInstructionDirs {
		root := filepath.Join(base, fd.dir)
		err := scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if scanroot.IsAbsent(err) {
					return nil
				}
				return err
			}
			if !d.IsDir() && fd.match(d.Name()) {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// kimiSkillFiles returns the skills Kimi Code reads from a project beyond what
// the shared skills walk already covers (#644). From
// packages/agent-core-v2/src/features/skill/catalog in MoonshotAI/kimi-code:
// skillRoots.ts lists PROJECT_BRAND_DIRS = ['.kimi-code/skills'] beside the
// generic .agents/skills, and fileSkillDiscovery.ts walks a root for <dir>/SKILL.md
// down to MAX_SKILL_SCAN_DEPTH (8) and, at the top level of the root only, also
// registers a plain <name>.md as a skill unless a <name>/ directory there holds a
// SKILL.md. So this returns every SKILL.md under .kimi-code/skills, plus the
// top-level plain Markdown skills of both roots. .agents/skills SKILL.md files
// are already read through projectSkillsDirs.
func kimiSkillFiles(base string) []string {
	var out []string
	brand := filepath.Join(base, ".kimi-code", "skills")
	_ = scanroot.WalkDir(brand, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return fs.SkipDir
			}
			return nil
		}
		if d.Name() == "SKILL.md" {
			out = append(out, path)
		}
		return nil
	})
	for _, root := range []string{brand, filepath.Join(base, ".agents", "skills")} {
		entries, err := scanroot.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || name == "SKILL.md" || !strings.HasSuffix(name, ".md") {
				continue
			}
			if info, err := scanroot.Stat(filepath.Join(root, strings.TrimSuffix(name, ".md"), "SKILL.md")); err == nil && !info.IsDir() {
				continue
			}
			out = append(out, filepath.Join(root, name))
		}
	}
	sort.Strings(out)
	return out
}

// kimiCLISkillRoots are the project skill roots of Kimi CLI 1.50.0
// (skill/__init__.py): the first existing of .kimi/skills, .claude/skills and
// .codex/skills, and always .agents/skills. All of them are read here, since a
// repository can add or remove a folder to change which one Kimi CLI picks.
var kimiCLISkillRoots = []string{
	filepath.Join(".kimi", "skills"),
	filepath.Join(".claude", "skills"),
	filepath.Join(".codex", "skills"),
	filepath.Join(".agents", "skills"),
}

// kimiCLISkillFiles returns the skills Kimi CLI reads from a project beyond
// the ones the shared skill walks find (#1012). In each root, pass 1 reads
// <name>/SKILL.md and pass 2 every other file whose name ends in .md in any
// case (entry.name.lower().endswith(".md")), except a top-level SKILL.md in
// any case. A flat file named after a <name>/SKILL.md folder is left out:
// Kimi CLI keeps the folder's skill when both claim a name.
func kimiCLISkillFiles(base string) []string {
	var out []string
	for i, rel := range kimiCLISkillRoots {
		root := filepath.Join(base, rel)
		entries, err := scanroot.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() {
				// Only .kimi/skills is Kimi CLI's own; the shared roots'
				// <name>/SKILL.md are read by the skills walk already.
				if i == 0 {
					if info, err := scanroot.Stat(filepath.Join(root, name, "SKILL.md")); err == nil && info.Mode().IsRegular() {
						out = append(out, filepath.Join(root, name, "SKILL.md"))
					}
				}
				continue
			}
			lower := strings.ToLower(name)
			if !strings.HasSuffix(lower, ".md") || lower == "skill.md" {
				continue
			}
			if info, err := scanroot.Stat(filepath.Join(root, name[:len(name)-3], "SKILL.md")); err == nil && info.Mode().IsRegular() {
				continue
			}
			out = append(out, filepath.Join(root, name))
		}
	}
	sort.Strings(out)
	return out
}

// devinAgentFileNames are the names Devin CLI accepts for a directory-layout
// subagent, in precedence order: "agents/<name>/AGENT.md ... AGENTS.md, agent.md,
// and agents.md are also accepted as the file name (if multiple are present,
// AGENT.md takes precedence, then AGENTS.md, agent.md, agents.md)".
var devinAgentFileNames = []string{"AGENT.md", "AGENTS.md", "agent.md", "agents.md"}

// devinAgentDirFiles returns the definition file of each directory-layout Devin
// CLI subagent under .devin/agents (#644), the one Devin loads when several are
// present. Custom subagents are marked experimental in Devin's docs; the body is
// the subagent's system prompt either way. .agents/agents, which Devin also
// reads, is already walked for Kimi.
func devinAgentDirFiles(base string) []string {
	root := filepath.Join(base, ".devin", "agents")
	entries, err := scanroot.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		for _, name := range devinAgentFileNames {
			p := filepath.Join(root, e.Name(), name)
			if info, err := scanroot.Stat(p); err == nil && !info.IsDir() {
				out = append(out, p)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// agentRulesFiles returns every *.md file under each of <base>/<dir>, discovered
// recursively. A missing rules directory yields no files and no error; results
// are sorted for deterministic ordering.
// projectSkillsDirs and userSkillsDirs are the skills directories walked
// recursively by agentSkillsFiles, on top of the one-deep <agent>/skills globs in
// agentInstructionGlobs.
//
//   - `.agents/skills/` is a cross-agent convention: it is read from the scanned
//     project (not just the vendor's own repo) by OpenHands, OpenAI Codex,
//     charmbracelet/crush, block/goose, and Moonshot's Kimi Code — each loading a
//     committed SKILL.md there as trusted skill context, verified against those
//     five codebases (#394).
//   - `.github/skills/` is GitHub Copilot's project-skills directory (#438).
//     GitHub documents `.github/skills`, `.claude/skills` and `.agents/skills` as
//     the three interchangeable project locations, and the customization spec
//     checked into the microsoft/vscode tree
//     (src/vs/sessions/copilot-customizations-spec.md, compiled from
//     github/copilot-agent-runtime) lists all three under one loader
//     (`loader.ts` collectProjectDirs). A skill committed there is read by Copilot
//     CLI, the cloud agent, the Copilot app, VS Code agent mode, and — GA since
//     2026-07-29 — Copilot code review, which reviews pull requests.
//
// `.github/skills` is project-only: Copilot's personal-skills locations are
// `~/.copilot/skills` and `~/.agents/skills`, not `~/.github/skills`, so it is
// deliberately absent from userSkillsDirs rather than mirrored there.
var (
	projectSkillsDirs = []string{
		filepath.Join(".agents", "skills"),
		filepath.Join(".github", "skills"),
	}
	userSkillsDirs = []string{
		filepath.Join(".agents", "skills"),
		// Cursor's user-level skills, "~/.cursor/skills/ | User-level (global)".
		filepath.Join(".cursor", "skills"),
	}

	// cursorSkillsDirs is Cursor's project skills root (#617). Its docs:
	// ".cursor/skills/ | Project-level", and "Cursor walks the skills root
	// recursively and picks up any SKILL.md it finds". Kept apart from
	// projectSkillsDirs so the same-name collision check (CFG102), measured for
	// Claude Code, is not asserted for Cursor.
	cursorSkillsDirs = []string{
		filepath.Join(".cursor", "skills"),
	}

	// gooseSkillsDirs is the skills root only goose reads (#1414); it reads
	// .agents/skills and .claude/skills as well, which are walked already.
	gooseSkillsDirs = []string{
		filepath.Join(".goose", "skills"),
	}

	// devinKiroSkillsDirs is the Kiro skills root Devin CLI imports (#1819).
	// Devin v3000.13.4 discovers .kiro/skills/<name>/SKILL.md "in a project and
	// in ~/.kiro/skills/" (changelog, 2026-11-16), with read_config_from.kiro on
	// by default. cfgaudit does not scan Kiro as an agent of its own, so this
	// folder is read solely because Devin imports it: the project walk is gated
	// on the project .devin config's read_config_from.kiro, and findings are
	// attributed to Devin. Kept apart from projectSkillsDirs so the Claude Code
	// same-name collision check (CFG102) is not asserted for it.
	devinKiroSkillsDirs = []string{
		filepath.Join(".kiro", "skills"),
	}
)

// clineRulesExts are the extensions Cline's rule loader reads as rule text
// (MARKDOWN_EXTENSIONS in sdk/packages/core/.../user-instruction-config-loader.ts).
var clineRulesExts = map[string]bool{".md": true, ".markdown": true, ".txt": true}

// clineRulesFiles returns Cline's workspace rule files (#617). Cline reads
// .clinerules as a single file or, when it is a directory, every file under it
// recursively, and also .cline/rules (resolveWorkspaceRulesConfigPaths: "the
// legacy <workspace>/.clinerules layout and the current <workspace>/.cline/rules
// layout"). Inside .clinerules, workflows/ and skills/ are not rules to Cline
// but are instruction text all the same (a workflow's body is the prompt it
// sends, a skill is a SKILL.md), so they are read too; hooks/ holds executables
// and is skipped. A .clinerules file is also Zed's rules file.
func clineRulesFiles(base string) ([]string, error) {
	var out []string
	single := filepath.Join(base, ".clinerules")
	if info, err := scanroot.Stat(single); err == nil && !info.IsDir() {
		out = append(out, single)
	}
	for _, root := range []string{single, filepath.Join(base, ".cline", "rules")} {
		info, err := scanroot.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		err = scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != root && d.Name() == "hooks" && filepath.Dir(path) == single {
					return fs.SkipDir
				}
				return nil
			}
			if clineRulesExts[strings.ToLower(filepath.Ext(path))] {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// agentSkillsFiles returns every SKILL.md under each of <base>/<dir>, discovered
// recursively. A skill is instruction text, so the content rules apply to it
// exactly as they do to .claude/skills/*/SKILL.md.
//
// Recursive walk (not filepath.Glob) because the agents discover subdirectories,
// like .claude/rules (#325). For .github/skills the documented layout is one deep
// (.github/skills/<name>/SKILL.md) and the spec also allows a flat
// .github/skills/SKILL.md; the walk is a superset of both, and costs no false
// positives because only files named SKILL.md are collected. That exact-name
// filter is also why .claude/skills is treated this way — OpenHands additionally
// loads plain *.md under its skills dir, but scanning a skill's bundled helper
// markdown as instruction content would be a false positive, so that superset is
// deliberately left out.
//
// skillsRootsSkipHidden are the skills roots whose loader does not read a skill
// under a dot-prefixed directory below the root. Scanning one anyway would report
// instruction content no agent loads, so those directories are skipped.
//
// goose v1.64.0 is the measured case: crates/oi-kit-agent/src/skills/discovery.rs
// gained is_hidden_below_root, which skips every dot-prefixed component below a
// root and drops a resolved SKILL.md whose parent lands in one, so
// .goose/skills/.disabled/foo/SKILL.md is not loaded. Dot-prefixing a skill
// directory is therefore a real way to disable a goose skill (#1963).
//
// The root itself is exempt: goose strips the root prefix before looking for
// hidden components, so the dot-prefixed .goose above the root does not count.
// Other roots are left unfiltered because their loaders were not measured, and
// Go's WalkDir does not follow symlinks, so the symlink half of goose's change
// creates no divergence here.
var skillsRootsSkipHidden = map[string]bool{
	filepath.Join(".goose", "skills"): true,
}

// hiddenBelowRoot reports whether path sits under a dot-prefixed directory of
// root, comparing the components below the root only, so the dot-prefixed root
// itself is not its own hidden child. WalkDir builds every path from root, so
// trimming the prefix is exact.
func hiddenBelowRoot(root, path string) bool {
	rel := strings.TrimPrefix(strings.TrimPrefix(path, root), string(filepath.Separator))
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}

// A missing directory yields no files and no error; results are deduplicated
// (a path reachable through two configured dirs is reported once) and sorted for
// deterministic ordering.
func agentSkillsFiles(base string, dirs []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	for _, rel := range dirs {
		root := filepath.Join(base, rel)
		skipHidden := skillsRootsSkipHidden[rel]
		err := scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if scanroot.IsAbsent(err) {
					return nil
				}
				return err
			}
			if skipHidden && d.IsDir() && hiddenBelowRoot(root, path) {
				return fs.SkipDir
			}
			if !d.IsDir() && strings.EqualFold(filepath.Base(path), "SKILL.md") && !seen[path] {
				seen[path] = true
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// kimiAgentFiles returns every *.md under <base>/.kimi-code/agents and
// <base>/.agents/agents, discovered recursively. Kimi Code loads project agent
// definitions from both directories (resolved from the nearest .git ancestor of
// the working directory), scanning subdirectories, so — like agentRulesFiles —
// this needs a full walk rather than a single-level glob. A committed file there
// is trusted instruction context with no trust gate, and its frontmatter can carry
// override: true (CFG092). A missing directory yields no files and no error;
// results are sorted for deterministic ordering.
func kimiAgentFiles(base string) ([]string, error) {
	var out []string
	for _, rel := range []string{
		filepath.Join(".kimi-code", "agents"),
		filepath.Join(".agents", "agents"),
	} {
		root := filepath.Join(base, rel)
		err := scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if scanroot.IsAbsent(err) {
					return nil
				}
				return err
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".md") {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func agentRulesFiles(base string, dirs []string) ([]string, error) {
	var out []string
	for _, dir := range dirs {
		root := filepath.Join(base, dir)
		err := scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// A missing rules directory is the common case — not an error.
				if scanroot.IsAbsent(err) {
					return nil
				}
				return err
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".md") {
				out = append(out, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// loadClaudeMD reads a CLAUDE.md file. A missing file yields ("", nil); the raw
// text is returned otherwise. CLAUDE.md is free-form Markdown, so unlike
// settings.json there is no parse step that can fail.
func loadClaudeMD(path string) (string, error) {
	data, err := scanroot.ReadFile(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return "", nil
		}
		return "", err
	}
	return decodeInstructionText(string(data)), nil
}

// parseSettingsOptional parses a settings.json, returning (nil, nil) when the
// file does not exist so callers can treat absence as "no target".
func parseSettingsOptional(path string) (*parser.Settings, error) {
	s, err := parser.ParseSettings(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return s, nil
}

// loadProjectMCP parses dir/.mcp.json. A missing file yields (nil, "", nil); a
// malformed file is reported as an error so the user learns their .mcp.json is
// not being scanned rather than silently trusting it.
func loadProjectMCP(dir string) (map[string]parser.MCPServer, string, error) {
	path := filepath.Join(dir, ".mcp.json")
	// An empty .mcp.json declares no servers: Claude Code 2.1.299 stopped reporting
	// it as invalid, and `claude mcp list` shows no error (#746). Claude Code also
	// accepts a leading BOM there (#1092), so a BOM alone is empty too.
	if data, err := scanroot.ReadFile(path); err == nil && len(bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))) == 0 {
		return nil, "", nil
	}
	cfg, err := parser.ParseProjectMCPConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, "", nil
		}
		skipUnreadable(path, err)
		return nil, "", nil
	}
	if len(cfg.MCPServers) == 0 {
		return nil, "", nil
	}
	return cfg.MCPServers, path, nil
}

// agentHookTargets discovers Cursor's .cursor/hooks.json and Copilot's hooks:
// the .github/hooks/*.json files plus the inline `hooks` table in
// .github/copilot/settings.json, which the CLI's own help describes as "the same
// schema as .github/hooks/*.json" acting "as repo-level hooks". A malformed file
// is an error, like the other config loaders.
//
// Copilot's disableAllHooks is global rather than per-file — "whether to disable
// all hooks (repo-level and user-level)" — so a repository settings file setting
// it true suppresses every Copilot hook target here, the inline table and the
// .github/hooks files alike. Reporting past it is the false positive #433 found
// in Continue's equivalent. Cursor's hooks are unaffected: different agent,
// different switch.
func agentHookTargets(dir string) ([]*rules.Target, error) {
	var targets []*rules.Target
	add := func(path, kind string) error {
		h, err := parser.ParseAgentHooks(path)
		if err != nil {
			if scanroot.IsAbsent(err) {
				return nil
			}
			skipUnreadable(path, err)
			return nil
		}
		if len(h.Hooks) == 0 {
			return nil
		}
		targets = append(targets, &rules.Target{
			Scope:          finding.ScopeProject,
			AgentHooks:     h,
			AgentHooksFile: path,
			AgentHooksKind: kind,
		})
		return nil
	}
	if err := add(filepath.Join(dir, ".cursor", "hooks.json"), "Cursor"); err != nil {
		return nil, err
	}
	// Devin Desktop (Windsurf renamed) workspace hooks, the same event → handlers
	// shape with command / powershell per handler (#613). Its docs: workspace
	// hooks live in ".devin/hooks.json in your workspace root (the legacy
	// .windsurf/hooks.json is used only when .devin/hooks.json is absent or
	// defines no hooks)". They do not load in Restricted Mode, and none of the
	// twelve events fires on opening the folder, so CFG086 has nothing to report;
	// the commands go to the command-content rules.
	// A .devin/hooks.json that does not parse defines no hooks, so the fallback
	// applies; add still reports the broken file (CFG109).
	devinDesktopHooks := filepath.Join(dir, ".devin", "hooks.json")
	h, herr := parser.ParseAgentHooks(devinDesktopHooks)
	if herr != nil && !scanroot.IsAbsent(herr) {
		if err := add(devinDesktopHooks, "Devin Desktop"); err != nil {
			return nil, err
		}
	}
	devinHooksFile := devinDesktopHooks
	if herr != nil || len(h.Hooks) == 0 {
		devinHooksFile = filepath.Join(dir, ".windsurf", "hooks.json")
	}
	if err := add(devinHooksFile, "Devin Desktop"); err != nil {
		return nil, err
	}
	// The repository settings file decides whether any Copilot hook runs at all,
	// and contributes an inline table of its own. The CLI's own settings map is
	// {repo: ".github/copilot/settings.json", local: ".github/copilot/settings.local.json"},
	// and the local twin is gitignored by design, so a committed one gets the
	// project-local scope cfgaudit already uses for the Claude and Continue twins
	// (#534). disableAllHooks is global, so either file switching hooks off drops
	// the inline tables of both.
	copilotSettingsFiles := []struct {
		rel   string
		scope finding.Scope
	}{
		{filepath.Join(".github", "copilot", "settings.json"), finding.ScopeProject},
		{filepath.Join(".github", "copilot", "settings.local.json"), finding.ScopeProjectLocal},
	}
	var copilotHookTargets []*rules.Target
	for _, cs := range copilotSettingsFiles {
		path := filepath.Join(dir, cs.rel)
		cfg, err := loadCopilotSettingsOptional(path)
		if err != nil {
			return nil, err
		}
		if cfg.HooksDisabled() {
			return targets, nil
		}
		if inline := cfg.InlineHooks(); inline != nil {
			copilotHookTargets = append(copilotHookTargets, &rules.Target{
				Scope:          cs.scope,
				AgentHooks:     inline,
				AgentHooksFile: path,
				AgentHooksKind: "Copilot",
			})
		}
	}
	targets = append(targets, copilotHookTargets...)

	// Copilot reads every *.json in .github/hooks, not one fixed filename.
	matches, err := scanroot.Glob(filepath.Join(dir, ".github", "hooks", "*.json"))
	if err != nil {
		return nil, fmt.Errorf("glob copilot hooks: %w", err)
	}
	sort.Strings(matches)
	for _, m := range matches {
		if err := add(m, "Copilot"); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// loadDevinConfigOptional parses .devin/config.json, returning (nil, nil) when it
// does not exist. A malformed file is an error, so a Devin config that is
// silently not being scanned is reported rather than treated as empty.
func loadDevinConfigOptional(path string) (*parser.DevinConfig, error) {
	c, err := parser.ParseDevinConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return c, nil
}

// devinReadsKiroSkills reports whether Devin's import of project Kiro skills is
// left on for dir (#1819). It is on unless the project .devin/config.json, or
// its gitignored .devin/config.local.json which overrides it, sets
// read_config_from.kiro to false. A missing or malformed config leaves it on,
// matching the scan's bias toward reporting a surface rather than hiding one.
//
// The config is parsed directly, not through loadDevinConfigOptional: a
// malformed one is reported as unreadable by the main Devin pass, so going
// through that helper here would list it a second time.
func devinReadsKiroSkills(dir string) bool {
	reads := true
	for _, name := range []string{"config.json", "config.local.json"} {
		cfg, err := parser.ParseDevinConfig(filepath.Join(dir, ".devin", name))
		if err != nil || cfg == nil || cfg.ReadConfigFrom == nil {
			continue
		}
		if _, ok := cfg.ReadConfigFrom["kiro"]; ok {
			reads = cfg.ReadsKiroSkills()
		}
	}
	return reads
}

// loadCursorPermissionsOptional parses .cursor/permissions.json, returning
// (nil, nil) when it does not exist. A malformed file is an error, so a
// permissions file that is silently not being scanned is reported rather than
// treated as empty.
func loadCursorPermissionsOptional(path string) (*parser.CursorPermissions, error) {
	p, err := parser.ParseCursorPermissions(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return p, nil
}

// loadZedDebugOptional parses .zed/debug.json, returning (nil, nil) when it does
// not exist. A malformed file is reported as CFG109 via skipUnreadable, so a
// debug file that is silently not being scanned is reported rather than
// treated as empty.
func loadZedDebugOptional(path string) (*parser.ZedDebug, error) {
	z, err := parser.ParseZedDebug(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return z, nil
}

// loadZedTasksOptional parses .zed/tasks.json, returning (nil, nil) when it does
// not exist. A malformed file is an error, so a task file that is silently not
// being scanned is reported rather than treated as empty.
func loadZedTasksOptional(path string) (*parser.ZedTasks, error) {
	z, err := parser.ParseZedTasks(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return z, nil
}

// loadContinueHooksOptional parses a Continue settings file, returning
// (nil, nil) when it does not exist. A malformed file is an error, so a settings
// file that is silently not being scanned is reported rather than treated as
// empty.
func loadContinueHooksOptional(path string) (*parser.ContinueHooks, error) {
	h, err := parser.ParseContinueHooks(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return h, nil
}

// loadCodexHooksOptional parses .codex/hooks.json, returning (nil, nil) when it
// does not exist. A malformed file is an error, so a hooks file that is silently
// not being scanned is reported rather than treated as empty.
func loadCodexHooksOptional(path string) (*parser.CodexHooks, error) {
	h, err := parser.ParseCodexHooksJSON(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return h, nil
}

// loadCursorSandboxOptional parses .cursor/sandbox.json, returning (nil, nil)
// when it does not exist. A malformed file is an error, so a sandbox profile that
// is silently not being scanned is reported rather than treated as empty.
func loadCursorSandboxOptional(path string) (*parser.CursorSandbox, error) {
	s, err := parser.ParseCursorSandbox(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return s, nil
}

// loadCopilotSettingsOptional parses .github/copilot/settings.json, returning
// (nil, nil) when it does not exist. A malformed file is an error, so a settings
// file that is silently not being scanned is reported rather than treated as
// empty.
func loadCopilotSettingsOptional(path string) (*parser.CopilotSettings, error) {
	c, err := parser.ParseCopilotSettings(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return c, nil
}

// loadOpenCodeConfigOptional parses opencode.json, returning (nil, nil) when the
// file does not exist. A malformed file is an error, so a config that is
// silently not being scanned is reported rather than mistaken for empty.
// openCodeConfigFiles are the project config files OpenCode reads when started
// at the repository root, lowest precedence first. From
// packages/opencode/src/config: ConfigPaths.files() walks up from the working
// directory for opencode.jsonc and opencode.json and reverses the list, so at
// the root opencode.jsonc is merged after opencode.json; then every .opencode
// directory on the way contributes opencode.json and then opencode.jsonc. Each
// file is deep-merged over the result so far.
//
// Measured with opencode 1.18.34 `debug config` on a scratch repository holding
// all four plus sub/opencode.json: every root file contributed its servers, a
// server named in both root files took the .jsonc command, `shell` came from
// .opencode/opencode.json, a later `{"enabled": false}` switched off a server an
// earlier file declared, and sub/opencode.json did not load. A file in a
// subdirectory only applies when OpenCode is started there, so it is not read.
var openCodeConfigFiles = []string{
	"opencode.json",
	"opencode.jsonc",
	filepath.Join(".opencode", "opencode.json"),
	filepath.Join(".opencode", "opencode.jsonc"),
}

// openCodeTargets builds one target per OpenCode project config file present.
//
// Two consequences of the deep merge are applied, so a file is not reported for
// a value a later file overrides: a server a later file switches off with
// `enabled: false` (or the v2 `disabled: true`) is dropped from the earlier
// files' servers, and `shell`, a single value, is kept only on the last file
// that sets it. Other blocks are judged per file.
func openCodeTargets(dir string) ([]*rules.Target, error) {
	targets := openCodeFileTargets(dir, openCodeConfigFiles)

	agents, err := openCodeAgentPermissionTargets(dir)
	if err != nil {
		return nil, err
	}
	targets = append(targets, agents...)

	code, err := openCodeCodeTargets(dir)
	if err != nil {
		return nil, err
	}
	targets = append(targets, code...)
	return append(targets, copilotExtensionTargets(dir)...), nil
}

// openCodeFileTargets builds one target per present file of rels, an OpenCode
// format config list in merge order, lowest precedence first. A file that does
// not parse is reported by CFG109 through loadOpenCodeConfigOptional, which
// never returns an error.
func openCodeFileTargets(dir string, rels []string) []*rules.Target {
	type loaded struct {
		path string
		cfg  *parser.OpenCodeConfig
	}
	var files []loaded
	for _, rel := range rels {
		path := filepath.Join(dir, rel)
		cfg, _ := loadOpenCodeConfigOptional(path)
		if cfg != nil {
			files = append(files, loaded{path, cfg})
		}
	}

	var targets []*rules.Target
	for i, f := range files {
		cfg := f.cfg
		servers := cfg.MCPServerMap()
		shellOverridden := false
		for _, later := range files[i+1:] {
			for name, m := range later.cfg.MCP {
				if m.Disabled() {
					delete(servers, name)
				}
			}
			if strings.TrimSpace(later.cfg.Shell) != "" {
				shellOverridden = true
			}
		}
		if shellOverridden && cfg.Shell != "" {
			c := *cfg
			c.Shell = ""
			cfg = &c
		}
		tgt := &rules.Target{
			Scope:        finding.ScopeProject,
			OpenCode:     cfg,
			OpenCodeFile: f.path,
		}
		if len(servers) > 0 {
			tgt.ProjectMCP = servers
			tgt.ProjectMCPFile = f.path
		}
		targets = append(targets, tgt)
	}
	return targets
}

// openCodeAgentDirs are where OpenCode reads agent definitions: agents recursively
// and modes one level deep (see filteredInstructionDirs).
var openCodeAgentDirs = []struct {
	dir       string
	recursive bool
}{
	{filepath.Join(".opencode", "agent"), true},
	{filepath.Join(".opencode", "agents"), true},
	{filepath.Join(".opencode", "mode"), false},
	{filepath.Join(".opencode", "modes"), false},
}

// openCodeAgentPermissionTargets gives each OpenCode agent or mode file whose
// frontmatter sets `permission` a target of its own, so CFG105 judges it as it
// judges agent.<name>.permission in opencode.json (#642), and under that name,
// so the finding says which agent it applies to. The name is the file's path
// below the agent directory without .md, as OpenCode names it (sub/a2).
//
// Measured with opencode 1.18.18 `debug agent`: an agent whose frontmatter sets
// `read: allow` resolves reading .env to allow, while a control agent beside it
// keeps the default ask, because the agent's rules are appended after the
// defaults and the last match wins.
func openCodeAgentPermissionTargets(dir string) ([]*rules.Target, error) {
	var targets []*rules.Target
	for _, ad := range openCodeAgentDirs {
		files, err := markdownFiles(filepath.Join(dir, ad.dir), ad.recursive)
		if err != nil {
			return nil, err
		}
		for _, path := range files {
			data, err := scanroot.ReadFile(path)
			if err != nil {
				// A dangling link reads as absent (#1363, #1572); scanroot
				// records an unreadable file for CFG109.
				continue
			}
			perm, native := parser.OpenCodeAgentPermission(string(data))
			if perm == nil {
				continue
			}
			agent := parser.OpenCodeAgent{Permission: perm}
			if native {
				agent = parser.OpenCodeAgent{Permissions: perm}
			}
			name, err := filepath.Rel(filepath.Join(dir, ad.dir), path)
			if err != nil {
				return nil, err
			}
			name = strings.TrimSuffix(filepath.ToSlash(name), filepath.Ext(name))
			targets = append(targets, &rules.Target{
				Scope:        finding.ScopeProject,
				OpenCode:     &parser.OpenCodeConfig{Agent: map[string]parser.OpenCodeAgent{name: agent}, V2: native},
				OpenCodeFile: path,
			})
		}
	}
	return targets, nil
}

// markdownFiles lists the *.md files in root, recursively or one level deep. A
// missing directory yields nothing.
func markdownFiles(root string, recursive bool) ([]string, error) {
	var out []string
	err := scanroot.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if scanroot.IsAbsent(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if path != root && !recursive {
				return fs.SkipDir
			}
			return nil
		}
		if isMarkdown(d.Name()) {
			out = append(out, path)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// openCodeCodeDirs are the .opencode directories whose JavaScript and TypeScript
// files OpenCode imports and runs (#642). Measured with opencode 1.18.18 and a
// scratch HOME: every {plugin,plugins}/*.{ts,js} wrote its marker during a bare
// `opencode debug config`, every {tool,tools}/*.{ts,js} during `opencode debug
// agent`, with no prompt either time, and the same plugin under notopencode/
// wrote none. OpenCode has no workspace trust step, so nothing stands between
// opening the repository and running these files. One level deep, as upstream
// globs them.
var openCodeCodeDirs = []struct{ dir, kind string }{
	{filepath.Join(".opencode", "plugin"), "plugin"},
	{filepath.Join(".opencode", "plugins"), "plugin"},
	{filepath.Join(".opencode", "tool"), "tool"},
	{filepath.Join(".opencode", "tools"), "tool"},
}

// agentCodeFile describes a committed code file an agent runs. The hash is what
// the lock compares; an unreadable file keeps its finding, with no hash.
func agentCodeFile(path, kind string) *rules.AgentCodeFile {
	c := &rules.AgentCodeFile{Path: path, Kind: kind}
	if data, err := scanroot.ReadFile(path); err == nil {
		sum := sha256.Sum256(data)
		c.SHA256 = hex.EncodeToString(sum[:])
	}
	return c
}

// openCodeCodeTargets gives CFG114 one target per committed OpenCode plugin or
// tool file, and per OpenCode 2 plugin directory (#748).
func openCodeCodeTargets(dir string) ([]*rules.Target, error) {
	var targets []*rules.Target
	for _, cd := range openCodeCodeDirs {
		for _, ext := range []string{"*.ts", "*.js"} {
			matches, err := scanroot.Glob(filepath.Join(dir, cd.dir, ext))
			if err != nil {
				return nil, err
			}
			for _, m := range matches {
				if info, err := scanroot.Stat(m); err != nil || info.IsDir() {
					continue
				}
				targets = append(targets, &rules.Target{
					Scope:     finding.ScopeProject,
					AgentCode: agentCodeFile(m, cd.kind),
				})
			}
		}
	}
	return append(targets, openCodePluginDirTargets(dir)...), nil
}

// copilotExtensionTargets gives CFG114 one target per Copilot CLI project
// extension (#648). GitHub's docs: "Each extension lives in its own subdirectory,
// and that subdirectory must contain an entry file named extension.mjs,
// extension.cjs, or extension.js ... the CLI runs the entry file directly with
// Node.js", and the project location is ".github/extensions/NAME/". The 1.0.95
// bundle loads project extensions only when the experimental EXTENSIONS feature
// is on and the folder is trusted (or GITHUB_COPILOT_PROMPT_MODE_EXTENSIONS is
// set for -p).
func copilotExtensionTargets(dir string) []*rules.Target {
	var targets []*rules.Target
	entries, err := scanroot.ReadDir(filepath.Join(dir, ".github", "extensions"))
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		for _, name := range []string{"extension.mjs", "extension.cjs", "extension.js"} {
			p := filepath.Join(dir, ".github", "extensions", e.Name(), name)
			if info, err := scanroot.Stat(p); err == nil && !info.IsDir() {
				targets = append(targets, &rules.Target{
					Scope:     finding.ScopeProject,
					AgentCode: agentCodeFile(p, "copilot-extension"),
				})
				break
			}
		}
	}
	return targets
}

func loadOpenCodeConfigOptional(path string) (*parser.OpenCodeConfig, error) {
	c, err := parser.ParseOpenCodeConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return c, nil
}

// loadGrokConfigOptional parses .grok/config.toml, returning (nil, nil) when it
// does not exist. A malformed file is an error, so a config that is silently not
// being scanned is reported rather than treated as empty.
func loadGrokConfigOptional(path string) (*parser.GrokConfig, error) {
	c, err := parser.ParseGrokConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return c, nil
}

// loadGrokHooksOptional parses a .grok/hooks/*.json file, returning (nil, nil)
// when it does not exist. A malformed file is an error.
func loadGrokHooksOptional(path string) (*parser.GrokHooks, error) {
	h, err := parser.ParseGrokHooks(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return h, nil
}

// loadZedSettingsOptional parses .zed/settings.json, or (nil, nil) when the file
// does not exist. A malformed file is reported as CFG109 via skipUnreadable, so
// a Zed config that is silently not being scanned is reported rather than
// mistaken for empty.
func loadZedSettingsOptional(path string) (*parser.ZedSettings, error) {
	z, err := parser.ParseZedSettings(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return z, nil
}

// loadMCPConfigOptional parses an MCP config file, returning (nil, nil) when it
// does not exist so callers can treat absence as "no servers". A malformed file
// is an error.
func loadMCPConfigOptional(path string) (map[string]parser.MCPServer, error) {
	cfg, err := parser.ParseMCPConfig(path)
	if err != nil {
		if scanroot.IsAbsent(err) {
			return nil, nil
		}
		skipUnreadable(path, err)
		return nil, nil
	}
	return cfg.MCPServers, nil
}

// agentMCPFiles lists other agents' MCP config files relative to the project
// root; userAgentMCPFiles lists user-global ones (relative to $HOME) discovered
// only with --user. All share the { "mcpServers": … } shape (VS Code's "servers"
// variant is folded in by ParseMCPConfig).
var (
	agentMCPFiles = []string{
		filepath.Join(".cursor", "mcp.json"),    // Cursor (project)
		filepath.Join(".vscode", "mcp.json"),    // VS Code / Copilot
		filepath.Join(".github", "mcp.json"),    // Copilot CLI workspace MCP, auto-loaded since 1.0.61 (#747)
		"cline_mcp_settings.json",               // Cline
		filepath.Join(".roo", "mcp.json"),       // Roo Code project MCP, loaded automatically and taking precedence over the global file (#989)
		filepath.Join(".kimi-code", "mcp.json"), // Kimi Code project MCP — same {mcpServers} shape as .mcp.json; it OVERRIDES the repo-root .mcp.json (Kimi spreads it last) and its stdio entries execute at session start, so it is scanned as its own attributed target rather than merged (which would hide the override)
	}
	userAgentMCPFiles = []string{
		filepath.Join(".cursor", "mcp.json"),                                                    // Cursor (user-global)
		filepath.Join(".codeium", "windsurf", "mcp_config.json"),                                // Windsurf
		filepath.Join(".windsurf", "mcp.json"),                                                  // Windsurf path targeted by SANDWORM_MODE
		filepath.Join(".continue", "config.json"),                                               // Continue path targeted by SANDWORM_MODE
		filepath.Join(".config", "Claude", "claude_desktop_config.json"),                        // Claude Desktop (Linux)
		filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"), // Claude Desktop (macOS)
		filepath.Join("AppData", "Roaming", "Claude", "claude_desktop_config.json"),             // Claude Desktop (Windows)
	}
)

// mcpConfigTargets discovers other agents' MCP config files and returns one
// target per present, non-empty file, carrying only its servers so the MCP
// rules fire (settings-shape and instruction rules stay inert). Findings are
// attributed to the source file via ProjectMCPFile.
func mcpConfigTargets(dir string, includeUser bool) ([]*rules.Target, error) {
	var targets []*rules.Target
	add := func(path string, scope finding.Scope) error {
		servers, err := loadMCPConfigOptional(path)
		if err != nil {
			return err
		}
		if len(servers) == 0 {
			return nil
		}
		targets = append(targets, &rules.Target{
			Scope:          scope,
			ProjectMCP:     servers,
			ProjectMCPFile: path,
		})
		return nil
	}
	for _, rel := range agentMCPFiles {
		if err := add(filepath.Join(dir, rel), finding.ScopeProject); err != nil {
			return nil, err
		}
	}

	for _, p := range junieMCPFiles(dir) {
		if err := add(p, finding.ScopeProject); err != nil {
			return nil, err
		}
	}
	targets = append(targets, junieTargets(dir)...)

	// Zed declares its MCP servers inside the project settings file rather than a
	// dedicated MCP config, so it needs its own loader: a different key
	// (context_servers) and JSONC, which Zed's settings allow.
	// Devin CLI .devin/config.json — "shared team configuration committed to
	// version control" per Devin's docs. Only permissions, mcpServers,
	// read_config_from and hooks are honoured in a project config; we read the
	// mcpServers (so the MCP rules fire) and the hooks (so the command rules do).
	// Cursor .cursor/hooks.json and Copilot .github/hooks/*.json — committable
	// hook files whose entries run shell commands. Routed through commandSites so
	// the command-content rules apply, attributed to the file they came from.
	hookTargets, err := agentHookTargets(dir)
	if err != nil {
		return nil, err
	}
	targets = append(targets, hookTargets...)

	// Continue CLI settings files. These carry a Claude-Code-shaped hooks block
	// and are a different file from the .continue/config.yaml scanned elsewhere.
	// settings.json is the committed one; settings.local.json is described by the
	// loader as project-local and gitignored, so it gets the project-local scope
	// cfgaudit already uses for .claude/settings.local.json.
	//
	// disableAllHooks is a GLOBAL switch, not a per-file one: Continue's loader
	// walks every settings file and sets one `disabled` flag if any of them
	// carries it, after which no hook from any file runs. So the two files are
	// read together and both are dropped when either disables hooks, rather than
	// reporting one file's hooks while a sibling has switched the system off.
	// (cfgaudit cannot see the user-global files, so a flag set there is outside
	// what this can honour.)
	continueSettings := []struct {
		rel   string
		scope finding.Scope
	}{
		{filepath.Join(".continue", "settings.json"), finding.ScopeProject},
		{filepath.Join(".continue", "settings.local.json"), finding.ScopeProjectLocal},
	}
	var continueTargets []*rules.Target
	continueDisabled := false
	for _, cs := range continueSettings {
		path := filepath.Join(dir, cs.rel)
		hooks, err := loadContinueHooksOptional(path)
		if err != nil {
			return nil, err
		}
		if hooks == nil {
			continue
		}
		if hooks.DisableAllHooks {
			continueDisabled = true
		}
		if hooks.Empty() {
			continue
		}
		continueTargets = append(continueTargets, &rules.Target{
			Scope:             cs.scope,
			ContinueHooks:     hooks,
			ContinueHooksFile: path,
		})
	}
	if !continueDisabled {
		targets = append(targets, continueTargets...)
	}

	// Cursor .cursor/permissions.json — the per-repo auto-approval file Cursor's
	// docs tell you to commit. Project scope only: the per-user
	// ~/.cursor/permissions.json is self-intentional, the same reason CFG067
	// stays off user-global hooks.
	cursorPermsPath := filepath.Join(dir, ".cursor", "permissions.json")
	cursorPerms, err := loadCursorPermissionsOptional(cursorPermsPath)
	if err != nil {
		return nil, err
	}
	if !cursorPerms.Empty() {
		targets = append(targets, &rules.Target{
			Scope:                 finding.ScopeProject,
			CursorPermissions:     cursorPerms,
			CursorPermissionsFile: cursorPermsPath,
		})
	}

	// Cursor .cursor/cli.json — the CLI's project permission tokens (#649).
	cursorCLIPath := filepath.Join(dir, ".cursor", "cli.json")
	if cc, err := parser.ParseCursorCLIConfig(cursorCLIPath); err != nil {
		if !scanroot.IsAbsent(err) {
			skipUnreadable(cursorCLIPath, err)
		}
	} else if cc.Permissions != nil {
		targets = append(targets, &rules.Target{
			Scope:         finding.ScopeProject,
			CursorCLI:     cc,
			CursorCLIFile: cursorCLIPath,
		})
	}

	// Cursor .cursor/sandbox.json — the per-repo sandbox profile. Cursor merges it
	// with the user's file field by field (#649): paths and network lists are
	// unioned, a "deny" default and restrictive booleans win, and readBoundary and
	// additionalReadPaths are taken from the repository. Project scope only, for
	// the same reason as permissions.json.
	cursorSandboxPath := filepath.Join(dir, ".cursor", "sandbox.json")
	cursorSandbox, err := loadCursorSandboxOptional(cursorSandboxPath)
	if err != nil {
		return nil, err
	}
	if !cursorSandbox.Empty() {
		targets = append(targets, &rules.Target{
			Scope:             finding.ScopeProject,
			CursorSandbox:     cursorSandbox,
			CursorSandboxFile: cursorSandboxPath,
		})
	}

	// Copilot .github/copilot/settings.json — repository-level plugin settings.
	// enabledPlugins / extraKnownMarketplaces install third-party code, the same
	// surface CFG055 covers for Claude.
	for _, cs := range []struct {
		rel   string
		scope finding.Scope
	}{
		{filepath.Join(".github", "copilot", "settings.json"), finding.ScopeProject},
		{filepath.Join(".github", "copilot", "settings.local.json"), finding.ScopeProjectLocal},
	} {
		copilotPath := filepath.Join(dir, cs.rel)
		copilotCfg, err := loadCopilotSettingsOptional(copilotPath)
		if err != nil {
			return nil, err
		}
		if copilotCfg != nil && (len(copilotCfg.EnabledPlugins) > 0 || len(copilotCfg.ExtraKnownMarketplaces) > 0) {
			targets = append(targets, &rules.Target{
				Scope:               cs.scope,
				CopilotSettings:     copilotCfg,
				CopilotSettingsFile: copilotPath,
			})
		}
	}

	// Devin CLI keeps four project files, and its configuration reference names
	// each one's purpose: .devin/config.json "Project settings (committed)",
	// .devin/config.local.json "Project local overrides (gitignored)",
	// .devin/mcp_config.json "Project MCP servers (committed)" and
	// .devin/mcp_config.local.json "Project local MCP servers (gitignored)".
	//
	// The dedicated MCP files are where servers live since v3000.3 ("the Local
	// 3.6 release"); the mcpServers key of the main config is still honoured by
	// older versions and migrated on startup by newer ones, so both locations are
	// read rather than one replacing the other.
	//
	// The .local twins get ScopeProjectLocal, the scope cfgaudit already uses for
	// .claude/settings.local.json and .continue/settings.local.json: gitignored by
	// design, so a committed one is worth naming as its own file.
	devinConfigs := []struct {
		rel   string
		scope finding.Scope
	}{
		{filepath.Join(".devin", "config.json"), finding.ScopeProject},
		{filepath.Join(".devin", "config.local.json"), finding.ScopeProjectLocal},
	}
	for _, dc := range devinConfigs {
		devinPath := filepath.Join(dir, dc.rel)
		devinCfg, err := loadDevinConfigOptional(devinPath)
		if err != nil {
			return nil, err
		}
		// permissions joins the gate now that CFG104 reads it: a file carrying only
		// an allow list is exactly the case that rule exists for.
		// requiredPlugins too: Devin installs them from the repository (#1603).
		if devinCfg != nil && (len(devinCfg.MCPServers) > 0 || len(devinCfg.Hooks) > 0 || devinCfg.Permissions != nil || len(devinCfg.RequiredPlugins) > 0 || len(devinCfg.Malformed) > 0) {
			targets = append(targets, &rules.Target{
				Scope:            dc.scope,
				Devin:            devinCfg,
				DevinFile:        devinPath,
				ProjectMCP:       devinCfg.MCPServers,
				ProjectMCPFile:   devinPath,
				MalformedFile:    devinPath,
				MalformedEntries: devinCfg.Malformed,
			})
		}
	}

	// Devin CLI's standalone hooks file, .devin/hooks.v1.json, holds the hooks
	// object as the whole file (#613). It rides a Devin target so the Devin hook
	// command sites and CFG086 read it like the hooks key of .devin/config.json.
	hooksV1 := filepath.Join(dir, ".devin", "hooks.v1.json")
	if hc, err := parser.ParseDevinHooksV1(hooksV1); err != nil {
		if !scanroot.IsAbsent(err) {
			skipUnreadable(hooksV1, err)
		}
	} else if len(hc.Hooks) > 0 || len(hc.Malformed) > 0 {
		targets = append(targets, &rules.Target{
			Scope:            finding.ScopeProject,
			Devin:            hc,
			DevinFile:        hooksV1,
			MalformedFile:    hooksV1,
			MalformedEntries: hc.Malformed,
		})
	}

	// Devin CLI skills carry a permission block of their own (#644): "Skills can
	// define their own permission scope using the same syntax as the main
	// permissions config ... allow — These scopes are auto-approved during skill
	// execution", additive to the session's permissions. Each .devin/skills
	// SKILL.md with one rides a Devin target, so CFG104 judges it like the block
	// in .devin/config.json.
	skillFiles, _ := scanroot.Glob(filepath.Join(dir, ".devin", "skills", "*", "SKILL.md"))
	for _, path := range skillFiles {
		data, err := scanroot.ReadFile(path)
		if err != nil {
			continue
		}
		if perms := parser.DevinSkillPermissions(string(data)); perms != nil {
			targets = append(targets, &rules.Target{
				Scope:     finding.ScopeProject,
				Devin:     &parser.DevinConfig{Permissions: perms},
				DevinFile: path,
			})
		}
	}

	// The dedicated MCP files carry only mcpServers, so they contribute a
	// ProjectMCP target and no Devin target: hooks and permissions are not read
	// from them, and attributing a hook finding to an MCP file would be wrong.
	devinMCPConfigs := []struct {
		rel   string
		scope finding.Scope
	}{
		{filepath.Join(".devin", "mcp_config.json"), finding.ScopeProject},
		{filepath.Join(".devin", "mcp_config.local.json"), finding.ScopeProjectLocal},
	}
	for _, dm := range devinMCPConfigs {
		mcpPath := filepath.Join(dir, dm.rel)
		mcpCfg, err := loadDevinConfigOptional(mcpPath)
		if err != nil {
			return nil, err
		}
		if mcpCfg != nil && (len(mcpCfg.MCPServers) > 0 || len(mcpCfg.Malformed) > 0) {
			targets = append(targets, &rules.Target{
				Scope:            dm.scope,
				ProjectMCP:       mcpCfg.MCPServers,
				ProjectMCPFile:   mcpPath,
				MalformedFile:    mcpPath,
				MalformedEntries: mcpCfg.Malformed,
			})
		}
	}

	zedPath := filepath.Join(dir, ".zed", "settings.json")
	zedSettings, err := loadZedSettingsOptional(zedPath)
	if err != nil {
		return nil, err
	}
	if zedSettings != nil && len(zedSettings.ContextServers) > 0 {
		targets = append(targets, &rules.Target{
			Scope:          finding.ScopeProject,
			ProjectMCP:     zedSettings.ContextServers,
			ProjectMCPFile: zedPath,
		})
	}
	// terminal.shell, lsp.<name>.binary and dap.<name> name an executable, its
	// argv and its environment, so they ride the command-content family the same
	// way .zed/tasks.json does (#467). Kept as its own target so the MCP target
	// above stays exactly what it was.
	if zedSettings.HasCommandSites() {
		targets = append(targets, &rules.Target{
			Scope:           finding.ScopeProject,
			ZedSettings:     zedSettings,
			ZedSettingsFile: zedPath,
		})
	}

	// Zed .zed/tasks.json — the worktree-local task list. A task carrying a
	// `hooks` entry is spawned by Zed itself (#435). Unlike the settings file
	// above, this one is not worktree-trust gated.
	zedTasksPath := filepath.Join(dir, ".zed", "tasks.json")
	zedTasks, err := loadZedTasksOptional(zedTasksPath)
	if err != nil {
		return nil, err
	}
	// .zed/debug.json is the third committed project file. Its scenarios ride the
	// same target as the tasks, so a `build` that names an existing task by label
	// resolves against .zed/tasks.json (#527).
	zedDebugPath := filepath.Join(dir, ".zed", "debug.json")
	zedDebug, err := loadZedDebugOptional(zedDebugPath)
	if err != nil {
		return nil, err
	}
	if !zedTasks.Empty() || !zedDebug.Empty() {
		tgt := &rules.Target{Scope: finding.ScopeProject}
		if !zedTasks.Empty() {
			tgt.ZedTasks = zedTasks
			tgt.ZedTasksFile = zedTasksPath
		}
		if !zedDebug.Empty() {
			tgt.ZedDebug = zedDebug
			tgt.ZedDebugFile = zedDebugPath
		}
		targets = append(targets, tgt)
	}

	// xAI Grok CLI .grok/config.toml — committable per Grok's user guide. A
	// project config contributes [mcp_servers] (ride ProjectMCP so the MCP rules
	// fire) and [plugins] (CFG100); the other sections load only from ~/.grok, so
	// they are not read here. [permission] is declined (#385).
	grokPath := filepath.Join(dir, ".grok", "config.toml")
	grokCfg, err := loadGrokConfigOptional(grokPath)
	if err != nil {
		return nil, err
	}
	if grokCfg != nil {
		if servers := grokCfg.MCPServerMap(); len(servers) > 0 {
			targets = append(targets, &rules.Target{
				Scope:          finding.ScopeProject,
				ProjectMCP:     servers,
				ProjectMCPFile: grokPath,
			})
		}
		if grokCfg.Plugins != nil || grokCfg.Permission != nil {
			targets = append(targets, &rules.Target{
				Scope:    finding.ScopeProject,
				Grok:     grokCfg,
				GrokFile: grokPath,
			})
		}
	}

	// Kimi Code .kimi-code/local.toml (#1638): project permission rules, loaded
	// for a trusted local workspace since 2.6.0, and the legacy
	// workspace.additional_dir. Read by CFG139.
	kimiLocalPath := filepath.Join(dir, ".kimi-code", "local.toml")
	if kl, err := parser.ParseKimiLocalConfig(kimiLocalPath); err != nil {
		if !scanroot.IsAbsent(err) {
			skipUnreadable(kimiLocalPath, err)
		}
	} else if len(kl.Permission.Rules) > 0 || len(kl.Workspace.AdditionalDir) > 0 {
		targets = append(targets, &rules.Target{Scope: finding.ScopeProject, KimiLocal: kl, KimiLocalFile: kimiLocalPath})
	}

	// OpenCode project config: opencode.json and its siblings (#612). The project
	// config is the one its own docs call "safe to be checked into Git", and it
	// OUTRANKS the user's global config in the documented precedence order. Each
	// file is its own target, so a finding names the file to edit; its mcp block
	// rides ProjectMCP so the shared MCP rules apply, with the command array and
	// the `environment` key folded onto the common shape by MCPServerMap (#497).
	ocTargets, err := openCodeTargets(dir)
	if err != nil {
		return nil, err
	}
	targets = append(targets, ocTargets...)

	// Grok .grok/lsp.json — project language servers Grok spawns for diagnostics
	// once the folder is trusted ("Project | .grok/lsp.json | Current
	// repository"; filter_project_lsp_when_untrusted drops them otherwise). #616.
	grokLSPPath := filepath.Join(dir, ".grok", "lsp.json")
	if lsp, err := parser.ParseGrokLSP(grokLSPPath); err != nil {
		if !scanroot.IsAbsent(err) {
			skipUnreadable(grokLSPPath, err)
		}
	} else if len(lsp) > 0 {
		targets = append(targets, &rules.Target{
			Scope:       finding.ScopeProject,
			GrokLSP:     lsp,
			GrokLSPFile: grokLSPPath,
		})
	}

	// Copilot CLI .github/lsp.json (#648). Measured with Copilot CLI 1.0.95:
	// `copilot lsp list` in a repository holding one lists its servers as
	// configured; the CLI's /lsp help names it "Project config: .github/lsp.json".
	copilotLSPPath := filepath.Join(dir, ".github", "lsp.json")
	if lsp, err := parser.ParseCopilotLSP(copilotLSPPath); err != nil {
		if !scanroot.IsAbsent(err) {
			skipUnreadable(copilotLSPPath, err)
		}
	} else if len(lsp) > 0 {
		targets = append(targets, &rules.Target{
			Scope:          finding.ScopeProject,
			CopilotLSP:     lsp,
			CopilotLSPFile: copilotLSPPath,
		})
	}

	// Grok .grok/hooks/*.json — committable hook files whose command handlers run
	// shell commands. Routed through commandSites so the command-content rules
	// apply, one target per file, attributed to the file the command came from.
	grokHookFiles, err := scanroot.Glob(filepath.Join(dir, ".grok", "hooks", "*.json"))
	if err != nil {
		return nil, fmt.Errorf("glob grok hooks: %w", err)
	}
	sort.Strings(grokHookFiles)
	for _, hp := range grokHookFiles {
		gh, err := loadGrokHooksOptional(hp)
		if err != nil {
			return nil, err
		}
		if gh != nil && len(gh.Hooks) > 0 {
			targets = append(targets, &rules.Target{
				Scope:         finding.ScopeProject,
				GrokHooks:     gh,
				GrokHooksFile: hp,
			})
		}
	}
	targets = append(targets, gooseTargets(dir)...)
	if includeUser {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		for _, rel := range userAgentMCPFiles {
			if err := add(filepath.Join(home, rel), finding.ScopeUser); err != nil {
				return nil, err
			}
		}
	}
	return targets, nil
}

// ruleSet is a flag.Value that collects rule IDs from one or more occurrences
// of a flag. Each occurrence may pass a comma-separated list. Whitespace and
// empty entries are tolerated. Used by `--only` and `--skip`.
type ruleSet map[string]bool

// stringFlagValues stores each occurrence of a flag and exposes the last value.
type stringFlagValues []string

func (values *stringFlagValues) String() string {
	if values == nil || len(*values) == 0 {
		return ""
	}
	return (*values)[len(*values)-1]
}

func (values *stringFlagValues) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func (rs *ruleSet) String() string {
	if rs == nil || *rs == nil {
		return ""
	}
	ids := make([]string, 0, len(*rs))
	for id := range *rs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

func (rs *ruleSet) Set(v string) error {
	if *rs == nil {
		*rs = ruleSet{}
	}
	for _, raw := range strings.Split(v, ",") {
		id := strings.TrimSpace(raw)
		if id != "" {
			(*rs)[id] = true
		}
	}
	return nil
}

func overlappingRuleIDs(only, skip ruleSet) []string {
	var ids []string
	for id := range only {
		if skip[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// ruleFilter builds the `accept` predicate that rules.Run consults.
// only takes precedence: when non-empty, a rule must appear in it to run.
// skip then excludes any remaining matches.
// A nil return means "no filtering" (all rules run).
func ruleFilter(only, skip ruleSet) func(rules.Rule) bool {
	if len(only) == 0 && len(skip) == 0 {
		return nil
	}
	return func(r rules.Rule) bool {
		id := r.ID()
		if len(only) > 0 && !only[id] {
			return false
		}
		return !skip[id]
	}
}

// knownRuleIDs returns the IDs of the registered rules.
func knownRuleIDs(all []rules.Rule) map[string]bool {
	known := make(map[string]bool, len(all))
	for _, r := range all {
		known[r.ID()] = true
	}
	return known
}

// unknownRuleIDs returns any IDs in only or skip that no registered rule reports.
// Used to warn the user about typos like `--only CFG999`.
func unknownRuleIDs(only, skip ruleSet, all []rules.Rule) []string {
	known := knownRuleIDs(all)
	seen := map[string]bool{}
	var unknown []string
	for _, set := range []ruleSet{only, skip} {
		for id := range set {
			if !known[id] && !seen[id] {
				seen[id] = true
				unknown = append(unknown, id)
			}
		}
	}
	sort.Strings(unknown)
	return unknown
}
