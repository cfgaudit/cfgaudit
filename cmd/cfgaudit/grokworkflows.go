// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cfgaudit/cfgaudit/internal/finding"
	"github.com/cfgaudit/cfgaudit/internal/scanroot"
	"github.com/cfgaudit/cfgaudit/rules"
)

// grokWorkflowExts are the committed workflow-script formats of the Grok CLI.
// A workflow is a JavaScript module in the Grok Build CLI 2.x; a Rhai script
// (.rhai) is the earlier form, which Grok converts to a .js beside it on first
// run by name (docs.grok.com/build/whats-new). Both are the authored source a
// reviewer sees, so both are read.
var grokWorkflowExts = map[string]bool{
	".rhai": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true,
}

// grokWorkflowTargets reads the committed workflow scripts under
// .grok/workflows/ and attaches them as launched scripts of a project target
// (#1918). A Grok CLI workflow runs only when the user invokes it with its
// /name slash command, so it is marked Manual: like a skill script, CFG119
// reads it with the conservative payload markers and reports at most at warn,
// and the shell line rules do not run on it (it is a Rhai or JavaScript file,
// not a shell script).
//
// Nothing here read .grok/workflows before, so a malicious workflow produced no
// finding; .grok/rules and .grok/agents are the only .grok surfaces scanned.
// Files over 1 MiB, binary files and anything already known as another target
// or launched script are skipped.
func grokWorkflowTargets(dir string, targets []*rules.Target) []*rules.Target {
	root := absPath(dir)
	wfDir := filepath.Join(dir, ".grok", "workflows")
	if fi, err := scanroot.Stat(wfDir); err != nil || !fi.IsDir() {
		return nil
	}
	known := map[string]bool{}
	for _, t := range targets {
		for _, s := range t.LaunchedScripts {
			known[absPath(s.File)] = true
		}
	}
	var scripts []rules.LaunchedScript
	_ = scanroot.WalkDir(wfDir, func(path string, d fs.DirEntry, err error) error { // wfDir is under the scanned directory; reads go through scanroot
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !grokWorkflowExts[strings.ToLower(filepath.Ext(path))] || known[absPath(path)] {
			return nil
		}
		data, err := scanroot.ReadFile(path)
		if err != nil || len(data) > maxSkillHelper || !isTextFile(data) {
			return nil
		}
		known[absPath(path)] = true
		scripts = append(scripts, rules.LaunchedScript{
			Label:   "script " + relSlash(root, absPath(path)) + ", a Grok CLI workflow,",
			File:    path,
			Content: string(data),
			Manual:  true,
			Size:    int64(len(data)),
		})
		return nil
	})
	if len(scripts) == 0 {
		return nil
	}
	sort.Slice(scripts, func(i, j int) bool { return scripts[i].File < scripts[j].File })
	return []*rules.Target{{
		Scope:           finding.ScopeProject,
		ProjectDir:      dir,
		LaunchedScripts: scripts,
	}}
}
