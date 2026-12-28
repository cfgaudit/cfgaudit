// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gooseSkills walks the goose skills root the way goose v1.64.0 discovers skills:
// a dot-prefixed directory below the root is skipped, so a SKILL.md under one is
// not loaded by any agent and must not be reported (#1963). The root itself keeps
// its dot prefix, and the roots goose does not own are untouched.
func TestAgentSkillsFilesSkipsGooseHiddenDirs(t *testing.T) {
	root := t.TempDir()
	write := func(rel string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".goose/skills/live/SKILL.md")
	write(".goose/skills/.disabled/foo/SKILL.md")
	write(".goose/skills/.git/hooks/SKILL.md")
	write(".goose/skills/a/.b/c/SKILL.md")
	// Deep enough that the skip has to prune, not just test the leaf.
	write(".goose/skills/.draft/1/2/3/SKILL.md")
	// Not a goose root: its hidden directories stay in scope.
	write(".agents/skills/.hidden/y/SKILL.md")

	dirs := append(append([]string{}, gooseSkillsDirs...), projectSkillsDirs...)
	got, err := agentSkillsFiles(root, dirs)
	if err != nil {
		t.Fatal(err)
	}

	var rel []string
	for _, p := range got {
		r, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	gotList := strings.Join(rel, ",")
	want := ".agents/skills/.hidden/y/SKILL.md,.goose/skills/live/SKILL.md"
	if gotList != want {
		t.Errorf("agentSkillsFiles = %s, want %s", gotList, want)
	}
}

// A missing or empty goose root still yields nothing and no error.
func TestAgentSkillsFilesGooseAbsentRoot(t *testing.T) {
	got, err := agentSkillsFiles(t.TempDir(), gooseSkillsDirs)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("absent goose root: %v", got)
	}
}
