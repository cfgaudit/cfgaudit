// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cfgaudit/cfgaudit/internal/finding"
	"github.com/cfgaudit/cfgaudit/rules"
)

var aveIDRe = regexp.MustCompile(`^AVE-2026-\d{5}$`)

// The AVE map is the one coupling point to AVE. Guard it against drift: every id
// must be well-formed, map onto a registered rule, and appear in the crosswalk
// doc, so the map, docs/cfgaudit-to-ave.md, and the emitted output can't diverge.
func TestAVEMap_ConsistentWithCrosswalk(t *testing.T) {
	registered := map[string]bool{}
	for _, r := range rules.All {
		registered[r.ID()] = true
	}

	crosswalk, err := os.ReadFile(filepath.Join("..", "..", "docs", "cfgaudit-to-ave.md"))
	if err != nil {
		t.Fatalf("read crosswalk: %v", err)
	}
	doc := string(crosswalk)

	for ruleID, aveID := range aveByRule {
		if !registered[ruleID] {
			t.Errorf("aveByRule maps %s, which is not a registered rule", ruleID)
		}
		if !aveIDRe.MatchString(aveID) {
			t.Errorf("%s → %q is not a well-formed AVE id", ruleID, aveID)
		}
		if !strings.Contains(doc, aveID) {
			t.Errorf("%s → %s is not referenced in docs/cfgaudit-to-ave.md — map and crosswalk have drifted", ruleID, aveID)
		}
		// The rule id has to be there too. Checking only the AVE id let three
		// mappings land while the crosswalk still listed neither rule, because
		// the classes they joined were already named by other rules.
		if !strings.Contains(doc, ruleID) {
			t.Errorf("%s is mapped to %s but does not appear in docs/cfgaudit-to-ave.md — the crosswalk does not say which rule carries the class", ruleID, aveID)
		}
	}
}

// A rule that carries an AVE id must also resolve an OWASP LLM id, so the output
// never emits an AVE mapping without the primary OWASP one beside it.
func TestAVEMap_MappedRulesHaveOWASP(t *testing.T) {
	for ruleID := range aveByRule {
		if ruleOWASP(ruleID) == "" {
			t.Errorf("%s has an AVE id but no OWASP LLM id parsed from its doc header", ruleID)
		}
	}
}

func TestWithTaxonomy_EnrichesFindings(t *testing.T) {
	in := []finding.Finding{
		{RuleID: "CFG090", Severity: finding.Warn}, // mapped
		{RuleID: "CFG006", Severity: finding.Warn}, // OWASP but no AVE
	}
	out := withTaxonomy(in)
	if out[0].OWASP != "LLM03" || out[0].AVEID != "AVE-2026-00032" {
		t.Errorf("CFG090: got owasp=%q ave=%q", out[0].OWASP, out[0].AVEID)
	}
	if out[1].OWASP == "" {
		t.Errorf("CFG006 should carry an OWASP id")
	}
	if out[1].AVEID != "" {
		t.Errorf("CFG006 has no AVE class and must emit no ave id, got %q", out[1].AVEID)
	}
}

func TestTaxonomyProps_OmittedWhenAbsent(t *testing.T) {
	// A synthetic rule id with no doc and no AVE mapping yields nil (SARIF omits it).
	if p := taxonomyProps("CFG999"); p != nil {
		t.Errorf("expected nil props for an unmapped/undocumented rule, got %v", p)
	}
}

// #1616: the rules added for v1.21.0.
func TestAVEMap_V121(t *testing.T) {
	want := map[string]string{
		"CFG125": "AVE-2026-00063", "CFG131": "AVE-2026-00073", "CFG132": "AVE-2026-00001",
		"CFG134": "AVE-2026-00064", "CFG136": "AVE-2026-00064",
	}
	for id, ave := range want {
		if aveByRule[id] != ave {
			t.Errorf("%s: got %q, want %q", id, aveByRule[id], ave)
		}
	}
	for _, id := range []string{"CFG124", "CFG126", "CFG128", "CFG130", "CFG133", "CFG135"} {
		if ave, ok := aveByRule[id]; ok {
			t.Errorf("%s is a recorded gap but maps to %s", id, ave)
		}
	}
}

// A rejected AVE record carries no rule mapping. AVE v1.3.0 rejected
// AVE-2026-00052, 00053, 00060 and 00061; CFG075, which carried 00061, maps no
// class (#1768). AVE later rejected AVE-2026-00062, the unpinned-dependency
// class, and the six rules that carried it map no class (#1985).
func TestAVEMap_RejectedV130(t *testing.T) {
	rejected := map[string]bool{
		"AVE-2026-00052": true, "AVE-2026-00053": true, "AVE-2026-00060": true,
		"AVE-2026-00061": true, "AVE-2026-00062": true,
	}
	for id, ave := range aveByRule {
		if rejected[ave] {
			t.Errorf("%s maps to %s, which AVE rejected", id, ave)
		}
	}
	for _, id := range []string{"CFG075", "CFG010", "CFG074", "CFG055", "CFG089", "CFG098", "CFG143"} {
		if ave, ok := aveByRule[id]; ok {
			t.Errorf("%s carried a rejected class and should map none, but maps %s", id, ave)
		}
	}
}

// The other direction (#1793): a Direction 1 row that names one rule and an
// AVE id says the output carries that id, so aveByRule has to map the rule to
// one of the ids the row names. Rows naming several rules are left out: the
// rules in them can map to different ids. CFG137 sat in the crosswalk with an
// id that its findings never carried.
func TestAVEMap_CrosswalkRowsAreMapped(t *testing.T) {
	crosswalk, err := os.ReadFile(filepath.Join("..", "..", "docs", "cfgaudit-to-ave.md"))
	if err != nil {
		t.Fatalf("read crosswalk: %v", err)
	}
	for _, row := range direction1Rows(string(crosswalk)) {
		cfgs := cfgIDRe.FindAllString(row[0], -1)
		aves := aveRefRe.FindAllString(row[1], -1)
		if len(cfgs) != 1 || len(aves) == 0 {
			continue
		}
		got, ok := aveByRule[cfgs[0]]
		if !ok {
			t.Errorf("crosswalk maps %s to %s, but aveByRule has no %s", cfgs[0], strings.Join(aves, ", "), cfgs[0])
			continue
		}
		found := false
		for _, a := range aves {
			found = found || a == got
		}
		if !found {
			t.Errorf("crosswalk maps %s to %s, but aveByRule maps it to %s", cfgs[0], strings.Join(aves, ", "), got)
		}
	}
}

var (
	cfgIDRe  = regexp.MustCompile(`CFG\d{3}`)
	aveRefRe = regexp.MustCompile(`AVE-2026-\d{5}`)
)

// direction1Rows returns the two cells of each table row under "Direction 1",
// up to the table of rules deliberately left unmapped.
func direction1Rows(doc string) [][2]string {
	start := strings.Index(doc, "## Direction 1")
	if start < 0 {
		return nil
	}
	doc = doc[start:]
	if end := strings.Index(doc, "**Deliberately left unmapped**"); end >= 0 {
		doc = doc[:end]
	}
	var rows [][2]string
	for _, line := range strings.Split(doc, "\n") {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if !strings.HasPrefix(line, "|") || len(cells) < 2 {
			continue
		}
		rows = append(rows, [2]string{cells[0], cells[1]})
	}
	return rows
}
