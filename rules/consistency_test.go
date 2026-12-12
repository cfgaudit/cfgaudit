// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var ruleIDPattern = regexp.MustCompile(`^CFG\d{3}$`)

// ruleIndex is the rule index with the rule tables per agent and the OWASP
// mapping, moved out of the README in #1138.
var ruleIndex = filepath.Join("..", "docs", "rules", "README.md")
var readmeRuleIDRe = regexp.MustCompile(`\bCFG\d{3}\b`)
var llmRe = regexp.MustCompile(`LLM\d{2}`)
var sevTokenRe = regexp.MustCompile(`(?i)\b(error|warn|info)\b`)
var findingSevRe = regexp.MustCompile(`finding\.(Error|Warn|Info)\b`)

func TestRuleConsistency(t *testing.T) {
	checkNoDuplicateIDs(t)

	readme := loadFile(t, ruleIndex)
	codeSev := codeSeverities(t)

	for _, r := range All {
		r := r
		t.Run(r.ID(), func(t *testing.T) {
			id := r.ID()

			if !ruleIDPattern.MatchString(id) {
				t.Errorf("ID %q does not match CFG### format", id)
			}

			checkDocFile(t, id)
			checkREADMEMention(t, id, readme)
			checkSeverityAndOWASP(t, id, readme, codeSev[id])
		})
	}

	checkNoPhantomREADMEIDs(t, "docs/rules/README.md", readme)
	checkNoPhantomREADMEIDs(t, "README.md", loadFile(t, filepath.Join("..", "README.md")))
}

// checkSeverityAndOWASP guards against doc/rule-index drift the existence checks miss:
//   - the doc-header severity must match the rule-index table severity, and
//   - every severity the rule actually emits in code must be documented in one of
//     them (catches e.g. a warn→error scope escalation that the docs omit), and
//   - the OWASP risk in the doc header must match the rule-index table row.
func checkSeverityAndOWASP(t *testing.T, id, readme string, codeSev map[string]bool) {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("..", "docs", "rules", id+".md")) //nolint:gosec // G304: known-safe local test path
	if err != nil {
		return // checkDocFile already reports a missing doc
	}

	row := readmeRuleRow(readme, id)
	if row == "" {
		t.Errorf("%s: no rule-index table row found", id)
		return
	}
	cells := strings.Split(row, "|")
	var readmeSev map[string]bool
	if len(cells) > 2 {
		readmeSev = sevSet(cells[2])
	}
	docSev := sevSet(severityHeader(string(doc)))

	if !eqSevSet(docSev, readmeSev) {
		t.Errorf("%s: severity mismatch — doc header %v vs rule-index table %v", id, sevList(docSev), sevList(readmeSev))
	}
	documented := func(s string) bool { return docSev[s] || readmeSev[s] }
	for s := range codeSev {
		if !documented(s) {
			t.Errorf("%s: code emits %q severity but neither the doc header nor the rule-index table mentions it", id, s)
		}
	}

	// Compared as sets, like the severity: a rule mapped to several categories
	// must keep every one on both sides, not just the first match.
	docLLM := llmSet(owaspHeader(string(doc)))
	readmeLLM := llmSet(cells[len(cells)-2])
	if !eqSevSet(docLLM, readmeLLM) {
		t.Errorf("%s: OWASP mismatch — doc header %v vs rule index %v", id, sevList(docLLM), sevList(readmeLLM))
	}
}

// owaspHeader returns the text after "**OWASP:**" on the doc's header line.
func owaspHeader(doc string) string {
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "**OWASP:**") {
			return strings.TrimPrefix(line, "**OWASP:**")
		}
	}
	return ""
}

// llmSet is every LLMxx category named in s.
func llmSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, m := range llmRe.FindAllString(s, -1) {
		out[m] = true
	}
	return out
}

// codeSeverities scans the rule source files for the finding.Error/Warn/Info
// literals each rule emits, keyed by rule ID. A rule that builds its severity
// indirectly may be under-counted, so this is only used to assert that emitted
// severities are documented — never the reverse.
func codeSeverities(t *testing.T) map[string]map[string]bool {
	t.Helper()
	files, err := filepath.Glob("cfg*.go")
	if err != nil {
		t.Fatalf("glob rule sources: %v", err)
	}
	idRe := regexp.MustCompile(`return "(CFG\d{3})"`)
	out := map[string]map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // G304: globbed local test path
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		src := string(b)
		m := idRe.FindStringSubmatch(src)
		if m == nil {
			continue
		}
		sev := map[string]bool{}
		for _, s := range findingSevRe.FindAllStringSubmatch(src, -1) {
			sev[strings.ToLower(s[1])] = true
		}
		out[m[1]] = sev
	}
	return out
}

// severityHeader returns the text after "**Severity:**" on the doc's header line.
func severityHeader(doc string) string {
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "**Severity:**") {
			return strings.TrimPrefix(line, "**Severity:**")
		}
	}
	return ""
}

func sevSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, m := range sevTokenRe.FindAllStringSubmatch(s, -1) {
		out[strings.ToLower(m[1])] = true
	}
	return out
}

func eqSevSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func sevList(s map[string]bool) []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// readmeRuleRow returns the rule-index table row that links to the rule's doc.
func readmeRuleRow(readme, id string) string {
	anchor := "](" + id + ".md)"
	for _, line := range strings.Split(readme, "\n") {
		if strings.Contains(line, anchor) && strings.HasPrefix(strings.TrimSpace(line), "|") {
			return line
		}
	}
	return ""
}

var (
	readmeMCPRowRe = regexp.MustCompile(`(?m)^\|\s*(MCP\d{2})\b(.*)$`)
	cfgIDRe        = regexp.MustCompile(`CFG\d{3}`)
	docMCPHeaderRe = regexp.MustCompile(`\*\*OWASP MCP:\*\*\s*\[(MCP\d{2})`)
)

// TestMCPMappingConsistency keeps the provisional OWASP MCP Top 10 mapping in
// sync between each rule's doc header (**OWASP MCP:** MCPxx) and the rule-index MCP
// mapping table — the same drift guard the LLM mapping gets, so the two never
// diverge as the (still-beta) taxonomy shifts.
func TestMCPMappingConsistency(t *testing.T) {
	readme := loadFile(t, ruleIndex)

	readmeMap := map[string]string{}
	for _, m := range readmeMCPRowRe.FindAllStringSubmatch(readme, -1) {
		mcp := m[1]
		for _, id := range cfgIDRe.FindAllString(m[2], -1) {
			if prev, ok := readmeMap[id]; ok && prev != mcp {
				t.Errorf("%s listed under both %s and %s in the rule-index MCP table", id, prev, mcp)
			}
			readmeMap[id] = mcp
		}
	}
	if len(readmeMap) == 0 {
		t.Fatal("no rule-index MCP mapping rows parsed — has the table format changed?")
	}

	docMap := map[string]string{}
	for _, r := range All {
		doc, err := os.ReadFile(filepath.Join("..", "docs", "rules", r.ID()+".md")) //nolint:gosec // G304: known-safe local test path
		if err != nil {
			continue
		}
		if m := docMCPHeaderRe.FindStringSubmatch(string(doc)); m != nil {
			docMap[r.ID()] = m[1]
		}
	}

	for id, mcp := range docMap {
		if readmeMap[id] != mcp {
			t.Errorf("%s: doc header maps to %s but rule-index MCP table says %q", id, mcp, readmeMap[id])
		}
	}
	for id, mcp := range readmeMap {
		if docMap[id] != mcp {
			t.Errorf("%s: rule-index MCP table maps to %s but doc header says %q", id, mcp, docMap[id])
		}
	}
}

// TestAISVSMappingNoPhantomIDs ensures every rule referenced in the provisional
// OWASP AISVS mapping doc is a real, registered rule — so a renamed/removed rule
// can't leave a dangling reference in the mapping.
func TestAISVSMappingNoPhantomIDs(t *testing.T) {
	doc := loadFile(t, filepath.Join("..", "docs", "aisvs-mapping.md"))
	implemented := map[string]bool{}
	for _, r := range All {
		implemented[r.ID()] = true
	}
	seen := false
	for _, id := range cfgIDRe.FindAllString(doc, -1) {
		seen = true
		if !implemented[id] {
			t.Errorf("aisvs-mapping.md references %s but no such rule is registered", id)
		}
	}
	if !seen {
		t.Fatal("no rule IDs found in aisvs-mapping.md — has the file moved?")
	}
}

// TestAgenticSkillsMappingNoPhantomIDs ensures every rule referenced in the
// provisional OWASP Agentic Skills Top 10 mapping doc is a real, registered
// rule — so a renamed/removed rule can't leave a dangling reference.
func TestAgenticSkillsMappingNoPhantomIDs(t *testing.T) {
	doc := loadFile(t, filepath.Join("..", "docs", "agentic-skills-mapping.md"))
	implemented := map[string]bool{}
	for _, r := range All {
		implemented[r.ID()] = true
	}
	seen := false
	for _, id := range cfgIDRe.FindAllString(doc, -1) {
		seen = true
		if !implemented[id] {
			t.Errorf("agentic-skills-mapping.md references %s but no such rule is registered", id)
		}
	}
	if !seen {
		t.Fatal("no rule IDs found in agentic-skills-mapping.md — has the file moved?")
	}
}

func checkNoDuplicateIDs(t *testing.T) {
	t.Helper()
	seen := map[string]bool{}
	for _, r := range All {
		if seen[r.ID()] {
			t.Errorf("duplicate rule ID %q in All", r.ID())
		}
		seen[r.ID()] = true
	}
}

func checkDocFile(t *testing.T, id string) {
	t.Helper()
	path := filepath.Join("..", "docs", "rules", id+".md")
	content, err := os.ReadFile(path) //nolint:gosec // G304: reads known-safe local test paths
	if err != nil {
		t.Errorf("missing docs/rules/%s.md", id)
		return
	}
	body := string(content)
	if !strings.Contains(body, "OWASP") && !strings.Contains(body, "LLM") {
		t.Errorf("docs/rules/%s.md has no OWASP/LLM reference", id)
	}
}

func checkREADMEMention(t *testing.T, id, readme string) {
	t.Helper()
	if !strings.Contains(readme, id) {
		t.Errorf("%s is not mentioned in docs/rules/README.md", id)
	}
}

// checkNoPhantomREADMEIDs ensures every CFGxxx ID in a file is backed by a
// registered rule. This catches rules listed before they are implemented.
func checkNoPhantomREADMEIDs(t *testing.T, name, readme string) {
	t.Helper()
	implemented := map[string]bool{}
	for _, r := range All {
		implemented[r.ID()] = true
	}
	for _, id := range readmeRuleIDRe.FindAllString(readme, -1) {
		if !implemented[id] {
			t.Errorf("%s mentions %s but no such rule is registered in All", name, id)
		}
	}
}

func loadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: reads known-safe local test paths
	if err != nil {
		t.Fatalf("could not read %s: %v", path, err)
	}
	return string(data)
}

var (
	readmeLLMRowRe = regexp.MustCompile(`(?m)^\|\s*(LLM\d{2})\s*\|[^|]*\|([^|]*)\|`)
	cfgRangeRe     = regexp.MustCompile(`CFG(\d{3})\s*[–-]\s*CFG(\d{3})`)
)

// TestLLMMappingTableConsistency keeps the rule index's "OWASP mapping" table in sync
// with the rules table (#804): every rule is listed in the row of each LLM
// category its rules-table row maps it to, and no row lists a rule that is
// mapped elsewhere. Ranges such as CFG001–CFG004 count every ID in them.
func TestLLMMappingTableConsistency(t *testing.T) {
	readme := loadFile(t, ruleIndex)
	// Only the "Covered" table: the "Not covered" rows may point at rules of
	// another category on purpose.
	covered := readme
	if i := strings.Index(covered, "**Covered**"); i >= 0 {
		covered = covered[i:]
	}
	if i := strings.Index(covered, "**Not covered**"); i >= 0 {
		covered = covered[:i]
	}
	registered := map[string]bool{}
	for _, r := range All {
		registered[r.ID()] = true
	}
	rows := map[string]map[string]bool{}
	for _, m := range readmeLLMRowRe.FindAllStringSubmatch(covered, -1) {
		ids := map[string]bool{}
		cell := m[2]
		for _, r := range cfgRangeRe.FindAllStringSubmatch(cell, -1) {
			from, to := atoi(r[1]), atoi(r[2])
			for i := from; i <= to; i++ {
				id := fmt.Sprintf("CFG%03d", i)
				if !registered[id] {
					t.Errorf("the %s row of the OWASP mapping table expands %s to %s, but %s is not a registered rule", m[1], r[0], id, id)
				}
				ids[id] = true
			}
		}
		for _, id := range cfgIDRe.FindAllString(cfgRangeRe.ReplaceAllString(cell, ""), -1) {
			ids[id] = true
		}
		if _, dup := rows[m[1]]; dup {
			t.Errorf("the %s row appears more than once in the OWASP mapping table", m[1])
		}
		rows[m[1]] = ids
	}
	if len(rows) == 0 {
		t.Fatal("no OWASP mapping rows found in docs/rules/README.md")
	}

	mapped := map[string]map[string]bool{}
	for _, r := range All {
		cells := strings.Split(strings.Trim(strings.TrimSpace(readmeRuleRow(readme, r.ID())), "|"), "|")
		cats := map[string]bool{}
		for _, llm := range llmRe.FindAllString(cells[len(cells)-1], -1) {
			cats[llm] = true
			row, ok := rows[llm]
			if !ok {
				t.Errorf("%s maps to %s in the rules table but the OWASP mapping table has no %s row", r.ID(), llm, llm)
			} else if !row[r.ID()] {
				t.Errorf("%s maps to %s in the rules table but is missing from the %s row of the OWASP mapping table", r.ID(), llm, llm)
			}
		}
		mapped[r.ID()] = cats
	}
	for llm, ids := range rows {
		for id := range ids {
			if !mapped[id][llm] && !registered[id] {
				t.Errorf("the %s row of the OWASP mapping table lists %s, which is not a registered rule", llm, id)
			}
		}
	}
	for llm, ids := range rows {
		for id := range ids {
			if cats, ok := mapped[id]; ok && !cats[llm] {
				t.Errorf("the %s row of the OWASP mapping table lists %s, which the rules table maps to %v", llm, id, sevList(cats))
			}
		}
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// TestReadmeLinksRuleIndexSections keeps the README's "What cfgaudit checks"
// overview complete (#1138): every section of the rule index that lists rules
// is linked from it, so a new agent section shows on the landing page too.
func TestReadmeLinksRuleIndexSections(t *testing.T) {
	readme := loadFile(t, filepath.Join("..", "README.md"))
	index := loadFile(t, ruleIndex)
	inChecks, fence, n := false, false, 0
	for _, line := range strings.Split(index, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fence = !fence
		}
		switch {
		case fence:
		case strings.HasPrefix(line, "## "):
			inChecks = strings.TrimSpace(line) == "## What cfgaudit checks"
		case inChecks && strings.HasPrefix(line, "### "):
			n++
			link := "](docs/rules/README.md#" + githubAnchor(strings.TrimPrefix(line, "### ")) + ")"
			if !strings.Contains(readme, link) {
				t.Errorf("README.md does not link the rule index section %q (%s)", line, link)
			}
		}
	}
	if n == 0 {
		t.Fatal(`no "### " sections under "## What cfgaudit checks" in docs/rules/README.md`)
	}
}

// githubAnchor is the id GitHub gives a Markdown heading: lower case, letters,
// digits, hyphens and underscores kept, spaces turned into hyphens, everything
// else dropped.
func githubAnchor(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// Every rule ID matches the pattern the .cfgaudit.yml schema accepts under
// rules (#1106). The schema takes a pattern, not a list, because the binary
// only warns about an ID it does not know, so a config written for a newer
// release still loads.
func TestSchemaRuleIDPattern(t *testing.T) {
	var s struct {
		Properties struct {
			Rules struct {
				PropertyNames struct {
					Pattern string `json:"pattern"`
				} `json:"propertyNames"`
			} `json:"rules"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(loadFile(t, filepath.Join("..", "schema", "cfgaudit.schema.json"))), &s); err != nil {
		t.Fatal(err)
	}
	re, err := regexp.Compile(s.Properties.Rules.PropertyNames.Pattern)
	if err != nil || s.Properties.Rules.PropertyNames.Pattern == "" {
		t.Fatalf("schema rules.propertyNames.pattern %q: %v", s.Properties.Rules.PropertyNames.Pattern, err)
	}
	for _, r := range All {
		if !re.MatchString(r.ID()) {
			t.Errorf("%s does not match the schema's rule ID pattern %s", r.ID(), re)
		}
	}
}
