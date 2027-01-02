// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/cfgaudit/cfgaudit/internal/finding"
	"github.com/cfgaudit/cfgaudit/rules"
)

// SARIF 2.1.0 output. See https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
// We emit the minimum that GitHub Code Scanning accepts: a single run, a
// tool.driver listing every registered rule, and one result per finding.

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool         `json:"tool"`
	Results    []sarifResult     `json:"results"`
	Properties map[string]string `json:"properties,omitempty"`
	Taxonomies []sarifTaxonomy   `json:"taxonomies,omitempty"`
}

// sarifTaxonomy is a SARIF toolComponent carrying the AVE taxonomy the ave_id
// values belong to (SARIF 3.19.3: standard taxonomies live in run.taxonomies).
// It lets a consumer tell which AVE release cfgaudit mapped against without
// hijacking the CFG ruleId, and follows AVE's own SARIF convention.
type sarifTaxonomy struct {
	GUID             string       `json:"guid"`
	Name             string       `json:"name"`
	Version          string       `json:"version,omitempty"`
	ReleaseDateUtc   string       `json:"releaseDateUtc,omitempty"`
	InformationURI   string       `json:"informationUri"`
	DownloadURI      string       `json:"downloadUri"`
	Organization     string       `json:"organization"`
	ShortDescription sarifMessage `json:"shortDescription"`
	IsComprehensive  bool         `json:"isComprehensive"`
	Taxa             []sarifTaxon `json:"taxa"`
}

type sarifTaxon struct {
	ID      string `json:"id"`
	HelpURI string `json:"helpUri"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID         string            `json:"id"`
	HelpURI    string            `json:"helpUri,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Locations  []sarifLocation   `json:"locations"`
	Properties map[string]string `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

func encodeSARIF(w io.Writer, findings []finding.Finding, driverVersion string, allRules []rules.Rule) error {
	doc := sarifDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "cfgaudit",
						Version:        driverVersion,
						InformationURI: "https://github.com/cfgaudit/cfgaudit",
						Rules:          sarifRules(allRules),
					},
				},
				Results: sarifResults(findings),
				Properties: map[string]string{
					"ave_catalog":        aveCatalog,
					"ave_schema_version": aveSchemaVersion,
				},
				Taxonomies: []sarifTaxonomy{aveTaxonomy()},
			},
		},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifRules(rs []rules.Rule) []sarifRule {
	out := make([]sarifRule, 0, len(rs))
	for _, r := range rs {
		id := r.ID()
		out = append(out, sarifRule{
			ID:         id,
			HelpURI:    "https://github.com/cfgaudit/cfgaudit/blob/main/docs/rules/" + id + ".md",
			Properties: taxonomyProps(id),
		})
	}
	return out
}

// taxonomyProps returns the SARIF properties bag carrying a rule's taxonomy ids.
// cfgaudit's SARIF rule identity stays the CFG id (helpUri points at our docs);
// the OWASP LLM id and the AVE id ride in properties instead of hijacking ruleId
// — the placement AVE's own SARIF convention blesses ("repeated on result for
// tooling that ignores the rules block"). nil when a rule has neither.
func taxonomyProps(id string) map[string]string {
	props := map[string]string{}
	if o := ruleOWASP(id); o != "" {
		props["owasp_llm"] = o
	}
	if a := ruleAVE(id); a != "" {
		props["ave_id"] = a
	}
	if len(props) == 0 {
		return nil
	}
	return props
}

func sarifResults(findings []finding.Finding) []sarifResult {
	out := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		loc := sarifLocation{
			PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: f.File},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{
				StartLine:   f.Line,
				StartColumn: f.Col,
			}
		}
		out = append(out, sarifResult{
			RuleID:     f.RuleID,
			Level:      sarifLevel(f.Severity),
			Message:    sarifMessage{Text: f.Message},
			Locations:  []sarifLocation{loc},
			Properties: taxonomyProps(f.RuleID),
		})
	}
	return out
}

func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.Error:
		return "error"
	case finding.Warn:
		return "warning"
	case finding.Info:
		return "note"
	default:
		return "none"
	}
}

// AVE taxonomy identity and descriptors. The guid is the UUIDv5 of
// https://aveproject.org/taxonomy/AVE and never changes; SARIF consumers match
// a taxonomy by guid. The release facts (version, date, download URI) come from
// the crosswalk's synced AVE release (see avemap.go).
const (
	aveTaxonomyGUID        = "5110b285-34d7-5334-94db-0308b24cfb49"
	aveInformationURI      = "https://aveproject.org"
	aveTaxonomyOrg         = "AVE Project"
	aveTaxonomyDescription = "Agentic Vulnerability Enumeration: behavioral vulnerability classes for agentic AI components"
)

// aveTaxonomy builds the run's AVE taxonomy: one taxon per class the crosswalk
// maps (isComprehensive:false, a subset of the AVE catalog). version is the
// synced release without its leading "v", which the AVE convention requires to
// equal ave_catalog.
func aveTaxonomy() sarifTaxonomy {
	ids := aveTaxa()
	taxa := make([]sarifTaxon, 0, len(ids))
	for _, id := range ids {
		taxa = append(taxa, sarifTaxon{
			ID:      id,
			HelpURI: "https://aveproject.org/registry.html#" + id,
		})
	}
	return sarifTaxonomy{
		GUID:             aveTaxonomyGUID,
		Name:             "AVE",
		Version:          strings.TrimPrefix(aveCatalog, "v"),
		ReleaseDateUtc:   aveReleaseDate,
		InformationURI:   aveInformationURI,
		DownloadURI:      "https://github.com/aveproject/ave/releases/download/" + aveCatalog + "/ave-records.json",
		Organization:     aveTaxonomyOrg,
		ShortDescription: sarifMessage{Text: aveTaxonomyDescription},
		IsComprehensive:  false,
		Taxa:             taxa,
	}
}
