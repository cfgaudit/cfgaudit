// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package rules

import "testing"

// A ${VAR:-default} whose default is plainly not a credential commits no secret
// and is not reported (#1914 part A); a secret-shaped default still is (#852).
func TestBenignDefault1914(t *testing.T) {
	for d, want := range map[string]bool{
		// Benign: a non-secret fallback the reference uses when VAR is unset.
		"unset":                  true,
		"set-by-cloud-proxy":     true,
		"injected at runtime":    true,
		"provided-by-gateway":    true,
		"main":                   true,
		"local":                  true,
		"claude-code":            true,
		"api.example.com":        true,
		"/tmp":                   true,
		"~/.codex":               true,
		"http://127.0.0.1:49374": true,
		"false":                  true,
		"8080":                   true,
		"2.1.333":                true,
		"":                       true,
		// Secret-shaped: must stay reported.
		"ruvector-crawl-2026":          false, // words plus a year, in an API-key slot: ambiguous, kept
		"q8Zr2Lw7Vn4Kt1Bm9Xc3":         false, // opaque mixed-case token
		"sk-live-REALSECRET1234567890": false, // vendor prefix
		"sk-live-x":                    false, // vendor prefix, even short
		"ghp_abcdefghijklmnopqrstuvwx": false, // vendor prefix
	} {
		if got := benignDefault(d); got != want {
			t.Errorf("benignDefault(%q) = %v, want %v", d, got, want)
		}
	}
}

// End to end through CFG050: a benign literal default drops the finding; a
// secret-shaped one keeps it.
func TestCFG050_BenignDefault1914(t *testing.T) {
	header := func(v string) string {
		return `{"mcpServers":{"a":{"url":"https://h","headers":{"Authorization":"` + v + `"}}}}`
	}
	for _, v := range []string{
		"Bearer ${LITEAPI_API_KEY:-unset}",
		"Bearer ${KEY:-set-by-cloud-proxy}",
		"Bearer ${KEY:-see-env}",
		"api-token ${KEY:-provided-by-gateway}",
	} {
		if f := CFG050.Check(settingsTarget(t, header(v))); len(f) != 0 {
			t.Errorf("%q: want no finding, got %+v", v, f)
		}
	}
	for _, v := range []string{
		"Bearer ${BRAIN_API_KEY:-ruvector-crawl-2026}",
		"Bearer ${KEY:-q8Zr2Lw7Vn4Kt1Bm9Xc3}",
		"Bearer ${KEY:-sk-live-REALSECRET1234567890abcdef}",
	} {
		if f := CFG050.Check(settingsTarget(t, header(v))); len(f) == 0 {
			t.Errorf("%q: want a finding, got none", v)
		}
	}
}
