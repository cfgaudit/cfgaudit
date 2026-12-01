// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package rules

import "testing"

// A custom auth-scheme word before a pure reference commits no credential
// (#1914); a literal token after any scheme word is still reported.
func TestCFG050_SchemeWordReference1914(t *testing.T) {
	header := func(v string) string {
		return `{"mcpServers":{"a":{"url":"https://h","headers":{"Authorization":"` + v + `"}}}}`
	}
	for _, v := range []string{
		"Bearer ${MY_KEY}",
		"api-token ${ALLURE_TESTOPS_TOKEN}",
		"Sentry-Bearer {env:SENTRY_ACCESS_TOKEN}",
		"Api_Key $MY_KEY",
		"Custom-Scheme ${MY_KEY:-}",
	} {
		if f := CFG050.Check(settingsTarget(t, header(v))); len(f) != 0 {
			t.Errorf("%q: want no finding, got %+v", v, f)
		}
	}
	for _, v := range []string{
		"Bearer sk-live-REALSECRET1234567890abcdef",
		"api-token q8Zr2Lw7Vn4Kt1Bm9Xc3",
		"Sentry-Bearer q8Zr2Lw7Vn4Kt1Bm9Xc3",
		"Custom-Scheme ${MY_KEY:-q8Zr2Lw7Vn4Kt1Bm9Xc3}",
		"q8Zr2Lw7Vn4Kt1Bm ${MY_KEY}",
	} {
		if f := CFG050.Check(settingsTarget(t, header(v))); len(f) == 0 {
			t.Errorf("%q: want a finding, got none", v)
		}
	}
}

func TestSchemeWordRef1914(t *testing.T) {
	for v, want := range map[string]bool{
		"api-token ${TOKEN}":            true,
		"Sentry-Bearer {env:X}":         true,
		"scheme ${{ secrets.TOKEN }}":   true,
		"scheme":                        false,
		"scheme literal-value":          false,
		"abc123 ${TOKEN}":               false,
		"api-token ${TOKEN:-sk-live-x}": false,
	} {
		if got := schemeWordRef(v); got != want {
			t.Errorf("schemeWordRef(%q) = %v, want %v", v, got, want)
		}
	}
}
