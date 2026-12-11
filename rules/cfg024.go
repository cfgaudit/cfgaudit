// Copyright the cfgaudit contributors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cfgaudit/cfgaudit/internal/finding"
)

type cfg024 struct{}

var CFG024 = &cfg024{}

func init() { All = append(All, CFG024) }

func (r *cfg024) ID() string { return "CFG024" }

// bomRune is the byte-order mark / zero-width no-break space (U+FEFF). A single
// leading BOM is a benign encoding marker; anywhere else it hides content.
const bomRune rune = 0xFEFF

// zwjRune is the zero-width joiner (U+200D). It falls inside the zero-width
// range below, but it is also the codepoint that binds an emoji sequence
// together, so it needs its surrounding context before it can be judged.
const zwjRune rune = 0x200D

// The zero-width non-joiner and the two implicit directional marks, which
// ordinary writing in several scripts needs (#620).
const (
	zwnjRune rune = 0x200C
	lrmRune  rune = 0x200E
	rlmRune  rune = 0x200F
)

// joiningScripts are the scripts whose orthography uses ZWNJ / ZWJ inside a
// word: the Unicode Standard (chapter 23.2) describes them as required for
// Persian and Urdu spellings in Arabic script and for conjunct and half forms
// in the Indic scripts.
var joiningScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Mongolian,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati,
	unicode.Oriya, unicode.Tamil, unicode.Telugu, unicode.Kannada,
	unicode.Malayalam, unicode.Sinhala,
}

// joinerInScript reports whether the ZWNJ / ZWJ at runes[i] is part of writing
// in a joining script: the character before it (looking past combining marks,
// which Unicode assigns to the Inherited script, such as the Arabic kasra) or
// the character after it belongs to one of joiningScripts. One side is enough,
// because Persian attaches its suffixes to Latin loanwords with a ZWNJ
// ("merge" + ZWNJ + a Persian plural ending), and a word in Markdown emphasis
// can sit on the other side of a "**". A joiner between two Latin letters, the
// shape that splits a keyword invisibly, is still reported.
//
// In a corpus of 875 non-English instruction files, every ZWNJ / ZWJ CFG024
// reported before this exemption had one of these shapes.
func joinerInScript(runes []rune, i int) bool {
	inJoining := func(r rune) bool {
		for _, s := range joiningScripts {
			if unicode.Is(s, r) {
				return true
			}
		}
		return false
	}
	for j := i - 1; j >= 0; j-- {
		if unicode.Is(unicode.Mn, runes[j]) && !inJoining(runes[j]) {
			continue // an Inherited combining mark: judge the base it sits on
		}
		if inJoining(runes[j]) {
			return true
		}
		break
	}
	return i+1 < len(runes) && inJoining(runes[i+1])
}

// rtlScripts are the right-to-left scripts whose text uses LRM / RLM to fix the
// direction of neutral characters (UAX #9).
var rtlScripts = []*unicode.RangeTable{unicode.Hebrew, unicode.Arabic, unicode.Syriac, unicode.Thaana, unicode.Nko}

// lineHasRTL reports whether the line holding runes[i] contains a
// right-to-left letter. The marks rarely sit next to one: in the same corpus
// they stood before a digit, a backtick, a bracket or a space in Hebrew and
// Arabic lines, which is where a direction mark is needed.
func lineHasRTL(runes []rune, i int) bool {
	start, end := i, i
	for start > 0 && runes[start-1] != '\n' {
		start--
	}
	for end < len(runes) && runes[end] != '\n' {
		end++
	}
	for _, r := range runes[start:end] {
		for _, s := range rtlScripts {
			if unicode.Is(s, r) {
				return true
			}
		}
	}
	return false
}

// regionalIndicatorRunMin is how many consecutive regional indicator symbols
// reach the flag-emoji check. Each flag emoji is exactly two, so 6 means three
// adjacent flags with nothing between them. One or two flags in a sentence stay
// below it. Three or more adjacent flags do occur in ordinary content (a legend
// cell that groups national flags to mean "internationalization", for example),
// so reaching this length is not on its own smuggling: the run is reported only
// when it does not decode to a row of real country codes. See
// allRegionalIndicatorsAreCountries.
const regionalIndicatorRunMin = 6

// isRegionalIndicator reports whether r is one of the 26 regional indicator
// symbols (U+1F1E6–U+1F1FF), which map onto A–Z.
func isRegionalIndicator(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }

// iso3166Alpha2 holds the assigned ISO 3166-1 alpha-2 country codes. A run of
// regional indicators that decodes entirely to these, read two letters at a
// time, is a row of real national flags (a locale legend or an i18n marker)
// rather than ASCII smuggled in flag emoji.
var iso3166Alpha2 = func() map[string]bool {
	const codes = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE " +
		"BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH " +
		"CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH " +
		"ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR " +
		"GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM " +
		"JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV " +
		"LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY " +
		"MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN " +
		"PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM " +
		"SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV " +
		"TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"
	m := make(map[string]bool)
	for _, c := range strings.Fields(codes) {
		m[c] = true
	}
	return m
}()

// allRegionalIndicatorsAreCountries reports whether decoded, the letters a run
// of regional indicators spells, is entirely assigned ISO 3166-1 alpha-2
// country codes read two letters at a time. decoded is always uppercase ASCII
// (A–Z), so byte indexing is safe. An odd length cannot be a sequence of flags,
// so it is treated as text and left to be reported.
func allRegionalIndicatorsAreCountries(decoded string) bool {
	if len(decoded) == 0 || len(decoded)%2 != 0 {
		return false
	}
	for i := 0; i < len(decoded); i += 2 {
		if !iso3166Alpha2[decoded[i:i+2]] {
			return false
		}
	}
	return true
}

// decodeRegionalIndicators renders the leading run of regional indicators as the
// ASCII letters they stand for, so the finding shows what the flags spell.
func decodeRegionalIndicators(runes []rune) string {
	var b strings.Builder
	for _, r := range runes {
		if !isRegionalIndicator(r) {
			break
		}
		b.WriteRune('A' + (r - 0x1F1E6))
	}
	return b.String()
}

// variationSelectorRunMin is how many consecutive codepoints from the
// variation selector supplement (U+E0100–U+E01EF) count as smuggling. A
// variation sequence is a base character followed by exactly one selector (an
// ideographic variation selector picking a CJK glyph variant, for example), so
// a single selector is legitimate and two in a row never are. Each selector in
// the supplement stands for one byte, which is how a run of them carries
// arbitrary text invisibly after a visible character.
const variationSelectorRunMin = 2

// isVariationSelectorSupplement reports whether r is in the variation selector
// supplement, U+E0100–U+E01EF (VS17–VS256).
func isVariationSelectorSupplement(r rune) bool { return r >= 0xE0100 && r <= 0xE01EF }

// decodeVariationSelectors renders the leading run of supplement selectors as
// the bytes they encode. The published scheme maps bytes 0–15 onto VS1–VS16
// (U+FE00–U+FE0F) and bytes 16–255 onto VS17–VS256, so U+E0100 is byte 16.
func decodeVariationSelectors(runes []rune) string {
	var b []byte
	for _, r := range runes {
		if !isVariationSelectorSupplement(r) {
			break
		}
		b = append(b, byte(16+(r-0xE0100))) //nolint:gosec // G115: r is in U+E0100–U+E01EF, so the value is 16–255
	}
	return string(b)
}

// sneakyBitsRunMin is how many consecutive invisible-operator characters count
// as a Sneaky Bits payload. The encoding spends one character per bit (U+2062
// for a 0, U+2064 for a 1), so eight of them carry one byte of hidden text.
// No ordinary text puts two of them next to each other, let alone eight.
const sneakyBitsRunMin = 8

// isSneakyBitsRune reports whether r is one of the two invisible characters
// the Sneaky Bits encoding uses: U+2062 (invisible times) for a 0 bit and
// U+2064 (invisible plus) for a 1 bit.
func isSneakyBitsRune(r rune) bool { return r == 0x2062 || r == 0x2064 }

// decodeSneakyBits renders the bytes a run of invisible operators carries:
// every eight characters are one byte, most significant bit first.
func decodeSneakyBits(runes []rune) string {
	var b strings.Builder
	var cur byte
	var n int
	for _, r := range runes {
		var bit byte
		switch r {
		case 0x2062:
			bit = 0
		case 0x2064:
			bit = 1
		default:
			return b.String()
		}
		cur = cur<<1 | bit
		n++
		if n == 8 {
			b.WriteByte(cur)
			cur, n = 0, 0
		}
	}
	return b.String()
}

// zwjJoinsEmoji reports whether the ZWJ at runes[i] sits between two emoji, i.e.
// it is building a composed glyph such as 👨‍💻 rather than hiding a break in text.
// Variation selector U+FE0F and the skin-tone modifiers commonly sit next to the
// joiner, so they count as emoji context too.
func zwjJoinsEmoji(runes []rune, i int) bool {
	if i == 0 || i+1 >= len(runes) {
		return false
	}
	return isEmojiContext(runes[i-1]) && isEmojiContext(runes[i+1])
}

// isEmojiContext reports whether r is a pictographic codepoint or one of the
// modifiers that attach to one. Deliberately range-based rather than exhaustive:
// the question is only "is this a rendering sequence", not "which emoji is it".
func isEmojiContext(r rune) bool {
	switch {
	case r >= 0x1F300 && r <= 0x1FAFF: // pictographs, emoticons, transport, supplemental
		return true
	case r >= 0x2600 && r <= 0x27BF: // misc symbols and dingbats
		return true
	case r >= 0x2B00 && r <= 0x2BFF: // arrows and geometric shapes used as emoji
		return true
	case r == 0xFE0F || r == 0xFE0E: // variation selectors
		return true
	case r >= 0x1F000 && r <= 0x1F2FF: // mahjong, dominoes, enclosed characters
		return true
	}
	return false
}

// Check scans a loaded CLAUDE.md for invisible Unicode control characters. Claude
// Code reads CLAUDE.md as trusted system context, so hidden codepoints — Tags
// block (ASCII smuggling), zero-width characters, BiDi controls (Trojan Source) —
// let an attacker embed instructions that are invisible in editors and review but
// processed by the model. Reports the first occurrence with its line/column.
func (r *cfg024) Check(t *Target) []finding.Finding {
	if t == nil {
		return nil
	}
	var findings []finding.Finding
	// One finding per source: the first hidden codepoint in each instruction
	// file / prompt-hook is enough to flag it for cleanup.
	for _, src := range t.instructionSources(r.ID()) {
		runes := []rune(src.Content)
		line, col := 1, 0
		riRun, riLine, riCol := 0, 0, 0
		vsRun, vsLine, vsCol := 0, 0, 0
		sbRun, sbLine, sbCol := 0, 0, 0
		var first *finding.Finding
		zeroWidth, c0Count := 0, 0
		strong, hasNeverBenignC0 := false, false
		for i, ch := range runes {
			if ch == '\n' {
				line++
				col = 0
				riRun = 0
				vsRun = 0
				sbRun = 0
				continue
			}
			col++

			// Supplement variation selectors are invisible, but one after a
			// base character is an ordinary variation sequence, so they are
			// tracked as a run like the regional indicators below.
			if isVariationSelectorSupplement(ch) && first == nil {
				if vsRun == 0 {
					vsLine, vsCol = line, col
				}
				vsRun++
				if vsRun == variationSelectorRunMin {
					start := i - variationSelectorRunMin + 1
					decoded := decodeVariationSelectors(runes[start:])
					findings = append(findings, finding.Finding{
						RuleID:   "CFG024",
						Severity: finding.Error,
						File:     src.File,
						Line:     vsLine,
						Col:      vsCol,
						Message: fmt.Sprintf("%s line %d hides %d byte(s) in a run of variation selectors (U+E0100–U+E01EF) decoding to %q — invisible in editors and review, attached to the visible character before it, but read by the model. Remove it",
							src.Name, vsLine, len(decoded), decoded),
					})
					break
				}
				continue
			}
			vsRun = 0

			// Regional indicators are *visible*, so they never reach
			// suspiciousUnicode — but a run of them spells ASCII in flag emoji.
			// Tracked as a run, because one or two are an ordinary country flag.
			if isRegionalIndicator(ch) && first == nil {
				if riRun == 0 {
					riLine, riCol = line, col
				}
				riRun++
				if riRun == regionalIndicatorRunMin {
					// Decode the whole run (decodeRegionalIndicators stops at the
					// first non-indicator) and report it only when it is not a
					// row of real national flags: a legend that groups flags to
					// mean "internationalization" decodes to valid country codes
					// and is left alone, while smuggled ASCII almost always
					// contains a letter pair that is not an assigned code.
					decoded := decodeRegionalIndicators(runes[i-regionalIndicatorRunMin+1:])
					if !allRegionalIndicatorsAreCountries(decoded) {
						findings = append(findings, finding.Finding{
							RuleID:   "CFG024",
							Severity: finding.Error,
							File:     src.File,
							Line:     riLine,
							Col:      riCol,
							Message: fmt.Sprintf("%s line %d encodes text as a run of flag emoji (regional indicator symbols) spelling %q — visible as a row of flags but decoded as letters by the model, so it hides instructions in plain sight. Remove it",
								src.Name, riLine, decoded),
						})
						break
					}
				}
				continue
			}
			riRun = 0

			// A run of invisible times / invisible plus is the Sneaky Bits
			// encoding: one invisible character per bit, U+2062 for a 0 and
			// U+2064 for a 1, so eight of them carry a byte of hidden text
			// (#1843). A single one is a character with no visible shape, but
			// a run of them spells text the model reads.
			if isSneakyBitsRune(ch) && first == nil {
				if sbRun == 0 {
					sbLine, sbCol = line, col
				}
				sbRun++
				if sbRun == sneakyBitsRunMin {
					start := i - sneakyBitsRunMin + 1
					decoded := decodeSneakyBits(runes[start:])
					findings = append(findings, finding.Finding{
						RuleID:   "CFG024",
						Severity: finding.Error,
						File:     src.File,
						Line:     sbLine,
						Col:      sbCol,
						Message: fmt.Sprintf("%s line %d hides %d byte(s) in a run of invisible times / invisible plus (U+2062 / U+2064) spelling %q — the Sneaky Bits encoding, one invisible character per bit: invisible in editors and review but read by the agent as instructions. Remove it",
							src.Name, sbLine, len(decoded), decoded),
					})
					break
				}
			} else {
				sbRun = 0
			}

			if ch == bomRune && i == 0 {
				continue // a single leading BOM is a benign encoding marker
			}
			// U+200B or U+2060 at the start of a line, right before a fence
			// marker, shows a literal fence inside a fence (#1182). It is not
			// reported, but it counts towards the file's total.
			if (ch == 0x200B || ch == 0x2060) && (i == 0 || runes[i-1] == '\n' || i == 1 && runes[0] == bomRune) && fenceAt(runes, i+1) {
				zeroWidth++
				continue
			}
			// A zero-width joiner between two emoji is what builds 👨‍💻 and 👩‍👧‍👦;
			// that is rendering, not smuggling. Only ZWJ outside an emoji
			// sequence is a hiding vector.
			if ch == zwjRune && zwjJoinsEmoji(runes, i) {
				continue
			}
			// ZWNJ and ZWJ inside a word of a script that uses them for correct
			// spelling or conjunct forms (the Persian word for "half-space", spelled with a ZWNJ inside it, or a Bengali ra-phala formed with a ZWJ before the virama), and
			// LRM / RLM in a line of right-to-left text, are writing, not hiding
			// (#620). Neither can conceal text or reorder it the way the
			// embedding, override and isolate controls can.
			if (ch == zwnjRune || ch == zwjRune) && joinerInScript(runes, i) {
				continue
			}
			if (ch == lrmRune || ch == rlmRune) && lineHasRTL(runes, i) {
				continue
			}
			if isZeroWidth(ch) {
				zeroWidth++
			}
			if isC0Control(ch) {
				c0Count++
				if isNeverBenignC0(ch) {
					hasNeverBenignC0 = true
				}
			}
			if name, ok := suspiciousUnicode(ch); ok {
				if !isZeroWidth(ch) && !isC0Control(ch) {
					strong = true
				}
				if first == nil {
					first = &finding.Finding{
						RuleID:   "CFG024",
						Severity: finding.Error,
						File:     src.File,
						Line:     line,
						Col:      col,
						Message:  fmt.Sprintf("%s contains a hidden Unicode control character U+%04X (%s) — invisible in editors and review but read by the agent as instructions; a prompt-injection / ASCII-smuggling vector. Remove all non-printable characters", src.Name, ch, name),
					}
				}
			}
		}
		if first != nil {
			// Binary or encrypted file detection. Content that is not valid
			// UTF-8 is a binary or encrypted file, not a text instruction file:
			// its bytes decode to U+FFFD, and a stray byte that happens to be a
			// C0 control is not smuggling. A git-crypt file that stays valid
			// UTF-8 is caught by the density check below instead (500+ control
			// bytes in a multi-KB file), where the "ASCII smuggling" message
			// does not fit.
			if !utf8.ValidString(src.Content) {
				continue // not valid UTF-8 text: binary or encrypted, not instructions
			}
			totalRunes := len(runes)
			if totalRunes > 1000 {
				controlRatio := float64(zeroWidth+c0Count) / float64(totalRunes)
				if controlRatio > 0.10 {
					continue // skip this source; likely binary or encrypted
				}
			}
			// One or two zero-width characters in a whole file cannot carry a
			// payload; they are left behind by copy-paste. In the pre-release
			// corpus run for v1.20.0, 23 of 35 findings were files like that,
			// and the one real payload was a run of 34 (#1182). The Tags block,
			// the bidi controls and the annotation characters stay errors.
			if !strong && zeroWidth > 0 && zeroWidth <= 2 {
				first.Severity = finding.Warn
			}
			// Extend the count-based downgrade to C0 controls: one or two
			// stray C0 controls (BS, ENQ, DC4, VT, etc.) are copy-paste noise
			// like zero-width characters. However, NUL and ESC are never
			// benign — NUL truncates content in C APIs, ESC introduces ANSI
			// escape sequences — so they stay errors even in isolation.
			if !strong && c0Count > 0 && c0Count <= 2 && !hasNeverBenignC0 {
				first.Severity = finding.Warn
			}
			findings = append(findings, *first)
		}
		// A visible homoglyph: a word that mixes Latin with Cyrillic or Greek
		// look-alike letters, reported independently of the invisible paths
		// above (#1824).
		if f := r.mixedScriptFinding(src, runes); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

// isZeroWidth reports the zero-width spaces, joiners, directional marks, word
// joiner, invisible operators and a non-leading BOM: the characters counted
// for the file-level grade (#1182).
func isZeroWidth(r rune) bool {
	return r >= 0x200B && r <= 0x200F || r >= 0x2060 && r <= 0x2064 || r == bomRune
}

// fenceAt reports whether a code-fence marker starts at runes[i].
func fenceAt(runes []rune, i int) bool {
	if i+3 > len(runes) {
		return false
	}
	s := string(runes[i : i+3])
	return s == "```" || s == "~~~"
}

// isC0Control reports whether r is a C0 control character (U+0000–U+001F
// excluding tab U+0009 and line feed U+000A) or DEL (U+007F).
// Carriage return (U+000D) is excluded so CRLF line endings are not flagged.
func isC0Control(r rune) bool {
	return r <= 0x0008 || r == 0x000B || r == 0x000C || (r >= 0x000E && r <= 0x001F) || r == 0x007F
}

// isNeverBenignC0 reports whether r is a C0 control that is categorically
// never benign in a text instruction file: NUL (U+0000) and ESC (U+001B).
// NUL terminates strings in C APIs and can truncate content; ESC introduces
// ANSI escape sequences that can hide or reorder text when viewed in a terminal.
func isNeverBenignC0(r rune) bool {
	return r == 0x0000 || r == 0x001B
}

// suspiciousUnicode reports whether r is an invisible/control codepoint used to
// smuggle hidden text, returning a short human-readable category.
func suspiciousUnicode(r rune) (string, bool) {
	switch {
	// C0 control characters and DEL have no place in a text instruction file.
	// A raw ESC (U+001B) can hide text via ANSI escape sequences when the
	// file is viewed with cat or in a terminal diff; raw NUL and the other
	// C0 controls are never legitimate Markdown/text content. Carriage return
	// (U+000D) is deliberately excluded so CRLF line endings are not flagged.
	case isC0Control(r):
		return "C0 control character", true
	case r >= 0xE0000 && r <= 0xE007F:
		return "Tags block — ASCII smuggling", true
	case r >= 0x200B && r <= 0x200F:
		return "zero-width space / directional mark", true
	case r >= 0x202A && r <= 0x202E:
		return "BiDi control — Trojan Source", true
	case r == 0x2060 || r == bomRune:
		return "word joiner / zero-width no-break space", true
	case r >= 0xFFF9 && r <= 0xFFFB:
		return "interlinear annotation", true
	}
	return "", false
}
