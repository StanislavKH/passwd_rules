package passwdrules

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

// foldExtra maps Latin letters that NFKD does not decompose into a base
// letter plus a combining mark (œ, æ, ø, ł, ...).
var foldExtra = map[rune]string{
	'œ': "oe", 'æ': "ae", 'ø': "o", 'ł': "l", 'đ': "d", 'ð': "d",
	'þ': "th", 'ħ': "h", 'ı': "i", 'ŧ': "t",
}

// Normalize returns the canonical comparison form of s:
//   - Unicode case folding (É→é, ß→ss, İ→i̇),
//   - NFKD decomposition (fullwidth Ｆ→F, ligature ﬁ→fi, é→e+◌́),
//   - combining marks removed (á→a, ñ→n, ç→c),
//   - remaining non-decomposable letters folded (œ→oe, æ→ae, ø→o, ł→l).
//
// Both passwords and dictionary words/usernames must go through
// Normalize before they are compared. Safe for concurrent use.
func Normalize(s string) string {
	// Transformers are stateful: build a new chain per call.
	t := transform.Chain(cases.Fold(), norm.NFKD, runes.Remove(runes.In(unicode.Mn)))
	out, _, err := transform.String(t, s)
	if err != nil {
		out = strings.ToLower(s)
	}

	var b strings.Builder
	b.Grow(len(out))
	for _, r := range out {
		if f, ok := foldExtra[r]; ok {
			b.WriteString(f)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// leetTable maps substitution characters to the letters they commonly
// stand for. A character may stand for more than one letter.
var leetTable = map[rune]string{
	'0': "o",
	'1': "il",
	'2': "z",
	'3': "e",
	'4': "a",
	'5': "s",
	'6': "g",
	'7': "t",
	'8': "b",
	'9': "g",
	'@': "a",
	'$': "s",
	'!': "i",
	'|': "il",
	'+': "t",
	'(': "c",
	'<': "c",
}

// candidates returns the set of letters a normalized rune may represent:
// the rune itself plus any leet-speak meanings.
func candidates(r rune) string {
	if l, ok := leetTable[r]; ok {
		return string(r) + l
	}
	return string(r)
}

// isSeparator reports whether r is a non-letter character that has no
// leet meaning and is therefore treated as a word separator.
func isSeparator(r rune) bool {
	if unicode.IsLetter(r) {
		return false
	}
	_, leet := leetTable[r]
	return !leet
}

// stripSeparators removes separator characters (- _ . space ...) but keeps
// characters that may be leet substitutions.
func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if isSeparator(r) {
			return -1
		}
		return r
	}, s)
}

// lettersOnly removes everything that is not a letter.
func lettersOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) {
			return r
		}
		return -1
	}, s)
}

// deleet maps every rune to its first leet meaning (or itself).
func deleet(s string) string {
	return deleetWith(s, false)
}
