package passwdrules

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

// foldExtra folds letters that NFKD does not decompose.
var foldExtra = map[rune]string{
	'œ': "oe", 'æ': "ae", 'ø': "o", 'ł': "l", 'đ': "d", 'ð': "d",
	'þ': "th", 'ħ': "h", 'ı': "i", 'ŧ': "t",
}

// normalize returns the comparison form of s: case-folded, NFKD, without
// combining marks, with remaining ligatures folded (Œuf -> oeuf, Ｆ -> f).
func normalize(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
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

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// leetTable maps leet characters to the letters they may stand for.
var leetTable = map[rune]string{
	'0': "o", '1': "il", '2': "z", '3': "e", '4': "a",
	'5': "s", '6': "g", '7': "t", '8': "b", '9': "g",
	'@': "a", '$': "s", '!': "i", '|': "il", '+': "t",
	'(': "c", '<': "c",
}

// candidates returns r and the letters it may stand for.
func candidates(r rune) string {
	return string(r) + leetTable[r]
}

// deleet replaces leet characters with their first letter, or with "l"
// for 1 and | when oneAsL is set.
func deleet(s string, oneAsL bool) string {
	return strings.Map(func(r rune) rune {
		if oneAsL && (r == '1' || r == '|') {
			return 'l'
		}
		if l, ok := leetTable[r]; ok {
			return rune(l[0])
		}
		return r
	}, s)
}

// stripSeparators removes non-letters that are not leet characters.
func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if _, leet := leetTable[r]; !unicode.IsLetter(r) && !leet {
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
