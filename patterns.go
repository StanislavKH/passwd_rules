package passwdrules

import "unicode/utf8"

// keyboardRows are keyboard runs checked by the pattern rule (normalized,
// lower case). Each row is also checked reversed.
var keyboardRows = []string{
	// QWERTY (en, es)
	"`1234567890-=",
	"~!@#$%^&*()_+",
	"qwertyuiop[]\\",
	"asdfghjkl;'",
	"zxcvbnm,./",
	// AZERTY (fr)
	"azertyuiop",
	"qsdfghjklm",
	"wxcvbn,;:!",
	// QWERTZ
	"qwertzuiop",
	"yxcvbnm",
	// Columns: 1qaz 2wsx 3edc ...
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
	// Number row and top row interleaved: 1q2w3e..., q1w2e3...
	"1q2w3e4r5t6y7u8i9o0p",
	"q1w2e3r4t5y6u7i8o9p0",
}

var keyboardRuns = func() [][]rune {
	out := make([][]rune, 0, 2*len(keyboardRows))
	for _, row := range keyboardRows {
		r := []rune(row)
		out = append(out, r, []rune(reverse(row)))
	}
	return out
}()

const (
	minPatternRun   = 3 // shortest run counted as a pattern
	maxRepeatBlock  = 4 // longest repeated block: "abab", "1a2b1a2b"
	maxUncoveredPat = 2 // chars outside patterns still treated as padding
)

// isPatternPassword reports whether password is (almost) entirely made of
// predictable patterns:
//   - keyboard runs: qwerty, asdf, 1qaz2wsx, 1q2w3e4r, azerty, !@#$
//     (also reversed),
//   - repeated characters or blocks: aaaa, 1111, ababab, xk9#xk9#xk9#,
//   - sequences: abcd, 1234, 9876, zyx.
//
// Runs of at least 3 characters are counted; at most two characters may be
// outside them ("qwerty1!", "Qwerty123!" and "aaaaaaa1" are patterns).
// A pattern inside an otherwise random password does not count
// ("Gq7#asdf!Lm" passes).
func isPatternPassword(password string) bool {
	s := []rune(Normalize(password))
	n := len(s)
	covered := make([]bool, n)
	for i := 0; i < n; i++ {
		l := max(repeatRun(s, i), sequenceRun(s, i), keyboardRun(s, i))
		if l >= minPatternRun {
			for j := i; j < i+l; j++ {
				covered[j] = true
			}
		}
	}
	c := 0
	for _, ok := range covered {
		if ok {
			c++
		}
	}
	return c >= minPatternRun && n-c <= maxUncoveredPat
}

// repeatRun returns the length of the repeated-block run starting at i
// ("aaa", "ababab"), or 0. A block of length k must repeat at least 3 times.
func repeatRun(s []rune, i int) int {
	best := 0
	for k := 1; k <= maxRepeatBlock; k++ {
		j := i + k
		for j < len(s) && s[j] == s[j-k] {
			j++
		}
		if l := j - i; l >= 3*k && l > best {
			best = l
		}
	}
	return best
}

// sequenceRun returns the length of the ascending or descending sequence of
// letters or digits starting at i ("abc", "4321"), or 0.
func sequenceRun(s []rune, i int) int {
	if i+1 >= len(s) || !isSeqRune(s[i]) {
		return 0
	}
	d := s[i+1] - s[i]
	if d != 1 && d != -1 {
		return 0
	}
	j := i + 1
	for j < len(s) && isSeqRune(s[j]) && sameSeqClass(s[i], s[j]) && s[j]-s[j-1] == d {
		j++
	}
	return j - i
}

func isSeqRune(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') }

func sameSeqClass(a, b rune) bool { return (a >= '0' && a <= '9') == (b >= '0' && b <= '9') }

// keyboardRun returns the length of the longest keyboard run starting at i.
func keyboardRun(s []rune, i int) int {
	best := 0
	for _, row := range keyboardRuns {
		for p, r := range row {
			if r != s[i] {
				continue
			}
			l := 0
			for i+l < len(s) && p+l < len(row) && s[i+l] == row[p+l] {
				l++
			}
			best = max(best, l)
		}
	}
	return best
}

// runeLen returns the number of characters in s.
func runeLen(s string) int { return utf8.RuneCountInString(s) }
