package passwdrules

// keyboardRows are keyboard runs, also checked reversed.
var keyboardRows = []string{
	// QWERTY
	"`1234567890-=",
	"~!@#$%^&*()_+",
	"qwertyuiop[]\\",
	"asdfghjkl;'",
	"zxcvbnm,./",
	// AZERTY
	"azertyuiop",
	"qsdfghjklm",
	"wxcvbn,;:!",
	// QWERTZ
	"qwertzuiop",
	"yxcvbnm",
	// columns and interleaved rows
	"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
	"1q2w3e4r5t6y7u8i9o0p",
	"q1w2e3r4t5y6u7i8o9p0",
}

var keyboardRuns = func() [][]rune {
	out := make([][]rune, 0, 2*len(keyboardRows))
	for _, row := range keyboardRows {
		out = append(out, []rune(row), []rune(reverse(row)))
	}
	return out
}()

const (
	minPatternRun   = 3 // shortest pattern run
	maxRepeatBlock  = 4 // longest repeated block, e.g. "1a2b"
	maxUncoveredPat = 2 // characters allowed outside patterns
)

// isPatternPassword reports whether the password is keyboard runs, repeats
// and sequences of 3+ characters, with at most 2 other characters:
// "Qwerty123!", "aaaaaaa1", "1q2w3e4r". Patterns inside random text do not
// count: "Gq7#asdf!Lm".
func isPatternPassword(password string) bool {
	s := []rune(normalize(password))
	covered := make([]bool, len(s))
	for i := range s {
		if l := max(repeatRun(s, i), sequenceRun(s, i), keyboardRun(s, i)); l >= minPatternRun {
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
	return c >= minPatternRun && len(s)-c <= maxUncoveredPat
}

// repeatRun returns the length of a block repeated 3+ times at s[i], or 0.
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

// sequenceRun returns the length of an ascending or descending run of
// letters or digits at s[i] ("abc", "4321"), or 0.
func sequenceRun(s []rune, i int) int {
	if i+1 >= len(s) || !isSeqRune(s[i]) {
		return 0
	}
	d := s[i+1] - s[i]
	if d != 1 && d != -1 {
		return 0
	}
	j := i + 1
	for j < len(s) && isSeqRune(s[j]) && isDigit(s[i]) == isDigit(s[j]) && s[j]-s[j-1] == d {
		j++
	}
	return j - i
}

func isSeqRune(r rune) bool { return (r >= 'a' && r <= 'z') || isDigit(r) }

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// keyboardRun returns the length of the longest keyboard run at s[i].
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
