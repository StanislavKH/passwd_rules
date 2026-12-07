package passwdrules

import (
	"math"
	"unicode"
)

var strengthLabels = [...]string{"very_weak", "weak", "fair", "strong", "very_strong"}

// strengthThresholds are the entropy bits needed for scores 1..4.
var strengthThresholds = [...]float64{25, 35, 50, 65}

const (
	patternRunBits = 5  // cost of choosing a pattern run
	minScoreWord   = 3  // shortest word used by the estimate
	wordCaseBits   = 1  // capitalization of a word
	otherLetters   = 32 // pool size for letters outside a-z
)

var (
	yearBits      = math.Log2(200)           // 1900-2099
	dateBits      = math.Log2(31 * 12 * 200) // day, month, 4-digit year
	shortDateBits = math.Log2(31 * 12 * 100) // day, month, 2-digit year
)

// Strength is a heuristic estimate of how hard a password is to guess.
// Common passwords score 0; passwords failing the pattern, dictionary or
// username rule score at most 1.
type Strength struct {
	Score       int     `json:"score"` // 0..4
	Label       string  `json:"label"` // very_weak, weak, fair, strong, very_strong
	EntropyBits float64 `json:"entropy_bits"`
}

// estimateStrength returns the entropy of the cheapest way to build the
// password from single characters, pattern runs, years, dates, dictionary
// words (cost by frequency rank) and repeated parts. With fast, only
// characters are counted.
func estimateStrength(password string, dict Dictionary, fast bool) float64 {
	bitsPerChar := math.Log2(float64(charPool(password)))
	s := []rune(normalize(password))
	if fast || len(s) == 0 {
		return float64(len(s)) * bitsPerChar
	}

	e := &estimator{bitsPerChar: bitsPerChar, memo: map[string]float64{}}
	if wd, _ := dict.(*WordDictionary); wd.Len() > 0 {
		e.dict = wd
	}
	return e.cost(s, true)
}

type estimator struct {
	bitsPerChar float64
	dict        *WordDictionary
	memo        map[string]float64 // cost of repeated blocks
}

// cost returns the cheapest bits for s. Repeated parts are only searched
// when repeats is set, so blocks are not searched again.
func (e *estimator) cost(s []rune, repeats bool) float64 {
	n := len(s)
	var leet []rune
	if e.dict != nil {
		leet = []rune(deleet(string(s), false))
	}

	c := make([]float64, n+1) // c[i]: cheapest bits for s[i:]
	for i := n - 1; i >= 0; i-- {
		best := e.bitsPerChar + c[i+1]
		if p := max(repeatRun(s, i), sequenceRun(s, i), keyboardRun(s, i)); p >= minPatternRun {
			for l := minPatternRun; l <= p; l++ {
				best = min(best, math.Log2(float64(l))+patternRunBits+c[i+l])
			}
		}
		if isYearAt(s, i) {
			best = min(best, yearBits+c[i+4])
		}
		for _, d := range datesAt(s, i) {
			best = min(best, d.bits+c[i+d.len])
		}
		if e.dict != nil {
			for _, src := range [][]rune{s, leet} {
				for _, w := range e.dict.wordsAt(src, i) {
					best = min(best, wordBits(w.rank)+c[i+w.len])
				}
			}
		}
		for k := minScoreWord; repeats && 2*k <= n-i; k++ {
			r := repeatsAt(s, i, k)
			if r < 2 || !primitive(s[i:i+k]) {
				continue
			}
			block := e.blockCost(s[i : i+k])
			for m := 2; m <= r; m++ {
				best = min(best, block+math.Log2(float64(m))+c[i+m*k])
			}
		}
		c[i] = best
	}
	return c[0]
}

// blockCost returns the memoized cost of a repeated block.
func (e *estimator) blockCost(b []rune) float64 {
	key := string(b)
	if v, ok := e.memo[key]; ok {
		return v
	}
	v := e.cost(b, false)
	e.memo[key] = v
	return v
}

// primitive reports whether b is not itself a repetition of a shorter block.
func primitive(b []rune) bool {
	for p := 1; p <= len(b)/2; p++ {
		if len(b)%p == 0 && repeatsAt(b, 0, p) == len(b)/p {
			return false
		}
	}
	return true
}

// repeatsAt returns how many times s[i:i+k] repeats consecutively from i.
func repeatsAt(s []rune, i, k int) int {
	r := 1
	for j := i + k; j+k <= len(s); j += k {
		for x := 0; x < k; x++ {
			if s[j+x] != s[i+x] {
				return r
			}
		}
		r++
	}
	return r
}

type dateMatch struct {
	len  int
	bits float64
}

// datesAt returns the dates starting at s[i]: ddmmyyyy, mmddyyyy, yyyymmdd,
// ddmmyy, mmddyy, yymmdd, and the same with "/", "-", "." or "_" between
// parts ("05/12/1990", "1990-12-05", "5.12.90").
func datesAt(s []rune, i int) []dateMatch {
	var out []dateMatch
	digits := 0
	for i+digits < len(s) && digits < 8 && isDigit(s[i+digits]) {
		digits++
	}
	if digits >= 8 && (validDate(s[i:i+8], [3]int{2, 2, 4}, false) || validDate(s[i:i+8], [3]int{4, 2, 2}, false)) {
		out = append(out, dateMatch{8, dateBits})
	}
	if digits >= 6 && validDate(s[i:i+6], [3]int{2, 2, 2}, false) {
		out = append(out, dateMatch{6, shortDateBits})
	}

	for _, sizes := range [][3]int{{2, 2, 4}, {1, 2, 4}, {2, 1, 4}, {1, 1, 4}, {4, 2, 2}, {4, 1, 1}, {4, 1, 2}, {4, 2, 1}, {2, 2, 2}, {1, 2, 2}, {2, 1, 2}, {1, 1, 2}} {
		l := sizes[0] + sizes[1] + sizes[2] + 2
		if i+l > len(s) {
			continue
		}
		part := s[i : i+l]
		sep := part[sizes[0]]
		if !isDateSep(sep) || part[sizes[0]+1+sizes[1]] != sep {
			continue
		}
		if !validDate(part, sizes, true) {
			continue
		}
		if i+l < len(s) && isDigit(s[i+l]) {
			continue // part of a longer number
		}
		bits := dateBits
		if sizes[0] != 4 && sizes[2] == 2 {
			bits = shortDateBits
		}
		out = append(out, dateMatch{l, bits})
	}
	return out
}

func isDateSep(r rune) bool { return r == '/' || r == '-' || r == '.' || r == '_' }

// validDate reports whether s holds a valid date with parts of the given
// sizes, in day-month-year, month-day-year or year-month-day order.
func validDate(s []rune, sizes [3]int, sep bool) bool {
	parts := make([]int, 3)
	pos := 0
	for k, size := range sizes {
		v := 0
		for _, r := range s[pos : pos+size] {
			if !isDigit(r) {
				return false
			}
			v = v*10 + int(r-'0')
		}
		parts[k] = v
		pos += size
		if sep {
			pos++
		}
	}
	day := func(d int) bool { return d >= 1 && d <= 31 }
	month := func(m int) bool { return m >= 1 && m <= 12 }
	year := func(y, size int) bool { return size == 2 || (y >= 1900 && y <= 2099) }

	if sizes[0] == 4 {
		return year(parts[0], 4) && month(parts[1]) && day(parts[2])
	}
	if !year(parts[2], sizes[2]) {
		return false
	}
	if day(parts[0]) && month(parts[1]) || month(parts[0]) && day(parts[1]) {
		return true
	}
	// yymmdd
	return !sep && sizes == [3]int{2, 2, 2} && month(parts[1]) && day(parts[2])
}

// isYearAt reports whether s[i:i+4] is a year from 1900 to 2099.
func isYearAt(s []rune, i int) bool {
	if i+4 > len(s) {
		return false
	}
	for _, r := range s[i : i+4] {
		if !isDigit(r) {
			return false
		}
	}
	return (s[i] == '1' && s[i+1] == '9') || (s[i] == '2' && s[i+1] == '0')
}

// charPool returns the size of the character classes used.
func charPool(password string) int {
	var lower, upper, digit, sym, other bool
	for _, r := range password {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case isDigit(r):
			digit = true
		case unicode.IsLetter(r):
			other = true
		default:
			sym = true
		}
	}
	pool := 0
	for _, c := range []struct {
		on   bool
		size int
	}{{lower, 26}, {upper, 26}, {digit, 10}, {sym, len(symbols)}, {other, otherLetters}} {
		if c.on {
			pool += c.size
		}
	}
	return max(pool, 1)
}

type wordMatch struct{ len, rank int }

// wordsAt returns the words starting at s[i].
func (d *WordDictionary) wordsAt(s []rune, i int) []wordMatch {
	var out []wordMatch
	for l := minScoreWord; l <= d.maxLen && i+l <= len(s); l++ {
		if rank, ok := d.words[string(s[i:i+l])]; ok {
			out = append(out, wordMatch{l, rank})
		}
	}
	return out
}

// wordBits returns the cost of a word with the given frequency rank.
func wordBits(rank int) float64 {
	return math.Log2(float64(rank+2)) + wordCaseBits
}

// newStrength maps entropy bits to a score, capped at maxScore.
func newStrength(bits float64, maxScore int) Strength {
	score := len(strengthThresholds)
	for i, t := range strengthThresholds {
		if bits < t {
			score = i
			break
		}
	}
	score = min(score, maxScore)
	return Strength{
		Score:       score,
		Label:       strengthLabels[score],
		EntropyBits: math.Round(bits*10) / 10,
	}
}
