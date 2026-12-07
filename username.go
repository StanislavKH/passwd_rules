package passwdrules

import "unicode/utf8"

// containsUsername reports whether password contains username or a variation
// of it: case, accents, leet, separators, reversal or a one-character edit.
// Usernames shorter than minLen only match exactly.
func containsUsername(password, username string, minLen int) bool {
	u := normalize(username)
	if u == "" {
		return false
	}
	p := normalize(password)

	pVariants := uniq(p, stripSeparators(p), lettersOnly(p))
	uVariants := uniq(u, stripSeparators(u))
	for _, uv := range append([]string(nil), uVariants...) {
		uVariants = uniq(append(uVariants, reverse(uv))...)
	}

	if utf8.RuneCountInString(u) < minLen {
		for _, pv := range pVariants {
			for _, uv := range uVariants {
				if fuzzyEqual(pv, uv) {
					return true
				}
			}
		}
		return false
	}

	for _, pv := range pVariants {
		for _, uv := range uVariants {
			if uv != "" && fuzzyContains(pv, uv) {
				return true
			}
		}
	}

	uCore := lettersOnly(deleet(u, false))
	if utf8.RuneCountInString(uCore) < 4 {
		return false
	}
	for _, pCore := range uniq(lettersOnly(p), lettersOnly(deleet(p, false))) {
		if osaDistance(pCore, uCore) <= 1 {
			return true
		}
	}
	return false
}

// runeMatch reports whether a and b may stand for the same letter.
func runeMatch(a, b rune) bool {
	if a == b {
		return true
	}
	for _, x := range candidates(a) {
		for _, y := range candidates(b) {
			if x == y {
				return true
			}
		}
	}
	return false
}

// fuzzyContains reports whether sub occurs in s, comparing with runeMatch.
func fuzzyContains(s, sub string) bool {
	sr, ur := []rune(s), []rune(sub)
	if len(ur) == 0 || len(ur) > len(sr) {
		return false
	}
outer:
	for i := 0; i+len(ur) <= len(sr); i++ {
		for j := range ur {
			if !runeMatch(sr[i+j], ur[j]) {
				continue outer
			}
		}
		return true
	}
	return false
}

// fuzzyEqual reports whether a equals b, comparing with runeMatch.
func fuzzyEqual(a, b string) bool {
	ar, br := []rune(a), []rune(b)
	if len(ar) != len(br) || len(ar) == 0 {
		return false
	}
	for i := range ar {
		if !runeMatch(ar[i], br[i]) {
			return false
		}
	}
	return true
}

// osaDistance returns the edit distance with adjacent transpositions.
func osaDistance(a, b string) int {
	ar, br := []rune(a), []rune(b)
	n, m := len(ar), len(br)
	d := make([][]int, n+1)
	for i := range d {
		d[i] = make([]int, m+1)
		d[i][0] = i
	}
	for j := 0; j <= m; j++ {
		d[0][j] = j
	}
	for i := 1; i <= n; i++ {
		for j := 1; j <= m; j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ar[i-1] == br[j-2] && ar[i-2] == br[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[n][m]
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func uniq(in ...string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
