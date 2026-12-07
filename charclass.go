package passwdrules

import (
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// symbols is the allowed symbol set.
const symbols = "~!@#$%^&*()-_=+[{]}\\|;:'\",.<>/?"

var symbolSet = func() map[rune]bool {
	m := make(map[rune]bool, len(symbols))
	for _, r := range symbols {
		m[r] = true
	}
	return m
}()

var defaultLetterScripts = []*unicode.RangeTable{unicode.Latin}

type charClasses struct {
	letters    bool
	numbers    bool
	symbols    bool
	allAllowed bool
}

// classify reports which character classes the password contains and
// whether all characters are allowed. Input is NFC-normalized first, so
// "e" + U+0301 counts as one letter.
func classify(password string, scripts []*unicode.RangeTable) charClasses {
	c := charClasses{allAllowed: true}
	for _, r := range norm.NFC.String(password) {
		switch {
		case unicode.IsLetter(r) && unicode.In(r, scripts...):
			c.letters = true
		case r >= '0' && r <= '9':
			c.numbers = true
		case symbolSet[r]:
			c.symbols = true
		default:
			c.allAllowed = false
		}
	}
	return c
}
