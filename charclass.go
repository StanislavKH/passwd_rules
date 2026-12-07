package passwdrules

import "unicode"

// symbols is the allowed symbol set defined by the policy:
// ~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \ | ; : ' " , . < > / ?
const symbols = "~!@#$%^&*()-_=+[{]}\\|;:'\",.<>/?"

var symbolSet = func() map[rune]struct{} {
	m := make(map[rune]struct{}, len(symbols))
	for _, r := range symbols {
		m[r] = struct{}{}
	}
	return m
}()

// isSymbol reports whether r is one of the policy symbols.
func isSymbol(r rune) bool {
	_, ok := symbolSet[r]
	return ok
}

// isNumber reports whether r is an ASCII digit 0-9.
func isNumber(r rune) bool {
	return r >= '0' && r <= '9'
}

// isLetter reports whether r is a letter. Unicode letters are accepted
// so accented characters (á, ñ, é, ç, œ) count as letters.
func isLetter(r rune) bool {
	return unicode.IsLetter(r)
}

// charClasses holds the character-class findings for a password.
type charClasses struct {
	letters    bool
	numbers    bool
	symbols    bool
	allAllowed bool
}

// classify scans the password once and reports which classes are present
// and whether every character belongs to an allowed class.
func classify(password string) charClasses {
	c := charClasses{allAllowed: true}
	for _, r := range password {
		switch {
		case isLetter(r):
			c.letters = true
		case isNumber(r):
			c.numbers = true
		case isSymbol(r):
			c.symbols = true
		default:
			c.allAllowed = false
		}
	}
	return c
}
