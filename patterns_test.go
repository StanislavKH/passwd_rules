package passwdrules

import "testing"

func TestIsPatternPassword(t *testing.T) {
	reject := []string{
		"qwerty", "Qwerty123!", "qwerty1!", "QWERTYUIOP",
		"asdfghjkl;", "zxcvbnm!", "1qaz2wsx", "1QAZ2wsx!",
		"ytrewq12", "!@#$%^&*", "azertyuiop", "qwertzuiop",
		"aaaaaaa1", "11111111", "Zzzzzz!!", "abababab", "xk9#xk9#xk9#",
		"abcd1234", "abcdefgh", "12345678!", "987654321", "zyxwvu12",
		"Asdf1234!", "1234qwer", "qweasd123",
		"1q2w3e4r", "1q2w3e4r5t", "q1w2e3r4t5", "zaq12wsx", "111111aA", "abc123!!",
	}
	for _, pw := range reject {
		if !isPatternPassword(pw) {
			t.Errorf("%q must be detected as a pattern", pw)
		}
	}

	accept := []string{
		"G7#kLm2!pQ",    // random
		"Gq7#asdf!Lm",   // pattern inside a random password
		"Horse7battery", // words, not patterns
		"Tr0ub4dor&3",
		"correct-horse",
		"ab", "a1", "", // too short to be a run
		"x9#Lq2!m",
		"ababXk9!", // "abab": block repeated only twice
		"Rocket&88plume",
	}
	for _, pw := range accept {
		if isPatternPassword(pw) {
			t.Errorf("%q must not be detected as a pattern", pw)
		}
	}
}

func TestValidate_Pattern(t *testing.T) {
	s := Validate("user", "Qwerty123!")
	if s.Rules.PatternRule || s.Valid {
		t.Errorf("expected pattern failure: %+v", s)
	}
	if s := Validate("user", "Gq7#asdf!Lm"); !s.Rules.PatternRule || !s.Valid {
		t.Errorf("expected valid: %+v", s)
	}
}
