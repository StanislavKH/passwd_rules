package passwdrules

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestValidate_CharRules(t *testing.T) {
	tests := []struct {
		name     string
		password string
		want     Status
	}{
		{
			name:     "letters and numbers",
			password: "Horse7battery",
			want: Status{
				Valid:  true,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{},
			},
		},
		{
			name:     "letters and symbols",
			password: "Horse#battery",
			want: Status{
				Valid:  true,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{},
			},
		},
		{
			name:     "letters only",
			password: "Horsebattery",
			want: Status{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleNumbersOrSymbols},
			},
		},
		{
			name:     "no letters",
			password: "12345678!",
			want: Status{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, NumbersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleLetters, RulePattern},
			},
		},
		{
			name:     "too short",
			password: "Ab1!",
			want: Status{
				Valid:  false,
				Rules:  Rules{MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleMinLength},
			},
		},
		{
			name:     "space not allowed",
			password: "Horse 7battery",
			want: Status{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, NumbersOrSymbolsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleAllowedChars},
			},
		},
		{
			name:     "backtick not allowed",
			password: "Horse7`battery",
			want: Status{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, NumbersOrSymbolsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleAllowedChars},
			},
		},
		{
			name:     "accented letters count",
			password: "Cañón#çœur",
			want: Status{
				Valid:  true,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Validate("someuser", tt.password)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Validate(%q)\n got: %+v\nwant: %+v", tt.password, got, tt.want)
			}
		})
	}
}

func TestValidate_AllSymbolsAllowed(t *testing.T) {
	for _, r := range symbols {
		pw := "Abcdefgh" + string(r)
		s := Validate("user", pw)
		if !s.Rules.SymbolsRule || !s.Rules.AllowedCharsRule {
			t.Errorf("symbol %q not accepted: %+v", r, s)
		}
	}
}

func TestValidate_Username(t *testing.T) {
	reject := []string{
		"fred", "Fred", "FRED", "fred1", "1fred", "fr3d", "Fr3d!", "fred2024!",
		"my#fred#pw9", "f.r.e.d1", "f-r-e-d!", "f1r2e3d4", "derf99!", "frde#1",
		"fréd1", "ｆｒｅｄ1", "Fred́#1",
	}
	for _, pw := range reject {
		if Validate("fred", pw).Rules.UsernameRule {
			t.Errorf("password %q should fail username rule for 'fred'", pw)
		}
	}

	accept := []string{"Horse7battery", "Bluesky#42", "Tr0ub4dor&3"}
	for _, pw := range accept {
		if !Validate("fred", pw).Rules.UsernameRule {
			t.Errorf("password %q should pass username rule for 'fred'", pw)
		}
	}
}

func TestValidate_UsernameWithSeparators(t *testing.T) {
	for _, pw := range []string{"johnsmith1!", "John.Smith#9", "j0hn_sm1th!"} {
		if Validate("john.smith", pw).Rules.UsernameRule {
			t.Errorf("password %q should fail username rule for 'john.smith'", pw)
		}
	}
}

func TestValidate_ShortUsername(t *testing.T) {
	// Short usernames are only rejected on exact match.
	if Validate("al", "al").Rules.UsernameRule {
		t.Error("exact match on short username must fail")
	}
	if !Validate("al", "Calendar#7").Rules.UsernameRule {
		t.Error("short username as substring must not fail")
	}
}

func TestValidate_EmptyUsername(t *testing.T) {
	if !Validate("", "Horse7battery").Rules.UsernameRule {
		t.Error("empty username must not fail")
	}
}

type fakeDict struct{ word string }

func (f fakeDict) Match(pw string) (string, bool) {
	if Normalize(pw) == f.word {
		return f.word, true
	}
	return "", false
}

func TestValidate_Dictionary(t *testing.T) {
	v, err := New(Config{MinLength: 8, MinUsernameLength: 3, Dictionary: fakeDict{word: "corazon1"}})
	if err != nil {
		t.Fatal(err)
	}
	s := v.Validate("user", "Corazón1")
	if s.Rules.DictionaryRule || s.Valid {
		t.Errorf("expected dictionary failure: %+v", s)
	}
	if !reflect.DeepEqual(s.Failed, []string{RuleDictionary}) {
		t.Errorf("Failed = %v", s.Failed)
	}
}

func TestStatus_JSON(t *testing.T) {
	b, err := json.Marshal(Validate("fred", "Horsebattery"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 {
		t.Errorf("top-level keys = %d, want 3 (valid, rules, failed): %s", len(m), b)
	}
	for _, k := range []string{"valid", "rules", "failed"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing json key %q in %s", k, b)
		}
	}
	var rules map[string]bool
	if err := json.Unmarshal(m["rules"], &rules); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"min_length_rule", "letters_rule", "numbers_rule", "symbols_rule",
		"numbers_or_symbols_rule", "allowed_chars_rule", "dictionary_rule", "username_rule"} {
		if _, ok := rules[k]; !ok {
			t.Errorf("missing rules key %q in %s", k, m["rules"])
		}
	}

	// failed is [] (not null) for a valid password.
	b, _ = json.Marshal(Validate("fred", "G7#kLm2!pQ"))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["failed"]) != "[]" {
		t.Errorf("failed = %s, want []", m["failed"])
	}
}

func TestNormalize(t *testing.T) {
	tests := map[string]string{
		"Cañón":  "canon",
		"Œuvre":  "oeuvre",
		"Straße": "strasse",
		"Garçon": "garcon",
		"Ｆｒｅｄ":   "fred",
		"été":  "ete",
		"ÉLÈVE":  "eleve",
	}
	for in, want := range tests {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidate_MinLengthDisabled(t *testing.T) {
	v, err := New(Config{MinLength: 0, MinUsernameLength: 3})
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Validate("user", "a1"); !s.Rules.MinLengthRule || !s.Valid {
		t.Errorf("MinLength 0 must disable the check: %+v", s)
	}
}

type countingDict struct{ calls *int }

func (d countingDict) Match(string) (string, bool) { *d.calls++; return "x", true }

func TestDisabledRules(t *testing.T) {
	// RuleMaxLength is covered by TestMaxLength (it changes which rules run).
	all := []string{RuleMinLength, RuleLetters, RuleNumbersOrSymbols, RuleAllowedChars, RulePattern, RuleDictionary, RuleUsername}
	const user = "fred"
	// Together these fail every rule in all when all are enabled.
	passwords := []string{"fred é", " ", "aaaa"}

	newV := func(t *testing.T, calls *int, disabled ...string) *Validator {
		t.Helper()
		v, err := New(Config{MinLength: 8, MinUsernameLength: 3, Dictionary: countingDict{calls}, DisabledRules: disabled})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	without := func(list []string, name string) []string {
		out := []string{}
		for _, n := range list {
			if n != name {
				out = append(out, n)
			}
		}
		return out
	}

	var calls int
	base := map[string][]string{}
	seen := map[string]bool{}
	for _, pw := range passwords {
		base[pw] = newV(t, &calls).Validate(user, pw).Failed
		for _, n := range base[pw] {
			seen[n] = true
		}
	}
	for _, name := range all {
		if !seen[name] {
			t.Fatalf("test passwords never fail %s", name)
		}
	}

	for _, name := range all {
		t.Run(name, func(t *testing.T) {
			calls := 0
			v := newV(t, &calls, name)
			for _, pw := range passwords {
				if got, want := v.Validate(user, pw).Failed, without(base[pw], name); !reflect.DeepEqual(got, want) {
					t.Errorf("%q: Failed = %v, want %v", pw, got, want)
				}
			}
			if name == RuleDictionary && calls != 0 {
				t.Errorf("disabled dictionary was called %d times", calls)
			}
		})
	}

	// All disabled: always valid; informational rules still reported.
	v := newV(t, &calls, append(all, RuleMaxLength)...)
	s := v.Validate(user, "!")
	if !s.Valid || len(s.Failed) != 0 || !s.Rules.SymbolsRule || s.Rules.NumbersRule {
		t.Errorf("all disabled: %+v", s)
	}
}

func TestDisabledRules_Invalid(t *testing.T) {
	for _, name := range []string{RuleNumbers, RuleSymbols, "nope", ""} {
		if _, err := New(Config{DisabledRules: []string{name}}); err == nil {
			t.Errorf("%q: expected error", name)
		}
	}
}

func TestMaxLength(t *testing.T) {
	calls := 0
	cfg := Config{MinLength: 8, MaxLength: 16, MinUsernameLength: 3, Dictionary: countingDict{&calls}}
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	const user = "aaaa"
	long := strings.Repeat("a", 20) + "1!" // 22 chars: pattern, dictionary, username would fail
	s := v.Validate(user, long)
	if s.Rules.MaxLengthRule || !reflect.DeepEqual(s.Failed, []string{RuleMaxLength}) {
		t.Errorf("too long: %+v", s)
	}
	if calls != 0 {
		t.Errorf("costly rules must be skipped over MaxLength, dictionary called %d times", calls)
	}

	// Exactly MaxLength: costly rules run.
	s = v.Validate("user", "Gq7#Lm2!pQx9zR4w")
	if !s.Rules.MaxLengthRule || calls != 1 {
		t.Errorf("at MaxLength: %+v calls=%d", s, calls)
	}

	// Counted in characters, not bytes.
	if s := v.Validate("user", strings.Repeat("é", 16)); !s.Rules.MaxLengthRule {
		t.Error("16 runes must pass MaxLength 16")
	}

	// Disabled: long passwords go through all rules.
	cfg.DisabledRules = []string{RuleMaxLength}
	v, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s = v.Validate(user, long)
	want := []string{RulePattern, RuleDictionary, RuleUsername}
	if !s.Rules.MaxLengthRule || !reflect.DeepEqual(s.Failed, want) {
		t.Errorf("max length disabled: Failed = %v, want %v", s.Failed, want)
	}

	// MaxLength 0: no limit.
	v, _ = New(Config{MinLength: 8})
	if !v.Validate("user", strings.Repeat("Gq7#", 100)).Rules.MaxLengthRule {
		t.Error("MaxLength 0 must disable the check")
	}

	// MinLength > MaxLength is a config error.
	if _, err := New(Config{MinLength: 20, MaxLength: 10}); err == nil {
		t.Error("expected error for MinLength > MaxLength")
	}
}
