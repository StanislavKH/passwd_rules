package passwdrules

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// wantStatus is Status with failed rule names only.
type wantStatus struct {
	Valid  bool
	Rules  Rules
	Failed []string
}

func TestValidate_CharRules(t *testing.T) {
	tests := []struct {
		name     string
		password string
		want     wantStatus
	}{
		{
			name:     "letters and numbers",
			password: "Horse7battery",
			want: wantStatus{
				Valid:  true,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{},
			},
		},
		{
			name:     "letters and symbols",
			password: "Horse#battery",
			want: wantStatus{
				Valid:  true,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{},
			},
		},
		{
			name:     "letters only",
			password: "Horsebattery",
			want: wantStatus{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, AllowedCharsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleNumbersOrSymbols},
			},
		},
		{
			name:     "no letters",
			password: "12345678!",
			want: wantStatus{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, NumbersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleLetters, RuleCommonPassword, RulePattern},
			},
		},
		{
			name:     "too short",
			password: "Ab1!",
			want: wantStatus{
				Valid:  false,
				Rules:  Rules{MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleMinLength},
			},
		},
		{
			name:     "space not allowed",
			password: "Horse 7battery",
			want: wantStatus{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, NumbersOrSymbolsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleAllowedChars},
			},
		},
		{
			name:     "backtick not allowed",
			password: "Horse7`battery",
			want: wantStatus{
				Valid:  false,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, NumbersRule: true, NumbersOrSymbolsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{RuleAllowedChars},
			},
		},
		{
			name:     "accented letters count",
			password: "Cañón#çœur",
			want: wantStatus{
				Valid:  true,
				Rules:  Rules{MinLengthRule: true, MaxLengthRule: true, PatternRule: true, LettersRule: true, SymbolsRule: true, NumbersOrSymbolsRule: true, AllowedCharsRule: true, CommonPasswordRule: true, DictionaryRule: true, UsernameRule: true},
				Failed: []string{},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Validate("someuser", tt.password)
			for _, f := range got.Failed {
				if f.Message == "" {
					t.Errorf("empty message for %s", f.Rule)
				}
			}
			if got := (wantStatus{got.Valid, got.Rules, got.FailedRules()}); !reflect.DeepEqual(got, tt.want) {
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
	if normalize(pw) == f.word {
		return f.word, true
	}
	return "", false
}

func TestValidate_Dictionary(t *testing.T) {
	v, err := New(Config{MinLength: 8, MinUsernameLength: 3, Dictionary: fakeDict{word: "corazon1"}, DisabledRules: []string{RuleCommonPassword}})
	if err != nil {
		t.Fatal(err)
	}
	s := v.Validate("user", "Corazón1")
	if s.Rules.DictionaryRule || s.Valid {
		t.Errorf("expected dictionary failure: %+v", s)
	}
	if !reflect.DeepEqual(s.FailedRules(), []string{RuleDictionary}) {
		t.Errorf("Failed = %v", s.FailedRules())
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
	if len(m) != 4 {
		t.Errorf("top-level keys = %d, want 4 (valid, rules, failed, strength): %s", len(m), b)
	}
	for _, k := range []string{"valid", "rules", "failed", "strength"} {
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

	// failed items: {"rule": ..., "message": ...}
	var failed []map[string]string
	if err := json.Unmarshal(m["failed"], &failed); err != nil {
		t.Fatal(err)
	}
	if len(failed) != 1 || failed[0]["rule"] != RuleNumbersOrSymbols || failed[0]["message"] == "" || len(failed[0]) != 2 {
		t.Errorf("failed = %s", m["failed"])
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
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidate_MinLengthDisabled(t *testing.T) {
	v, err := New(Config{MinLength: 0, MinUsernameLength: 3})
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Validate("user", "q7"); !s.Rules.MinLengthRule || !s.Valid {
		t.Errorf("MinLength 0 must disable the check: %+v", s)
	}
}

type countingDict struct{ calls *int }

func (d countingDict) Match(string) (string, bool) { *d.calls++; return "x", true }

func TestDisabledRules(t *testing.T) {
	// RuleMaxLength is covered by TestMaxLength.
	all := []string{RuleMinLength, RuleLetters, RuleNumbersOrSymbols, RuleAllowedChars, RuleCommonPassword, RulePattern, RuleDictionary, RuleUsername}
	const user = "fred"
	// Together these fail every rule in all.
	passwords := []string{"fred é", " ", "aaaa", "monkey"}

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
		base[pw] = newV(t, &calls).Validate(user, pw).FailedRules()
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
				if got, want := v.Validate(user, pw).FailedRules(), without(base[pw], name); !reflect.DeepEqual(got, want) {
					t.Errorf("%q: Failed = %v, want %v", pw, got, want)
				}
			}
			if name == RuleDictionary && calls != 0 {
				t.Errorf("disabled dictionary was called %d times", calls)
			}
		})
	}

	// All disabled: always valid, informational rules still reported.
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
	long := strings.Repeat("a", 20) + "1!" // 22 chars
	s := v.Validate(user, long)
	if s.Rules.MaxLengthRule || !reflect.DeepEqual(s.FailedRules(), []string{RuleMaxLength}) {
		t.Errorf("too long: %+v", s)
	}
	if calls != 0 {
		t.Errorf("costly rules must be skipped over MaxLength, dictionary called %d times", calls)
	}

	// At MaxLength the costly rules run.
	s = v.Validate("user", "Gq7#Lm2!pQx9zR4w")
	if !s.Rules.MaxLengthRule || calls != 1 {
		t.Errorf("at MaxLength: %+v calls=%d", s, calls)
	}

	// Counted in characters, not bytes.
	if s := v.Validate("user", strings.Repeat("é", 16)); !s.Rules.MaxLengthRule {
		t.Error("16 runes must pass MaxLength 16")
	}

	// Disabled: long passwords run all rules.
	cfg.DisabledRules = []string{RuleMaxLength}
	v, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s = v.Validate(user, long)
	want := []string{RulePattern, RuleDictionary, RuleUsername}
	if !s.Rules.MaxLengthRule || !reflect.DeepEqual(s.FailedRules(), want) {
		t.Errorf("max length disabled: Failed = %v, want %v", s.FailedRules(), want)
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

func TestMaxBytes(t *testing.T) {
	v, err := New(Config{MinLength: 8, MaxLength: 100, MaxBytes: 72})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		pw   string
		pass bool
	}{
		{strings.Repeat("Gq7#", 18), true},        // 72 chars, 72 bytes
		{strings.Repeat("Gq7#", 18) + "x", false}, // 73 bytes
		{"Gq7#" + strings.Repeat("é", 34), true},  // 38 chars, 72 bytes
		{"Gq7#" + strings.Repeat("é", 35), false}, // 39 chars, 74 bytes
		{"Gq7#" + strings.Repeat("ж", 40), false}, // Cyrillic: 44 chars, 84 bytes
	}
	for _, tt := range tests {
		s := v.Validate("user", tt.pw)
		if s.Rules.MaxLengthRule != tt.pass {
			t.Errorf("%d chars / %d bytes: max_length_rule = %v, want %v",
				utf8.RuneCountInString(tt.pw), len(tt.pw), s.Rules.MaxLengthRule, tt.pass)
		}
	}

	// Default: no byte limit.
	if DefaultConfig().MaxBytes != 0 {
		t.Error("MaxBytes must be 0 by default")
	}
	v, _ = New(DefaultConfig())
	if !v.Validate("user", "Gq7#"+strings.Repeat("ж", 40)).Rules.MaxLengthRule {
		t.Error("default config must not limit bytes")
	}

	// MinLength > MaxBytes is a config error.
	if _, err := New(Config{MinLength: 80, MaxBytes: 72}); err == nil {
		t.Error("expected error for MinLength > MaxBytes")
	}
}

func TestLetterScripts(t *testing.T) {
	latin, err := New(Config{MinLength: 8})
	if err != nil {
		t.Fatal(err)
	}
	cyr, err := New(Config{MinLength: 8, LetterScripts: []*unicode.RangeTable{unicode.Latin, unicode.Cyrillic}})
	if err != nil {
		t.Fatal(err)
	}
	anyScript, err := New(Config{MinLength: 8, LetterScripts: []*unicode.RangeTable{unicode.Letter}})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		pw                 string
		latin, cyr, anyScr bool // allowed_chars_rule && letters_rule
	}{
		{"Horse7battery", true, true, true},
		{"Cañón#çœur7", true, true, true},  // accented Latin
		{"Straße#Łódź1", true, true, true}, // ß, Ł, ó, ź
		{"été#Gq7x", true, true, true},   // combining accents (NFD)
		{"пароль#Gq7x", false, true, true}, // Cyrillic
		{"Gq7#їжак", false, true, true},    // Ukrainian
		{"κωδικός#7x", false, false, true}, // Greek
		{"密码密码#7xGq", false, false, true},  // CJK
	}
	check := func(v *Validator, pw string) bool {
		s := v.Validate("user", pw)
		return s.Rules.AllowedCharsRule && s.Rules.LettersRule
	}
	for _, tt := range tests {
		if got := check(latin, tt.pw); got != tt.latin {
			t.Errorf("Latin %q = %v, want %v", tt.pw, got, tt.latin)
		}
		if got := check(cyr, tt.pw); got != tt.cyr {
			t.Errorf("Latin+Cyrillic %q = %v, want %v", tt.pw, got, tt.cyr)
		}
		if got := check(anyScript, tt.pw); got != tt.anyScr {
			t.Errorf("any script %q = %v, want %v", tt.pw, got, tt.anyScr)
		}
	}

	// Non-Latin letters only.
	if s := latin.Validate("user", "пароль123!"); s.Rules.LettersRule || s.Rules.AllowedCharsRule {
		t.Errorf("Cyrillic-only must fail letters and allowed chars by default: %+v", s.Rules)
	}

	if _, err := New(Config{LetterScripts: []*unicode.RangeTable{nil}}); err == nil {
		t.Error("expected error for nil table in LetterScripts")
	}
}
