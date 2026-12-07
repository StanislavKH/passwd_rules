package passwdrules

import (
	"strings"
	"testing"
	"unicode"
)

func FuzzValidate(f *testing.F) {
	d := NewWordDictionary(DictOptions{})
	if err := d.LoadReader(strings.NewReader(testWords), LoadOptions{}); err != nil {
		f.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Dictionary = d
	cfg.MaxBytes = 72
	cfg.LetterScripts = []*unicode.RangeTable{unicode.Letter}
	v, err := New(cfg)
	if err != nil {
		f.Fatal(err)
	}

	for _, s := range []struct{ user, pw string }{
		{"fred", "Fr3d2024!"},
		{"user", "P@ssw0rd!"},
		{"", "correct-horse-battery-staple"},
		{"al", "al"},
		{"user", ""},
		{"user", "été"},
		{"user", "Straße ﬁ Œuf"},
		{"user", "\xff\xfe\x00"},
		{"ж", strings.Repeat("ж", 80)},
	} {
		f.Add(s.user, s.pw)
	}

	known := map[string]bool{}
	for k := range MessagesEN() {
		known[k] = true
	}

	f.Fuzz(func(t *testing.T, user, pw string) {
		s := v.Validate(user, pw)
		if s.Valid != (len(s.Failed) == 0) {
			t.Fatalf("Valid=%v with %d failures", s.Valid, len(s.Failed))
		}
		for _, fl := range s.Failed {
			if !known[fl.Rule] || fl.Message == "" {
				t.Fatalf("bad failure %+v", fl)
			}
		}
		st := s.Strength
		if st.Score < 0 || st.Score > 4 || st.Label != strengthLabels[st.Score] || st.EntropyBits < 0 {
			t.Fatalf("bad strength %+v", st)
		}
	})
}
