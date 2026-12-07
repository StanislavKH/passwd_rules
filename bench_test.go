package passwdrules

import (
	"os"
	"strings"
	"testing"
)

var benchPasswords = []struct{ name, pw string }{
	{"random10", "G7#kLm2!pQ"},
	{"passphrase", "correct-horse-battery-staple"},
	{"leet", "P@ssw0rd2024!"},
	{"max64", strings.Repeat("Gq7#", 16)},
	{"over64", strings.Repeat("Gq7#", 256)},
}

func benchmarkValidate(b *testing.B, v *Validator) {
	for _, bp := range benchPasswords {
		b.Run(bp.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				v.Validate("stanislav", bp.pw)
			}
		})
	}
}

func BenchmarkValidate(b *testing.B) {
	v, err := New(DefaultConfig())
	if err != nil {
		b.Fatal(err)
	}
	benchmarkValidate(b, v)
}

// BenchmarkValidateDictionary uses $PASSWDRULES_DICT_DIR, or a small list.
func BenchmarkValidateDictionary(b *testing.B) {
	cfg := DefaultConfig()
	if dir := os.Getenv("PASSWDRULES_DICT_DIR"); dir != "" {
		cfg.DictionaryDir = dir
	} else {
		d := NewWordDictionary(DictOptions{})
		if err := d.LoadReader(strings.NewReader(testWords), LoadOptions{}); err != nil {
			b.Fatal(err)
		}
		cfg.Dictionary = d
	}
	v, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	benchmarkValidate(b, v)
}

func BenchmarkLoadDictionaries(b *testing.B) {
	dir := os.Getenv("PASSWDRULES_DICT_DIR")
	if dir == "" {
		b.Skip("PASSWDRULES_DICT_DIR not set")
	}
	for i := 0; i < b.N; i++ {
		if _, err := LoadDictionaries(dir, DictOptions{}, DefaultLoadOptions()); err != nil {
			b.Fatal(err)
		}
	}
}
