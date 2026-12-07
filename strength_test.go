package passwdrules

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestNewStrength(t *testing.T) {
	tests := []struct {
		bits  float64
		max   int
		score int
		label string
	}{
		{0, 4, 0, "very_weak"},
		{24.9, 4, 0, "very_weak"},
		{25, 4, 1, "weak"},
		{35, 4, 2, "fair"},
		{50, 4, 3, "strong"},
		{65, 4, 4, "very_strong"},
		{120, 4, 4, "very_strong"},
		{120, 1, 1, "weak"}, // capped
	}
	for _, tt := range tests {
		s := newStrength(tt.bits, tt.max)
		if s.Score != tt.score || s.Label != tt.label {
			t.Errorf("newStrength(%v, %d) = %+v, want %d %s", tt.bits, tt.max, s, tt.score, tt.label)
		}
	}
	if s := newStrength(52.349, 4); s.EntropyBits != 52.3 {
		t.Errorf("EntropyBits = %v, want 52.3 (1 decimal)", s.EntropyBits)
	}
}

func TestEstimateStrength(t *testing.T) {
	d := NewWordDictionary(DictOptions{})
	_ = d.LoadReader(strings.NewReader("the\npassword\nsummer\ndragon\nbattery\nhorse\nzebra\n"), LoadOptions{})

	bits := func(pw string) float64 { return estimateStrength(pw, d, false) }
	pool93 := math.Log2(93) // 26+26+10+31 symbols

	if got := bits(""); got != 0 {
		t.Errorf("empty = %v", got)
	}
	if got, want := bits("G7#kQm2!pX"), 10*pool93; math.Abs(got-want) > 1e-9 {
		t.Errorf("random 10 = %.1f, want %.1f", got, want)
	}
	// A sequence inside a random password lowers the estimate.
	if bits("G7#kLm2!pX") >= bits("G7#kQm2!pX") {
		t.Error("klm sequence must lower the estimate")
	}
	// Common words are cheaper than rare ones.
	if bits("password") >= bits("zebrazeb") {
		t.Errorf("password %.1f must be < zebra... %.1f", bits("password"), bits("zebrazeb"))
	}
	if bits("password") > 5 {
		t.Errorf("password (rank 1) = %.1f bits, want <= 5", bits("password"))
	}
	if bits("p@ssw0rd") > bits("password")+1 {
		t.Errorf("p@ssw0rd = %.1f, password = %.1f", bits("p@ssw0rd"), bits("password"))
	}
	// Patterns and years are cheap.
	for _, pw := range []string{"qwerty", "aaaaaa", "123456", "abcdef", "1999", "2024"} {
		if b := bits(pw); b > 10 {
			t.Errorf("%q = %.1f bits, want <= 10", pw, b)
		}
	}
	// Cheapest split: horse + 7 + battery.
	if b := bits("horse7battery"); b > 20 {
		t.Errorf("horse7battery = %.1f bits", b)
	}
	// No word discount without a WordDictionary.
	if a, b := estimateStrength("password", NoopDictionary{}, false), bits("password"); a <= b {
		t.Errorf("Noop %.1f must be > word dict %.1f", a, b)
	}
	// Fast estimate counts characters only.
	if got := estimateStrength("qwerty", d, true); got != 6*4.700439718141092 {
		t.Errorf("fast = %v", got)
	}
}

func TestValidate_Strength(t *testing.T) {
	v, err := New(Config{MinLength: 8, MaxLength: 64})
	if err != nil {
		t.Fatal(err)
	}
	s := v.Validate("user", "x9#Lq2!mV8@rT4$z")
	if s.Strength.Score != 4 || s.Strength.Label != "very_strong" {
		t.Errorf("random 16: %+v", s.Strength)
	}

	// Failing pattern, dictionary or username caps the score at 1.
	s = v.Validate("longusername", "Xk9#longusername#Qz7!Lm2")
	if s.Rules.UsernameRule || s.Strength.Score > 1 {
		t.Errorf("username fail must cap score: %+v", s.Strength)
	}
	s = v.Validate("user", "qwertyuiop1!")
	if s.Rules.PatternRule || s.Strength.Score > 1 {
		t.Errorf("pattern fail must cap score: %+v", s.Strength)
	}

	// Score is independent of Valid.
	v2, _ := New(Config{MinLength: 4})
	if s := v2.Validate("user", "Gq7#x"); !s.Valid || s.Strength.Score > 1 {
		t.Errorf("short valid: valid=%v %+v", s.Valid, s.Strength)
	}

	// Over MaxLength the fast estimate is used.
	v3, _ := New(Config{MaxLength: 10})
	if s := v3.Validate("user", strings.Repeat("Gq7#", 10)); s.Strength.EntropyBits == 0 {
		t.Errorf("over max length: %+v", s.Strength)
	}

	b, _ := json.Marshal(Strength{Score: 3, Label: "strong", EntropyBits: 52.3})
	if string(b) != `{"score":3,"label":"strong","entropy_bits":52.3}` {
		t.Errorf("json: %s", b)
	}
}

func TestCharPool(t *testing.T) {
	tests := map[string]int{
		"":      1,
		"abc":   26,
		"ABC":   26,
		"123":   10,
		"!!":    31,
		"aA1!":  93,
		"ñ":     32,
		"aB3$ж": 125,
	}
	for pw, want := range tests {
		if got := charPool(pw); got != want {
			t.Errorf("charPool(%q) = %d, want %d", pw, got, want)
		}
	}
}

func TestEstimateStrength_Dates(t *testing.T) {
	bits := func(pw string) float64 { return estimateStrength(pw, NoopDictionary{}, false) }
	dates := map[string]float64{
		"12051990":   dateBits,
		"19901205":   dateBits,
		"05/12/1990": dateBits,
		"5/12/1990":  dateBits,
		"1990-12-05": dateBits,
		"1990.1.5":   dateBits,
		"12_05_1990": dateBits,
		"5.12.90":    shortDateBits,
	}
	for pw, want := range dates {
		if got := bits(pw); math.Abs(got-want) > 1e-9 {
			t.Errorf("%q = %.2f bits, want %.2f", pw, got, want)
		}
	}
	if got := bits("120590"); got > shortDateBits {
		t.Errorf("120590 = %.2f bits, want <= %.2f", got, shortDateBits)
	}
	for _, pw := range []string{"32131990", "13131990", "05/12-1990", "05/12/2300", "1990-13-05"} {
		if got := bits(pw); got <= dateBits {
			t.Errorf("%q is not a date, got %.2f bits", pw, got)
		}
	}
}

func TestEstimateStrength_Repeats(t *testing.T) {
	d := NewWordDictionary(DictOptions{})
	_ = d.LoadReader(strings.NewReader("the\ndragon\n"), LoadOptions{})
	bits := func(pw string) float64 { return estimateStrength(pw, d, false) }

	one, two := bits("dragon"), bits("dragondragon")
	if math.Abs(two-(one+1)) > 1e-9 {
		t.Errorf("dragondragon = %.2f, want dragon + 1 = %.2f", two, one+1)
	}
	if got, want := bits("Gq7#xGq7#xGq7#x"), bits("Gq7#x")+math.Log2(3); math.Abs(got-want) > 1e-9 {
		t.Errorf("3 repeats = %.2f, want %.2f", got, want)
	}
	if bits("Gq7#xGq7#y") <= bits("Gq7#x")+1 {
		t.Error("different blocks must not count as a repeat")
	}
}
