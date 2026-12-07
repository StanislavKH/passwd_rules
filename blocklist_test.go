package passwdrules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltinBlocklist(t *testing.T) {
	if n := len(builtinBlocklist()); n < 95000 {
		t.Errorf("built-in blocklist has %d entries", n)
	}
}

func TestBlocklist_IsCommon(t *testing.T) {
	b, err := newBlocklist("")
	if err != nil {
		t.Fatal(err)
	}
	common := []string{
		"password", "Password", "PASSWORD", "P@ssw0rd", "pa$$word", "p@ssw0rd!",
		"monkey123!", "Dragon2024", "!dragon!", "12345678!", "qwerty", "iloveyou1", "trustno1",
	}
	for _, pw := range common {
		if !b.isCommon(pw) {
			t.Errorf("%q must be common", pw)
		}
	}
	notCommon := []string{"G7#kLm2!pQ", "Xk9#dragonQz", "Horse7battery", "correct-horse-battery-staple", "", "Ab1!"}
	for _, pw := range notCommon {
		if b.isCommon(pw) {
			t.Errorf("%q must not be common", pw)
		}
	}
}

func TestBlocklistDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "company.txt"), []byte("# company\nacmecorp\n\nGq7#Lm2!x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.BlocklistDir = dir
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"AcmeCorp2024!", "@cmec0rp1", "gq7#lm2!x", "password1"} {
		if v.Validate("user", pw).Rules.CommonPasswordRule {
			t.Errorf("%q must fail common_password_rule", pw)
		}
	}
	if !v.Validate("user", "G7#kLm2!pQ").Rules.CommonPasswordRule {
		t.Error("random password must pass")
	}

	for name, d := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "missing"),
		"not a dir": filepath.Join(dir, "company.txt"),
	} {
		cfg.BlocklistDir = d
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}

	cfg.BlocklistDir = t.TempDir() // empty: built-in list only
	if v, err := New(cfg); err != nil || v.Validate("user", "password1").Rules.CommonPasswordRule {
		t.Errorf("empty BlocklistDir: err=%v", err)
	}
}

func TestCommonPassword_Disabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BlocklistDir = filepath.Join(t.TempDir(), "missing")
	cfg.DisabledRules = []string{RuleCommonPassword}
	v, err := New(cfg)
	if err != nil {
		t.Fatalf("disabled rule must not load BlocklistDir: %v", err)
	}
	if !v.Validate("user", "password1").Rules.CommonPasswordRule {
		t.Error("disabled rule must pass")
	}
}

func TestCommonPassword_Strength(t *testing.T) {
	s := Validate("user", "trustno1")
	if s.Rules.CommonPasswordRule || s.Strength.Score != 0 {
		t.Errorf("common password must score 0: %+v", s)
	}
}
