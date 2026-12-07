package passwdrules_test

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/StanislavKH/passwdrules"
)

// Package-level Validate: DefaultConfig, no dictionary until Init is called.
func ExampleValidate() {
	st := passwdrules.Validate("fred", "Fr3d2024!")

	out, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(out))
	// Output:
	// {
	//   "valid": false,
	//   "rules": {
	//     "min_length_rule": true,
	//     "max_length_rule": true,
	//     "letters_rule": true,
	//     "numbers_rule": true,
	//     "symbols_rule": true,
	//     "numbers_or_symbols_rule": true,
	//     "allowed_chars_rule": true,
	//     "pattern_rule": true,
	//     "dictionary_rule": true,
	//     "username_rule": false
	//   },
	//   "failed": [
	//     "username_rule"
	//   ]
	// }
}

// Validator with word lists loaded from a folder (Config.DictionaryDir).
func ExampleNew() {
	// Normally a folder in your app, e.g. /etc/myapp/dictionaries.
	dir, err := os.MkdirTemp("", "dictionaries")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	words := "password 100\nsummer 90\nwinter 80\ndragon 70\n" // "word count" per line
	if err := os.WriteFile(filepath.Join(dir, "en.txt"), []byte(words), 0o600); err != nil {
		log.Fatal(err)
	}

	cfg := passwdrules.DefaultConfig()
	cfg.DictionaryDir = dir
	v, err := passwdrules.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	for _, pw := range []string{"G7#kLm2!pQ", "P@ssw0rd!", "Summer2024!Winter", "Qwerty123!", "Fr3d#2024", "short1"} {
		st := v.Validate("fred", pw)
		fmt.Printf("%-18s valid=%-5v failed=%v\n", pw, st.Valid, st.Failed)
	}
	// Output:
	// G7#kLm2!pQ         valid=true  failed=[]
	// P@ssw0rd!          valid=false failed=[dictionary_rule]
	// Summer2024!Winter  valid=false failed=[dictionary_rule]
	// Qwerty123!         valid=false failed=[pattern_rule]
	// Fr3d#2024          valid=false failed=[username_rule]
	// short1             valid=false failed=[min_length_rule]
}

// Turning rules off: all rules are enabled by default.
func ExampleConfig_disabledRules() {
	cfg := passwdrules.DefaultConfig()
	cfg.DisabledRules = []string{passwdrules.RuleUsername, passwdrules.RuleMinLength}
	v, err := passwdrules.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	st := v.Validate("fred", "fred1")
	fmt.Println(st.Valid, st.Failed, st.Rules.UsernameRule)
	// Output:
	// true [] true
}
