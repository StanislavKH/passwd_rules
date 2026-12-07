package passwdrules_test

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/StanislavKH/passwdrules"
)

// Package-level Validate uses DefaultConfig until Init is called.
func ExampleValidate() {
	st := passwdrules.Validate("stanislavkh", "St4n1slavKH#7")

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
	//     "common_password_rule": true,
	//     "pattern_rule": true,
	//     "dictionary_rule": true,
	//     "username_rule": false
	//   },
	//   "failed": [
	//     {
	//       "rule": "username_rule",
	//       "message": "Password must not contain your username or a variation of it."
	//     }
	//   ],
	//   "strength": {
	//     "score": 1,
	//     "label": "weak",
	//     "entropy_bits": 85
	//   }
	// }
}

// A Validator with word lists loaded from Config.DictionaryDir.
func ExampleNew() {
	// Usually a folder of your app, e.g. /etc/myapp/dictionaries.
	dir, err := os.MkdirTemp("", "dictionaries")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	words := "password 100\nsummer 90\nwinter 80\ndragon 70\n"
	if err := os.WriteFile(filepath.Join(dir, "en.txt"), []byte(words), 0o600); err != nil {
		log.Fatal(err)
	}

	cfg := passwdrules.DefaultConfig()
	cfg.DictionaryDir = dir
	v, err := passwdrules.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	for _, pw := range []string{"G7#kLm2!pQ", "P@ssw0rd!", "Summer2024!Winter", "Qwerty123!", "Fr3dGq7#xL", "Gq7#x"} {
		st := v.Validate("fred", pw)
		fmt.Printf("%-18s valid=%-5v failed=%v\n", pw, st.Valid, st.FailedRules())
	}
	// Output:
	// G7#kLm2!pQ         valid=true  failed=[]
	// P@ssw0rd!          valid=false failed=[common_password_rule dictionary_rule]
	// Summer2024!Winter  valid=false failed=[dictionary_rule]
	// Qwerty123!         valid=false failed=[common_password_rule pattern_rule]
	// Fr3dGq7#xL         valid=false failed=[username_rule]
	// Gq7#x              valid=false failed=[min_length_rule]
}

// All rules are enabled by default; DisabledRules turns them off.
func ExampleConfig_disabledRules() {
	cfg := passwdrules.DefaultConfig()
	cfg.DisabledRules = []string{passwdrules.RuleUsername, passwdrules.RuleMinLength}
	v, err := passwdrules.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	st := v.Validate("fred", "fredGq7")
	fmt.Println(st.Valid, st.FailedRules(), st.Rules.UsernameRule)
	// Output:
	// true [] true
}

// Messages in Spanish. Missing keys fall back to English.
func ExampleMessagesES() {
	cfg := passwdrules.DefaultConfig()
	cfg.Messages = passwdrules.MessagesES()
	v, err := passwdrules.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	st := v.Validate("fred", "qwerty")
	for _, f := range st.Failed {
		fmt.Printf("%s: %s\n", f.Rule, f.Message)
	}
	// Output:
	// min_length_rule: La contraseña debe tener al menos 8 caracteres.
	// numbers_or_symbols_rule: La contraseña debe contener al menos un número o un símbolo (~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \ | ; : ' " , . < > / ?).
	// common_password_rule: La contraseña es demasiado común. Elija una contraseña menos predecible.
	// pattern_rule: La contraseña no debe ser un patrón de teclado, caracteres repetidos ni una secuencia (como qwerty, aaaa o 1234).
}
