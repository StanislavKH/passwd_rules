// Package passwdrules validates passwords against the account password policy:
//
//   - at least one letter (a-z, A-Z; accented letters accepted),
//   - AND at least one number (0-9) OR one symbol
//     (~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \ | ; : ' " , . < > / ?),
//   - only letters, numbers and the symbols above,
//   - not a dictionary word (English, Spanish, French; more via files),
//   - not the same as, or a trivial variation of, the username.
package passwdrules

import (
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"unicode/utf8"
)

// Config configures a Validator.
type Config struct {
	// MinLength is the minimum password length in characters (runes).
	// 0 disables the check.
	MinLength int

	// MinUsernameLength: usernames shorter than this are only checked for
	// an exact (normalized) match, not as a substring of the password.
	MinUsernameLength int

	// DictionaryDir is the folder with word lists (*.txt, e.g. en.txt,
	// es.txt, fr.txt). New loads it once. Empty = no dictionary check
	// (unless Dictionary is set). Mutually exclusive with Dictionary.
	// If the folder has no *.txt files or no valid words, a warning is
	// logged and the dictionary check is skipped.
	DictionaryDir string

	// DictOptions and LoadOptions apply when loading DictionaryDir.
	// Zero values mean defaults (see DictOptions, LoadOptions).
	DictOptions DictOptions
	LoadOptions LoadOptions

	// Dictionary is a ready Dictionary, used instead of DictionaryDir.
	// nil with empty DictionaryDir means NoopDictionary.
	Dictionary Dictionary

	// Logger receives warnings (e.g. empty DictionaryDir). nil = slog.Default().
	Logger *slog.Logger

	// DisabledRules lists rules to turn off, by name: RuleMinLength,
	// RuleLetters, RuleNumbersOrSymbols, RuleAllowedChars, RuleDictionary,
	// RuleUsername. Empty = all rules enabled.
	//
	// A disabled rule is not evaluated, is reported as true in Status.Rules
	// and never appears in Status.Failed. With RuleDictionary disabled,
	// DictionaryDir is not loaded.
	DisabledRules []string
}

// disableableRules are the rule names accepted in Config.DisabledRules.
// NumbersRule and SymbolsRule are informational and always reported.
var disableableRules = map[string]bool{
	RuleMinLength:        true,
	RuleLetters:          true,
	RuleNumbersOrSymbols: true,
	RuleAllowedChars:     true,
	RuleDictionary:       true,
	RuleUsername:         true,
}

// DefaultConfig returns the default policy configuration (no dictionary).
func DefaultConfig() Config {
	return Config{
		MinLength:         8,
		MinUsernameLength: 3,
		LoadOptions:       DefaultLoadOptions(),
	}
}

// Validator validates passwords against a Config. Safe for concurrent use.
type Validator struct {
	cfg      Config
	disabled map[string]bool
}

// New returns a Validator for cfg. When cfg.DictionaryDir is set, the word
// lists are loaded here. A missing folder is an error; a folder without
// *.txt files or without valid words is logged as a warning and the
// dictionary check is skipped.
func New(cfg Config) (*Validator, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	disabled := make(map[string]bool, len(cfg.DisabledRules))
	for _, name := range cfg.DisabledRules {
		if !disableableRules[name] {
			return nil, fmt.Errorf("passwdrules: rule %q cannot be disabled (unknown or informational)", name)
		}
		disabled[name] = true
	}

	switch {
	case cfg.DictionaryDir != "" && cfg.Dictionary != nil:
		return nil, errors.New("passwdrules: set DictionaryDir or Dictionary, not both")
	case disabled[RuleDictionary]:
		cfg.Dictionary = NoopDictionary{} // rule off: do not load DictionaryDir
	case cfg.DictionaryDir != "":
		d, err := LoadDictionaries(cfg.DictionaryDir, cfg.DictOptions, cfg.LoadOptions)
		switch {
		case errors.Is(err, ErrNoDictionaries):
			logger.Warn("passwdrules: no *.txt dictionary files, dictionary check skipped", "dir", cfg.DictionaryDir)
			cfg.Dictionary = NoopDictionary{}
		case err != nil:
			return nil, fmt.Errorf("passwdrules: %w", err)
		case d.Len() == 0:
			logger.Warn("passwdrules: dictionary files have no words, dictionary check skipped", "dir", cfg.DictionaryDir)
			cfg.Dictionary = NoopDictionary{}
		default:
			cfg.Dictionary = d
		}
	case cfg.Dictionary == nil:
		cfg.Dictionary = NoopDictionary{}
	}
	return &Validator{cfg: cfg, disabled: disabled}, nil
}

// defaultValidator is used by package-level Validate.
var defaultValidator atomic.Pointer[Validator]

func init() {
	v, _ := New(DefaultConfig()) // cannot fail: no dictionary
	defaultValidator.Store(v)
}

// Init builds a Validator from cfg and makes it the one used by
// package-level Validate. Call once at startup:
//
//	cfg := passwdrules.DefaultConfig()
//	cfg.DictionaryDir = "/path/to/dictionaries"
//	if err := passwdrules.Init(cfg); err != nil { ... }
//
// On error the current default is kept. Safe for concurrent use.
func Init(cfg Config) error {
	v, err := New(cfg)
	if err != nil {
		return err
	}
	defaultValidator.Store(v)
	return nil
}

// Validate validates password for username with the default Validator:
// DefaultConfig without dictionary until Init is called.
func Validate(username, password string) Status {
	return defaultValidator.Load().Validate(username, password)
}

// Validate checks password for the given username and returns the status
// of every rule.
func (v *Validator) Validate(username, password string) Status {
	c := classify(password)

	// check evaluates fn only when the rule is enabled; disabled rules pass.
	check := func(name string, fn func() bool) bool {
		return v.disabled[name] || fn()
	}

	r := Rules{
		MinLengthRule: check(RuleMinLength, func() bool {
			return v.cfg.MinLength <= 0 || utf8.RuneCountInString(password) >= v.cfg.MinLength
		}),
		LettersRule:          check(RuleLetters, func() bool { return c.letters }),
		NumbersRule:          c.numbers,
		SymbolsRule:          c.symbols,
		NumbersOrSymbolsRule: check(RuleNumbersOrSymbols, func() bool { return c.numbers || c.symbols }),
		AllowedCharsRule:     check(RuleAllowedChars, func() bool { return c.allAllowed }),
		DictionaryRule: check(RuleDictionary, func() bool {
			_, found := v.cfg.Dictionary.Match(password)
			return !found
		}),
		UsernameRule: check(RuleUsername, func() bool {
			return !containsUsername(password, username, v.cfg.MinUsernameLength)
		}),
	}

	required := []struct {
		name string
		ok   bool
	}{
		{RuleMinLength, r.MinLengthRule},
		{RuleLetters, r.LettersRule},
		{RuleNumbersOrSymbols, r.NumbersOrSymbolsRule},
		{RuleAllowedChars, r.AllowedCharsRule},
		{RuleDictionary, r.DictionaryRule},
		{RuleUsername, r.UsernameRule},
	}
	failed := []string{}
	for _, rr := range required {
		if !rr.ok {
			failed = append(failed, rr.name)
		}
	}
	return Status{Valid: len(failed) == 0, Rules: r, Failed: failed}
}
