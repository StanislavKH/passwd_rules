// Package passwdrules validates passwords against a configurable policy:
//
//   - at least one letter (Latin by default, see Config.LetterScripts);
//   - at least one number or symbol (~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \ | ; : ' " , . < > / ?);
//   - only letters, numbers and the symbols above;
//   - not one of the 100,000 most common passwords;
//   - MinLength (8) to MaxLength (64) characters, optionally at most MaxBytes bytes;
//   - not mostly keyboard runs, repeats or sequences (qwerty, aaaa, 1234);
//   - not a dictionary word or a short chain of words;
//   - not the username or a variation of it.
//
// Each result lists the failed rules with messages and a strength estimate.
package passwdrules

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Config configures a Validator. Start from DefaultConfig.
type Config struct {
	// MinLength is the minimum length in characters. 0 disables it.
	MinLength int

	// MaxLength is the maximum length in characters. 0 disables it.
	// Over the limit, the pattern, dictionary and username rules are skipped.
	MaxLength int

	// MaxBytes is the maximum length in UTF-8 bytes. 0 disables it.
	// Set 72 when hashing with bcrypt.
	MaxBytes int

	// MinUsernameLength: shorter usernames are only checked for an exact match.
	MinUsernameLength int

	// LetterScripts are the scripts whose letters count as letters.
	// nil means Latin only. Use unicode.Letter to allow any script.
	LetterScripts []*unicode.RangeTable

	// DictionaryDir is a folder of *.txt word lists, loaded by New.
	// If it has no lists, a warning is logged and the dictionary rule is skipped.
	DictionaryDir string

	// BlocklistDir is a folder of *.txt files with more passwords to reject,
	// one per line, added to the built-in list of common passwords.
	BlocklistDir string

	// DictOptions and LoadOptions apply to DictionaryDir.
	DictOptions DictOptions
	LoadOptions LoadOptions

	// Dictionary is used instead of DictionaryDir.
	Dictionary Dictionary

	// Messages overrides messages by key; missing keys fall back to English.
	Messages Messages

	// DisabledRules lists rules to skip. Disabled rules report true.
	DisabledRules []string

	// Logger receives warnings. nil means slog.Default().
	Logger *slog.Logger
}

// disableableRules are the rules accepted in Config.DisabledRules.
var disableableRules = map[string]bool{
	RuleMinLength:        true,
	RuleMaxLength:        true,
	RuleLetters:          true,
	RuleNumbersOrSymbols: true,
	RuleAllowedChars:     true,
	RuleCommonPassword:   true,
	RulePattern:          true,
	RuleDictionary:       true,
	RuleUsername:         true,
}

// DefaultConfig returns the default configuration, without a dictionary.
func DefaultConfig() Config {
	return Config{
		MinLength:         8,
		MaxLength:         64,
		MinUsernameLength: 3,
		LoadOptions:       DefaultLoadOptions(),
	}
}

// Validator validates passwords. It is safe for concurrent use.
type Validator struct {
	cfg       Config
	disabled  map[string]bool
	messages  Messages
	blocklist *blocklist
}

// New returns a Validator for cfg and loads cfg.DictionaryDir.
func New(cfg Config) (*Validator, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.MinLength > 0 && cfg.MaxLength > 0 && cfg.MinLength > cfg.MaxLength {
		return nil, fmt.Errorf("passwdrules: MinLength %d > MaxLength %d", cfg.MinLength, cfg.MaxLength)
	}
	if cfg.MinLength > 0 && cfg.MaxBytes > 0 && cfg.MinLength > cfg.MaxBytes {
		return nil, fmt.Errorf("passwdrules: MinLength %d > MaxBytes %d", cfg.MinLength, cfg.MaxBytes)
	}

	if cfg.LetterScripts == nil {
		cfg.LetterScripts = defaultLetterScripts
	}
	for _, t := range cfg.LetterScripts {
		if t == nil {
			return nil, errors.New("passwdrules: nil table in LetterScripts")
		}
	}

	disabled := make(map[string]bool, len(cfg.DisabledRules))
	for _, name := range cfg.DisabledRules {
		if !disableableRules[name] {
			return nil, fmt.Errorf("passwdrules: rule %q cannot be disabled", name)
		}
		disabled[name] = true
	}

	switch {
	case cfg.DictionaryDir != "" && cfg.Dictionary != nil:
		return nil, errors.New("passwdrules: set DictionaryDir or Dictionary, not both")
	case disabled[RuleDictionary]:
		cfg.Dictionary = NoopDictionary{}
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

	var bl *blocklist
	if !disabled[RuleCommonPassword] {
		var err error
		if bl, err = newBlocklist(cfg.BlocklistDir); err != nil {
			return nil, fmt.Errorf("passwdrules: %w", err)
		}
	}

	msgs, err := buildMessages(cfg.Messages, cfg)
	if err != nil {
		return nil, err
	}
	return &Validator{cfg: cfg, disabled: disabled, messages: msgs, blocklist: bl}, nil
}

var (
	defaultValidator atomic.Pointer[Validator]
	defaultOnce      sync.Once
)

func getDefault() *Validator {
	defaultOnce.Do(func() {
		v, _ := New(DefaultConfig())
		defaultValidator.CompareAndSwap(nil, v)
	})
	return defaultValidator.Load()
}

// Init replaces the Validator used by the package-level Validate.
// On error the previous one is kept.
func Init(cfg Config) error {
	v, err := New(cfg)
	if err != nil {
		return err
	}
	defaultValidator.Store(v)
	return nil
}

// Validate validates with the Validator set by Init (DefaultConfig until then).
func Validate(username, password string) Status {
	return getDefault().Validate(username, password)
}

// Validate checks password against every rule.
func (v *Validator) Validate(username, password string) Status {
	c := classify(password, v.cfg.LetterScripts)
	n := utf8.RuneCountInString(password)
	tooManyChars := !v.disabled[RuleMaxLength] && v.cfg.MaxLength > 0 && n > v.cfg.MaxLength
	tooManyBytes := !v.disabled[RuleMaxLength] && v.cfg.MaxBytes > 0 && len(password) > v.cfg.MaxBytes
	tooLong := tooManyChars || tooManyBytes

	check := func(name string, fn func() bool) bool {
		return v.disabled[name] || fn()
	}
	costly := func(name string, fn func() bool) bool {
		return tooLong || check(name, fn)
	}

	r := Rules{
		MinLengthRule:        check(RuleMinLength, func() bool { return v.cfg.MinLength <= 0 || n >= v.cfg.MinLength }),
		MaxLengthRule:        !tooLong,
		LettersRule:          check(RuleLetters, func() bool { return c.letters }),
		NumbersRule:          c.numbers,
		SymbolsRule:          c.symbols,
		NumbersOrSymbolsRule: check(RuleNumbersOrSymbols, func() bool { return c.numbers || c.symbols }),
		AllowedCharsRule:     check(RuleAllowedChars, func() bool { return c.allAllowed }),
		CommonPasswordRule:   costly(RuleCommonPassword, func() bool { return !v.blocklist.isCommon(password) }),
		PatternRule:          costly(RulePattern, func() bool { return !isPatternPassword(password) }),
		DictionaryRule: costly(RuleDictionary, func() bool {
			_, found := v.cfg.Dictionary.Match(password)
			return !found
		}),
		UsernameRule: costly(RuleUsername, func() bool {
			return !containsUsername(password, username, v.cfg.MinUsernameLength)
		}),
	}

	required := []struct {
		name string
		ok   bool
	}{
		{RuleMinLength, r.MinLengthRule},
		{RuleMaxLength, r.MaxLengthRule},
		{RuleLetters, r.LettersRule},
		{RuleNumbersOrSymbols, r.NumbersOrSymbolsRule},
		{RuleAllowedChars, r.AllowedCharsRule},
		{RuleCommonPassword, r.CommonPasswordRule},
		{RulePattern, r.PatternRule},
		{RuleDictionary, r.DictionaryRule},
		{RuleUsername, r.UsernameRule},
	}
	failed := []Failure{}
	for _, rr := range required {
		if rr.ok {
			continue
		}
		key := rr.name
		if rr.name == RuleMaxLength && !tooManyChars {
			key = MsgMaxBytes
		}
		failed = append(failed, Failure{Rule: rr.name, Message: v.messages[key]})
	}

	maxScore := len(strengthLabels) - 1
	if !r.PatternRule || !r.DictionaryRule || !r.UsernameRule {
		maxScore = 1
	}
	if !r.CommonPasswordRule {
		maxScore = 0
	}
	strength := newStrength(estimateStrength(password, v.cfg.Dictionary, tooLong), maxScore)

	return Status{Valid: len(failed) == 0, Rules: r, Failed: failed, Strength: strength}
}
