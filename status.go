package passwdrules

// Rule names used in Status.Failed.
const (
	RuleMinLength        = "min_length_rule"
	RuleMaxLength        = "max_length_rule"
	RuleLetters          = "letters_rule"
	RuleNumbers          = "numbers_rule"
	RuleSymbols          = "symbols_rule"
	RuleNumbersOrSymbols = "numbers_or_symbols_rule"
	RuleAllowedChars     = "allowed_chars_rule"
	RulePattern          = "pattern_rule"
	RuleDictionary       = "dictionary_rule"
	RuleUsername         = "username_rule"
)

// Status is the result of a password validation.
type Status struct {
	// Valid is true when all required rules pass.
	Valid bool `json:"valid"`

	// Rules holds the result of every rule.
	Rules Rules `json:"rules"`

	// Failed lists the names of the required rules that did not pass,
	// in evaluation order. Empty (not nil) when Valid is true.
	Failed []string `json:"failed"`
}

// Rules holds per-rule results. Each field is true when the password
// satisfies that rule.
//
// NumbersRule and SymbolsRule are informational: the policy requires
// at least one of them, which is reported by NumbersOrSymbolsRule.
type Rules struct {
	MinLengthRule        bool `json:"min_length_rule"`
	MaxLengthRule        bool `json:"max_length_rule"`
	LettersRule          bool `json:"letters_rule"`
	NumbersRule          bool `json:"numbers_rule"`
	SymbolsRule          bool `json:"symbols_rule"`
	NumbersOrSymbolsRule bool `json:"numbers_or_symbols_rule"`
	AllowedCharsRule     bool `json:"allowed_chars_rule"`
	PatternRule          bool `json:"pattern_rule"`
	DictionaryRule       bool `json:"dictionary_rule"`
	UsernameRule         bool `json:"username_rule"`
}
