package passwdrules

// Rule names.
const (
	RuleMinLength        = "min_length_rule"
	RuleMaxLength        = "max_length_rule"
	RuleLetters          = "letters_rule"
	RuleNumbers          = "numbers_rule"
	RuleSymbols          = "symbols_rule"
	RuleNumbersOrSymbols = "numbers_or_symbols_rule"
	RuleAllowedChars     = "allowed_chars_rule"
	RuleCommonPassword   = "common_password_rule"
	RulePattern          = "pattern_rule"
	RuleDictionary       = "dictionary_rule"
	RuleUsername         = "username_rule"
)

// Status is the result of a validation.
type Status struct {
	Valid    bool      `json:"valid"`
	Rules    Rules     `json:"rules"`
	Failed   []Failure `json:"failed"`   // empty when Valid
	Strength Strength  `json:"strength"` // informational, does not affect Valid
}

// Failure is a failed rule with its message.
type Failure struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// FailedRules returns the names of the failed rules.
func (s Status) FailedRules() []string {
	out := make([]string, len(s.Failed))
	for i, f := range s.Failed {
		out[i] = f.Rule
	}
	return out
}

// Rules reports each rule; true means passed.
// NumbersRule and SymbolsRule are informational.
type Rules struct {
	MinLengthRule        bool `json:"min_length_rule"`
	MaxLengthRule        bool `json:"max_length_rule"`
	LettersRule          bool `json:"letters_rule"`
	NumbersRule          bool `json:"numbers_rule"`
	SymbolsRule          bool `json:"symbols_rule"`
	NumbersOrSymbolsRule bool `json:"numbers_or_symbols_rule"`
	AllowedCharsRule     bool `json:"allowed_chars_rule"`
	CommonPasswordRule   bool `json:"common_password_rule"`
	PatternRule          bool `json:"pattern_rule"`
	DictionaryRule       bool `json:"dictionary_rule"`
	UsernameRule         bool `json:"username_rule"`
}
