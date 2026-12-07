package passwdrules

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Dictionary checks whether a password is a dictionary word or is built
// from dictionary words.
type Dictionary interface {
	// Match returns the matched dictionary word(s) and true when the
	// password is considered a dictionary password.
	Match(password string) (word string, found bool)
}

// ErrNoDictionaries is returned by LoadFS and LoadDictionaries when the
// folder has no *.txt files.
var ErrNoDictionaries = errors.New("no *.txt dictionary files")

// NoopDictionary never reports a match.
type NoopDictionary struct{}

// Match implements Dictionary.
func (NoopDictionary) Match(string) (string, bool) { return "", false }

// DictOptions configures matching for WordDictionary.
type DictOptions struct {
	// MinWordLen is the minimum dictionary word length used for matching.
	// Letter groups shorter than this (other than single letters, which are
	// ignored) make the password a non-dictionary password. Default 3.
	MinWordLen int

	// MaxConcatWords: a password made of up to this many dictionary words
	// (with or without numbers/symbols between them) is rejected. Longer
	// word chains are treated as passphrases and accepted. Default 3.
	MaxConcatWords int
}

// LoadOptions configures loading of word list files.
type LoadOptions struct {
	// MaxWords keeps only the first MaxWords valid words of each file.
	// Frequency lists are sorted most-common first, so this keeps the most
	// common words and drops the noisy tail.
	// 0 = DefaultMaxWords, negative = no limit.
	MaxWords int

	// MinCount skips lines whose count column ("word count") is below
	// MinCount. Lines without a count are always kept. 0 = no limit.
	MinCount int
}

// DefaultMaxWords is the default number of words loaded per file.
const DefaultMaxWords = 100_000

// DefaultLoadOptions returns the default load options (top 100k words per file).
func DefaultLoadOptions() LoadOptions {
	return LoadOptions{MaxWords: DefaultMaxWords}
}

// WordDictionary is an in-memory Dictionary built from word lists.
//
// Load all words before calling Match. After loading, Match is safe for
// concurrent use.
//
// Matching (on the normalized password, see Normalize):
//   - the password is split into tokens on non-letters, so words separated
//     by numbers and symbols are detected ("Summer2024!Winter");
//   - leet substitutions are tried ("P@ssw0rd");
//   - each token must be a dictionary word or a concatenation of dictionary
//     words ("sunflowerdog"); single letters are ignored, 2-letter groups
//     ("tr", "ub") are never treated as words;
//   - the password is rejected when all tokens are dictionary words and the
//     total word count is 1..MaxConcatWords.
//
// A password is NOT rejected merely because a word appears as a substring:
// "Xk9#dragonQz" passes, because "xk" and "dragonqz" are not words.
type WordDictionary struct {
	words  map[string]struct{}
	maxLen int
	opts   DictOptions
}

// NewWordDictionary returns an empty WordDictionary.
func NewWordDictionary(opts DictOptions) *WordDictionary {
	if opts.MinWordLen <= 0 {
		opts.MinWordLen = 3
	}
	if opts.MaxConcatWords <= 0 {
		opts.MaxConcatWords = 3
	}
	return &WordDictionary{words: make(map[string]struct{}), opts: opts}
}

// LoadDictionaries loads every *.txt file in dir (e.g. en.txt, es.txt,
// fr.txt) into a new WordDictionary. Prefer Config.DictionaryDir.
func LoadDictionaries(dir string, opts DictOptions, lo LoadOptions) (*WordDictionary, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("load dictionaries: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("load dictionaries: %q is not a directory", dir)
	}
	d := NewWordDictionary(opts)
	if err := d.LoadFS(os.DirFS(dir), ".", lo); err != nil {
		return nil, fmt.Errorf("load dictionaries from %q: %w", dir, err)
	}
	return d, nil
}

// Len returns the number of words in the dictionary.
func (d *WordDictionary) Len() int {
	if d == nil {
		return 0
	}
	return len(d.words)
}

// Add adds a word. It is normalized; apostrophes are removed. Words that
// contain non-letters or are shorter than 2 letters are ignored.
// Returns true if the word was accepted.
func (d *WordDictionary) Add(word string) bool {
	w := Normalize(strings.TrimSpace(word))
	w = strings.NewReplacer("'", "", "’", "").Replace(w)
	n := utf8.RuneCountInString(w)
	if n < 2 {
		return false
	}
	for _, r := range w {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	d.words[w] = struct{}{}
	if n > d.maxLen {
		d.maxLen = n
	}
	return true
}

// LoadReader reads a word list: one entry per line, either "word" or
// "word count". Empty lines and lines starting with # are skipped.
func (d *WordDictionary) LoadReader(r io.Reader, lo LoadOptions) error {
	if lo.MaxWords == 0 {
		lo.MaxWords = DefaultMaxWords
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	added := 0
	for sc.Scan() {
		if lo.MaxWords > 0 && added >= lo.MaxWords {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if lo.MinCount > 0 && len(fields) > 1 {
			if c, err := strconv.Atoi(fields[len(fields)-1]); err == nil && c < lo.MinCount {
				continue
			}
		}
		if d.Add(fields[0]) {
			added++
		}
	}
	return sc.Err()
}

// LoadFile loads a single word list file.
func (d *WordDictionary) LoadFile(name string, lo LoadOptions) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := d.LoadReader(f, lo); err != nil {
		return fmt.Errorf("load %s: %w", name, err)
	}
	return nil
}

// LoadFS loads every *.txt file in dir of fsys (works with embed.FS).
func (d *WordDictionary) LoadFS(fsys fs.FS, dir string, lo LoadOptions) error {
	files, err := fs.Glob(fsys, path.Join(dir, "*.txt"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		if dir == "." {
			return ErrNoDictionaries
		}
		return fmt.Errorf("%w in %q", ErrNoDictionaries, dir)
	}
	for _, name := range files {
		f, err := fsys.Open(name)
		if err != nil {
			return err
		}
		err = d.LoadReader(f, lo)
		f.Close()
		if err != nil {
			return fmt.Errorf("load %s: %w", name, err)
		}
	}
	return nil
}

// Match implements Dictionary.
func (d *WordDictionary) Match(password string) (string, bool) {
	p := Normalize(password)
	trimmed := strings.TrimFunc(p, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, v := range uniq(
		p,                          // words separated by numbers/symbols
		deleetWith(trimmed, false), // P@ssw0rd123 -> password (padding kept out)
		deleetWith(trimmed, true),  // 1 -> l variant
		deleetWith(p, false),
	) {
		if words, ok := d.matchVariant(v); ok {
			return strings.Join(words, "+"), true
		}
	}
	return "", false
}

// matchVariant reports whether every token of s is made of dictionary
// words and the total word count is within MaxConcatWords.
func (d *WordDictionary) matchVariant(s string) ([]string, bool) {
	tokens := strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) })
	var words []string
	for _, tok := range tokens {
		n := utf8.RuneCountInString(tok)
		if n == 1 {
			continue // single letter: padding
		}
		if n < d.opts.MinWordLen {
			return nil, false // short letter group ("tr", "ub"): not a word
		}
		if _, ok := d.words[tok]; ok {
			words = append(words, tok)
		} else {
			seg := d.segment(tok)
			if seg == nil {
				return nil, false
			}
			words = append(words, seg...)
		}
		if len(words) > d.opts.MaxConcatWords {
			return nil, false
		}
	}
	return words, len(words) > 0
}

// segment splits tok into the fewest dictionary words of length
// >= MinWordLen. Returns nil when tok cannot be fully segmented.
func (d *WordDictionary) segment(tok string) []string {
	r := []rune(tok)
	n := len(r)
	best := make([]int, n+1) // fewest words for r[:i]; -1 = impossible
	prev := make([]int, n+1)
	for i := 1; i <= n; i++ {
		best[i] = -1
		lo := max(0, i-d.maxLen)
		for j := lo; j <= i-d.opts.MinWordLen; j++ {
			if best[j] < 0 || (best[i] >= 0 && best[j]+1 >= best[i]) {
				continue
			}
			if _, ok := d.words[string(r[j:i])]; ok {
				best[i] = best[j] + 1
				prev[i] = j
			}
		}
	}
	if best[n] < 0 {
		return nil
	}
	out := make([]string, best[n])
	for i, k := n, best[n]-1; i > 0; i, k = prev[i], k-1 {
		out[k] = string(r[prev[i]:i])
	}
	return out
}

// deleetWith maps leet characters to letters. altL maps 1 and | to "l"
// instead of "i".
func deleetWith(s string, altL bool) string {
	return strings.Map(func(r rune) rune {
		if altL && (r == '1' || r == '|') {
			return 'l'
		}
		if l, ok := leetTable[r]; ok {
			return rune(l[0])
		}
		return r
	}, s)
}
