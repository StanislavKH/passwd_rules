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

// Dictionary reports whether a password is a dictionary word or built from words.
type Dictionary interface {
	Match(password string) (word string, found bool)
}

// ErrNoDictionaries is returned when a folder has no *.txt files.
var ErrNoDictionaries = errors.New("no *.txt dictionary files")

// NoopDictionary never matches.
type NoopDictionary struct{}

// Match implements Dictionary.
func (NoopDictionary) Match(string) (string, bool) { return "", false }

// DictOptions configures WordDictionary matching.
type DictOptions struct {
	// MinWordLen is the shortest word matched (default 3). Shorter letter
	// groups, except single letters, make a password non-dictionary.
	MinWordLen int

	// MaxConcatWords is the longest word chain rejected (default 3).
	// Longer chains are accepted as passphrases.
	MaxConcatWords int
}

// LoadOptions configures loading word lists.
type LoadOptions struct {
	// MaxWords is the number of words kept per file: 0 means
	// DefaultMaxWords, negative means no limit.
	MaxWords int

	// MinCount skips "word count" lines with a count below it.
	MinCount int
}

// DefaultMaxWords is the default number of words loaded per file.
const DefaultMaxWords = 100_000

// DefaultLoadOptions returns LoadOptions with DefaultMaxWords.
func DefaultLoadOptions() LoadOptions {
	return LoadOptions{MaxWords: DefaultMaxWords}
}

// WordDictionary is an in-memory Dictionary. Load it before use; Match is
// then safe for concurrent use.
//
// A password matches when, after normalization and leet decoding, every
// letter group is a word or a chain of up to MaxConcatWords words, with
// numbers and symbols between them ignored: "P@ssw0rd1", "Summer2024!Winter",
// "sunflowerdog". A word inside random text does not match: "Xk9#dragonQz".
type WordDictionary struct {
	words  map[string]int // word -> frequency rank, 0 = most common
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
	return &WordDictionary{words: make(map[string]int), opts: opts}
}

// LoadDictionaries loads all *.txt files in dir into a new WordDictionary.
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

// Len returns the number of words.
func (d *WordDictionary) Len() int {
	if d == nil {
		return 0
	}
	return len(d.words)
}

// Add adds a word, ranked after existing words. Words with non-letters or
// shorter than 2 letters are ignored. It reports whether the word was added.
func (d *WordDictionary) Add(word string) bool {
	return d.add(word, len(d.words))
}

var apostrophes = strings.NewReplacer("'", "", "’", "")

func (d *WordDictionary) add(word string, rank int) bool {
	w := apostrophes.Replace(normalize(strings.TrimSpace(word)))
	n := utf8.RuneCountInString(w)
	if n < 2 {
		return false
	}
	for _, r := range w {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	if old, ok := d.words[w]; !ok || rank < old {
		d.words[w] = rank
	}
	d.maxLen = max(d.maxLen, n)
	return true
}

// LoadReader reads a word list with one "word" or "word count" per line,
// most common first. Blank lines and lines starting with # are skipped.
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
		if d.add(fields[0], added) {
			added++
		}
	}
	return sc.Err()
}

// LoadFile loads a word list file.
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

// LoadFS loads all *.txt files in dir of fsys, e.g. an embed.FS.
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

// Match implements Dictionary. word lists the matched words joined by "+".
func (d *WordDictionary) Match(password string) (string, bool) {
	p := normalize(password)
	trimmed := strings.TrimFunc(p, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, v := range uniq(p, deleet(trimmed, false), deleet(trimmed, true), deleet(p, false)) {
		if words, ok := d.matchVariant(v); ok {
			return strings.Join(words, "+"), true
		}
	}
	return "", false
}

// matchVariant reports whether all letter groups of s are words or word
// chains, with MaxConcatWords words at most.
func (d *WordDictionary) matchVariant(s string) ([]string, bool) {
	var words []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) }) {
		n := utf8.RuneCountInString(tok)
		if n == 1 {
			continue
		}
		if n < d.opts.MinWordLen {
			return nil, false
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

// segment splits tok into the fewest words, or returns nil.
func (d *WordDictionary) segment(tok string) []string {
	r := []rune(tok)
	n := len(r)
	best := make([]int, n+1) // fewest words for r[:i], -1 if none
	prev := make([]int, n+1)
	for i := 1; i <= n; i++ {
		best[i] = -1
		for j := max(0, i-d.maxLen); j <= i-d.opts.MinWordLen; j++ {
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
