package passwdrules

import (
	"bufio"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The built-in blocklist: the 100,000 most common breached passwords
// published by the UK NCSC from Have I Been Pwned data.
//
//go:embed blocklist/*.txt
var builtinBlocklistFS embed.FS

var builtinBlocklist = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	if err := loadBlocklistFS(m, builtinBlocklistFS, "blocklist"); err != nil {
		panic("passwdrules: built-in blocklist: " + err.Error())
	}
	return m
})

// blocklist holds common passwords, normalized.
type blocklist struct {
	builtin map[string]bool
	custom  map[string]bool
}

func (b *blocklist) has(s string) bool {
	return b.builtin[s] || b.custom[s]
}

// newBlocklist returns the built-in list plus the *.txt files in dir.
func newBlocklist(dir string) (*blocklist, error) {
	b := &blocklist{builtin: builtinBlocklist()}
	if dir == "" {
		return b, nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("load blocklist: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("load blocklist: %q is not a directory", dir)
	}
	b.custom = map[string]bool{}
	if err := loadBlocklistFS(b.custom, os.DirFS(dir), "."); err != nil {
		return nil, fmt.Errorf("load blocklist from %q: %w", dir, err)
	}
	return b, nil
}

func loadBlocklistFS(m map[string]bool, fsys fs.FS, dir string) error {
	files, err := fs.Glob(fsys, path.Join(dir, "*.txt"))
	if err != nil {
		return err
	}
	for _, name := range files {
		f, err := fsys.Open(name)
		if err != nil {
			return err
		}
		err = loadBlocklist(m, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("load %s: %w", name, err)
		}
	}
	return nil
}

// loadBlocklist reads one password per line; blank lines and # lines are skipped.
func loadBlocklist(m map[string]bool, r io.Reader) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m[normalize(line)] = true
	}
	return sc.Err()
}

// isCommon reports whether the password, ignoring case, accents, leet and
// surrounding numbers and symbols, is in the blocklist: "Password", "P@ssw0rd",
// "monkey123!", "12345678!".
func (b *blocklist) isCommon(password string) bool {
	notLetter := func(r rune) bool { return !unicode.IsLetter(r) }
	p := normalize(password)
	if b.has(p) {
		return true
	}

	// Variants, at least 4 characters: "P@ssw0rd", "12345678!", "monkey123!", "@cmec0rp1".
	noSymbols := strings.TrimRightFunc(p, func(r rune) bool { return notLetter(r) && !isDigit(r) })
	tail := strings.TrimRightFunc(p, notLetter)
	core := strings.TrimLeftFunc(tail, notLetter)
	for _, v := range uniq(
		deleet(p, false), deleet(p, true), noSymbols, deleet(noSymbols, false),
		core, deleet(core, false), deleet(core, true), deleet(tail, false), deleet(tail, true),
	) {
		if utf8.RuneCountInString(v) >= 4 && b.has(v) {
			return true
		}
	}
	return false
}
