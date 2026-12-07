package passwdrules

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

const testWords = `# test list, "word count" format
password 100
dragon 90
summer 80
winter 70
sun 60
flower 50
sunflower 40
blue 30
sky 20
my 15
dog 12
corazón 10
français 9
coeur 8
don't 7
's 6
x 5
tr 4
ub 3
dor 2
`

func testDict(t *testing.T) *WordDictionary {
	t.Helper()
	d := NewWordDictionary(DictOptions{})
	if err := d.LoadReader(strings.NewReader(testWords), LoadOptions{}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWordDictionary_Match(t *testing.T) {
	d := testDict(t)
	reject := map[string]string{
		"password":          "password",
		"Password":          "password",
		"PASSWORD123":       "password",
		"123password!":      "password",
		"P@ssw0rd":          "password",
		"p@$$w0rd!":         "password",
		"Summer2024!Winter": "summer+winter",
		"sun-flower":        "sun+flower",
		"Sunflower7":        "sunflower",
		"SunFlowerDog":      "sunflower+dog",
		"blue_sky_dog!":     "blue+sky+dog",
		"Corazon1!":         "corazon",
		"CORAZÓN1!":         "corazon",
		"Français#9":        "francais",
		"cœur!2":            "coeur",
		"Dont#123":          "dont",
		"password#a1":       "password",
	}
	for pw, want := range reject {
		got, ok := d.Match(pw)
		if !ok {
			t.Errorf("Match(%q) = no match, want %q", pw, want)
			continue
		}
		if got != want {
			t.Errorf("Match(%q) = %q, want %q", pw, got, want)
		}
	}

	accept := []string{
		"Xk9#dragonQz",      // word only as substring
		"Horse7battery",     // horse, battery not in list
		"dragonfly#42",      // "fly" not in list
		"blue-sky-dog-sun!", // 4 words: passphrase
		"Tr0ub4dor&3",       // not a word
		"zz#77qq",           // no words
		"12345678!",         // no letters
		"passwordx1",        // "x" glued to word: not fully segmentable
	}
	for _, pw := range accept {
		if w, ok := d.Match(pw); ok {
			t.Errorf("Match(%q) = %q, want no match", pw, w)
		}
	}
}

func TestWordDictionary_MaxConcatWords(t *testing.T) {
	d := NewWordDictionary(DictOptions{MaxConcatWords: 2})
	if err := d.LoadReader(strings.NewReader(testWords), LoadOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Match("blue_sky_dog!"); ok {
		t.Error("3 words must pass with MaxConcatWords=2")
	}
	if _, ok := d.Match("blue_sky!7"); !ok {
		t.Error("2 words must fail with MaxConcatWords=2")
	}
}

func TestWordDictionary_LoadOptions(t *testing.T) {
	d := NewWordDictionary(DictOptions{})
	_ = d.LoadReader(strings.NewReader(testWords), LoadOptions{MaxWords: 3})
	if d.Len() != 3 {
		t.Errorf("MaxWords=3: Len = %d", d.Len())
	}

	d = NewWordDictionary(DictOptions{})
	_ = d.LoadReader(strings.NewReader(testWords), LoadOptions{MaxWords: -1})
	if d.Len() != 18 {
		t.Errorf("MaxWords=-1: Len = %d, want 18", d.Len())
	}

	d = NewWordDictionary(DictOptions{})
	_ = d.LoadReader(strings.NewReader(testWords), LoadOptions{MinCount: 50})
	// password dragon summer winter sun flower
	if d.Len() != 6 {
		t.Errorf("MinCount=50: Len = %d", d.Len())
	}

	// "'s" and "x" are too short; "don't" becomes "dont".
	d = testDict(t)
	if _, ok := d.words["dont"]; !ok {
		t.Error("don't not stored as dont")
	}
	if _, ok := d.words["s"]; ok {
		t.Error("single letters must be skipped")
	}
}

func TestLoadFS(t *testing.T) {
	fsys := fstest.MapFS{
		"dictionaries/en.txt": {Data: []byte("password 10\n")},
		"dictionaries/es.txt": {Data: []byte("contraseña\n")},
		"dictionaries/fr.txt": {Data: []byte("# empty\n")},
		"dictionaries/x.md":   {Data: []byte("ignored\n")},
	}
	d := NewWordDictionary(DictOptions{})
	if err := d.LoadFS(fsys, "dictionaries", DefaultLoadOptions()); err != nil {
		t.Fatal(err)
	}
	if d.Len() != 2 {
		t.Errorf("Len = %d, want 2", d.Len())
	}
	if _, ok := d.Match("Contrasena#1"); !ok {
		t.Error("contraseña not matched")
	}
	if err := d.LoadFS(fsys, "missing", LoadOptions{}); err == nil {
		t.Error("expected error for dir without *.txt")
	}
}

func writeDict(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadFile(t *testing.T) {
	dir := writeDict(t, map[string]string{"en.txt": "dragon 2\nsummer 1\n"})
	d := NewWordDictionary(DictOptions{})
	if err := d.LoadFile(filepath.Join(dir, "en.txt"), LoadOptions{}); err != nil {
		t.Fatal(err)
	}
	if d.Len() != 2 {
		t.Errorf("Len = %d, want 2", d.Len())
	}
	if err := d.LoadFile(filepath.Join(dir, "nope.txt"), LoadOptions{}); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestNew_DictionaryDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DictionaryDir = writeDict(t, map[string]string{
		"en.txt": "dragon 1\n",
		"es.txt": "contraseña\n",
		"fr.txt": "# empty\n",
	})
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"Dragon#2024", "Contrasena#1"} {
		if s := v.Validate("user", pw); s.Rules.DictionaryRule || s.Valid {
			t.Errorf("%q: expected dictionary failure: %+v", pw, s)
		}
	}
	if s := v.Validate("user", "G7#kLm2!pQ"); !s.Valid {
		t.Errorf("expected valid: %+v", s)
	}
}

func TestNew_Errors(t *testing.T) {
	tests := map[string]Config{
		"missing dir":  {DictionaryDir: filepath.Join(t.TempDir(), "missing")},
		"dir and dict": {DictionaryDir: "dictionaries", Dictionary: NoopDictionary{}},
	}
	for name, cfg := range tests {
		if v, err := New(cfg); err == nil || v != nil {
			t.Errorf("%s: expected error, got v=%v err=%v", name, v, err)
		}
	}
}

func TestNew_EmptyDictionaryDirSkipped(t *testing.T) {
	tests := map[string]struct {
		files map[string]string
		msg   string
	}{
		"no txt files": {map[string]string{"x.md": "dragon\n"}, "no *.txt dictionary files"},
		"empty dir":    {map[string]string{}, "no *.txt dictionary files"},
		"no words":     {map[string]string{"en.txt": "# empty\n"}, "no words"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.DictionaryDir = writeDict(t, tt.files)
			cfg.Logger = slog.New(slog.NewTextHandler(&buf, nil))

			v, err := New(cfg)
			if err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if _, ok := v.cfg.Dictionary.(NoopDictionary); !ok {
				t.Errorf("Dictionary = %T, want NoopDictionary", v.cfg.Dictionary)
			}
			if !v.Validate("user", "Dragon#2024").Rules.DictionaryRule {
				t.Error("dictionary check must be skipped")
			}
			if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, tt.msg) ||
				!strings.Contains(out, cfg.DictionaryDir) {
				t.Errorf("warning not logged as expected: %q", out)
			}
		})
	}
}

func TestNew_NilDictionary(t *testing.T) {
	v, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.cfg.Dictionary.(NoopDictionary); !ok {
		t.Errorf("Dictionary = %T, want NoopDictionary", v.cfg.Dictionary)
	}
}

func TestInit(t *testing.T) {
	t.Cleanup(func() {
		if err := Init(DefaultConfig()); err != nil {
			t.Fatal(err)
		}
	})
	const pw = "Dragon#2024"

	if !Validate("user", pw).Rules.DictionaryRule {
		t.Fatal("before Init: dictionary must not be used")
	}

	cfg := DefaultConfig()
	cfg.DictionaryDir = writeDict(t, map[string]string{"en.txt": "dragon 1\n"})
	if err := Init(cfg); err != nil {
		t.Fatal(err)
	}
	if Validate("user", pw).Rules.DictionaryRule {
		t.Error("after Init: dictionary must be used by package-level Validate")
	}

	// Failed Init keeps the current default.
	bad := DefaultConfig()
	bad.DictionaryDir = filepath.Join(t.TempDir(), "missing")
	if err := Init(bad); err == nil {
		t.Fatal("expected Init error")
	}
	if Validate("user", pw).Rules.DictionaryRule {
		t.Error("failed Init must keep previous default")
	}

	// Custom Dictionary.
	cfg = DefaultConfig()
	cfg.Dictionary = fakeDict{word: "dragon#2024"}
	if err := Init(cfg); err != nil {
		t.Fatal(err)
	}
	if Validate("user", pw).Rules.DictionaryRule {
		t.Error("custom dictionary must be used")
	}
}

func TestInit_Concurrent(t *testing.T) {
	t.Cleanup(func() { _ = Init(DefaultConfig()) })
	cfg := DefaultConfig()
	cfg.Dictionary = fakeDict{word: "dragon#2024"}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				Validate("user", "Dragon#2024")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = Init(cfg)
			}
		}()
	}
	wg.Wait()
}

// TestRealDictionaries uses the word lists in $PASSWDRULES_DICT_DIR, if set.
func TestRealDictionaries(t *testing.T) {
	dir := os.Getenv("PASSWDRULES_DICT_DIR")
	if dir == "" {
		t.Skip("PASSWDRULES_DICT_DIR not set")
	}
	cfg := DefaultConfig()
	cfg.DictionaryDir = dir
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"P@ssw0rd!", "Summer2024!", "Dragon#2024", "monkey123"} {
		if v.Validate("user", pw).Rules.DictionaryRule {
			t.Errorf("%q must fail dictionary rule", pw)
		}
	}
	for _, pw := range []string{"G7#kLm2!pQ", "Xk9#dragonQz", "Tr0ub4dor&3"} {
		if !v.Validate("user", pw).Rules.DictionaryRule {
			t.Errorf("%q must pass dictionary rule", pw)
		}
	}
}

func TestDisabledDictionary_SkipsLoad(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.DictionaryDir = filepath.Join(t.TempDir(), "missing")
	cfg.DisabledRules = []string{RuleDictionary}
	cfg.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	v, err := New(cfg)
	if err != nil {
		t.Fatalf("disabled dictionary must not load DictionaryDir: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("unexpected log: %s", buf.String())
	}
	if !v.Validate("user", "Dragon#2024").Rules.DictionaryRule {
		t.Error("disabled dictionary rule must pass")
	}
}

func TestWordDictionary_Add(t *testing.T) {
	d := NewWordDictionary(DictOptions{})
	_ = d.LoadReader(strings.NewReader("password\n"), LoadOptions{})
	for word, ok := range map[string]bool{"Dragon": true, "Corazón": true, "don't": true, "abc123": false, "x": false, "": false} {
		if got := d.Add(word); got != ok {
			t.Errorf("Add(%q) = %v, want %v", word, got, ok)
		}
	}
	if d.words["password"] != 0 || d.words["dragon"] != 1 {
		t.Errorf("ranks: password=%d dragon=%d", d.words["password"], d.words["dragon"])
	}
	if _, ok := d.Match("Corazon#7"); !ok {
		t.Error("added word must match")
	}
}

func TestLoadDictionaries_NotDir(t *testing.T) {
	dir := writeDict(t, map[string]string{"en.txt": "dragon\n"})
	if _, err := LoadDictionaries(filepath.Join(dir, "en.txt"), DictOptions{}, LoadOptions{}); err == nil {
		t.Error("expected error for a file path")
	}
}
