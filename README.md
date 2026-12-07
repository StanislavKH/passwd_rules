# passwdrules

Go package `passwdrules` — validates passwords against the account password policy and returns per-rule status.

## Policy

| Rule | Required | Description |
|---|---|---|
| `min_length_rule` | yes | min length in characters (default 8, `0` disables) |
| `max_length_rule` | yes | max length in characters (default 64, `0` disables) |
| `letters_rule` | yes | at least 1 letter (accented letters accepted) |
| `numbers_rule` | info | at least 1 number `0-9` |
| `symbols_rule` | info | at least 1 symbol ``~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \ | ; : ' " , . < > / ?`` |
| `numbers_or_symbols_rule` | yes | number OR symbol present |
| `allowed_chars_rule` | yes | only letters, numbers and the symbols above |
| `pattern_rule` | yes | not (almost) only keyboard runs, repeats or sequences: `qwerty`, `1q2w3e4r`, `aaaaaaa1`, `abcd1234` |
| `dictionary_rule` | yes | not a dictionary word or short word chain (en/es/fr + any `*.txt`) |
| `username_rule` | yes | not the username or a trivial variation of it |

## Install

```sh
go get github.com/StanislavKH/passwdrules
```

```go
import "github.com/StanislavKH/passwdrules"
```

Runnable examples: `example_test.go` (shown on pkg.go.dev, checked by `go test`). Word lists are **not** part of the module — keep them in your app (see [Dictionaries](#dictionaries)).

## Usage

```go
cfg := passwdrules.DefaultConfig()
cfg.DictionaryDir = "/etc/myapp/dictionaries" // loaded once by New / Init

// Option 1: own validator (inject where needed)
v, err := passwdrules.New(cfg)
if err != nil { ... }
st := v.Validate(username, password)

// Option 2: package-level validator
if err := passwdrules.Init(cfg); err != nil { ... }
st = passwdrules.Validate(username, password)
```

`Config`:

| Field | Default | Description |
|---|---|---|
| `MinLength` | 8 | `0` disables |
| `MaxLength` | 64 | `0` disables; must be ≥ `MinLength` |
| `MinUsernameLength` | 3 | shorter usernames: exact match only |
| `DictionaryDir` | `""` | folder with `*.txt` word lists; empty = no dictionary check |
| `DictOptions` | `MinWordLen 3`, `MaxConcatWords 3` | matching options |
| `LoadOptions` | `MaxWords 100000` | per file; `0` = default, `-1` = no limit; `MinCount` |
| `Dictionary` | `nil` | custom `Dictionary` instead of `DictionaryDir` |
| `Logger` | `slog.Default()` | warnings |
| `DisabledRules` | `nil` (all enabled) | rule names to turn off, e.g. `[]string{passwdrules.RuleDictionary}` |

`New` / `Init` return an error if `DictionaryDir` does not exist or is not a folder, or if both `DictionaryDir` and `Dictionary` are set. If the folder has no `*.txt` files or no valid words, a warning is logged (`Config.Logger`, default `slog.Default()`) and the dictionary check is skipped:

```
WARN passwdrules: no *.txt dictionary files, dictionary check skipped dir=/home/
``` A failed `Init` keeps the previous default. Until `Init` is called, package-level `Validate` uses `DefaultConfig()` without a dictionary.

### Enabling / disabling rules

All rules are enabled by default. Turn rules off by name:

```go
cfg := passwdrules.DefaultConfig()
cfg.DisabledRules = []string{passwdrules.RuleDictionary, passwdrules.RuleUsername}
```

Can be disabled: `min_length_rule`, `max_length_rule`, `letters_rule`, `numbers_or_symbols_rule`, `allowed_chars_rule`, `pattern_rule`, `dictionary_rule`, `username_rule`. `numbers_rule` / `symbols_rule` are informational and always reported; any other name makes `New` / `Init` return an error.

A disabled rule is not evaluated, is reported as `true` in `rules` and never appears in `failed`. With `dictionary_rule` disabled, `DictionaryDir` is not loaded.

Load once at startup (100k words/file: ~0.6 s, ~4 MB). Validators are read-only afterwards and safe for concurrent use.

JSON:

```json
{
  "valid": false,
  "rules": {
    "min_length_rule": true,
    "max_length_rule": true,
    "letters_rule": true,
    "numbers_rule": true,
    "symbols_rule": true,
    "numbers_or_symbols_rule": true,
    "allowed_chars_rule": true,
    "pattern_rule": true,
    "dictionary_rule": true,
    "username_rule": false
  },
  "failed": ["username_rule"]
}
```

`failed` is `[]` when valid. In Go: `st.Valid`, `st.Rules.UsernameRule`, `st.Failed`.

## Pattern rule

Fails when the password is made (almost) entirely of predictable runs of 3+ characters, with at most 2 characters outside them:

- keyboard runs, also reversed: `qwerty`, `asdf`, `zxcvbnm`, `1qaz2wsx`, `1q2w3e4r`, `!@#$`, AZERTY `azerty` / `qsdf`, QWERTZ `qwertz`
- repeats of a character or a block of up to 4: `aaaa`, `1111`, `ababab`, `xk9#xk9#xk9#`
- sequences of letters or digits: `abcd`, `1234`, `9876`, `zyx`

A pattern inside an otherwise random password does not count: `Gq7#asdf!Lm` passes. Random passwords are almost never rejected (≈0.006% at 8 characters, 0 at 10+).

## Max length

Default 64 characters (NIST SP 800-63B: allow at least 64). Passwords over `MaxLength` fail `max_length_rule` and skip the pattern, dictionary and username rules (reported as `true`), so very long input cannot make `Validate` slow.

## Username rule

Both sides are normalized (case fold, accents folded, combining marks removed, fullwidth → ASCII), then the password fails if it:

- equals or contains the username (`fred`, `fred1`, `1fred`, `my#fred#pw9`)
- matches through leet substitutions (`fr3d`, `phr3d` is not covered)
- matches after removing separators / digits (`f.r.e.d1`, `f1r2e3d4`)
- contains the reversed username (`derf99!`)
- is one edit away from the username (`frde#1`)

Usernames shorter than `MinUsernameLength` are checked for exact match only.

## Dictionaries

Dictionaries are not shipped with the module (an English list alone is ~18 MB). Keep them in your application and point `Config.DictionaryDir` at the folder:

```
/etc/myapp/dictionaries/
├── en.txt
├── es.txt
└── fr.txt
```

Source: word frequency lists from [wasi-master/wmkeyboard-data](https://github.com/wasi-master/wmkeyboard-data/blob/master/data/) (`word count` per line, most common first). To add a language, take its list from there and save it as `<lang>.txt` in your dictionaries folder.

Any `*.txt` in the dir is loaded. Line format: `word` or `word count` (frequency lists, most common first). `#` comments and blank lines are skipped. Words are normalized; apostrophes removed (`don't` → `dont`); entries with non-letters or a single letter are skipped.

Lower-level API: `LoadDictionaries(dir, DictOptions, LoadOptions)`, `NewWordDictionary`, `LoadFile`, `LoadReader`, `LoadFS` (works with `embed.FS`), `Add`.

Matching (on the normalized password):

| Password | Result | Why |
|---|---|---|
| `password`, `PASSWORD123` | reject | word + padding |
| `P@ssw0rd!`, `B4n4n4s!` | reject | leet |
| `Summer2024!Winter`, `w1nter#Sun` | reject | words separated by numbers/symbols |
| `SunFlowerDog`, `letmein1` | reject | concatenation (≤ `MaxConcatWords`) |
| `Corazón1!`, `cœur!2` | reject | accents / ligatures folded |
| `Xk9#dragonQz` | accept | word only as a substring |
| `Tr0ub4dor&3` | accept | 2-letter groups are never words |
| `blue-sky-dog-sun!` | accept | 4+ words: passphrase |

`MaxWords` 100k: ~4 MB heap, ~0.6 s load, ~5 µs per `Match`. The noisy tail of frequency lists (count 1–2) is junk; raise `MaxWords` only together with `MinCount`.

## Testing

```sh
go test ./...
PASSWDRULES_DICT_DIR=/path/to/dictionaries go test ./...   # also runs against real word lists
```

## License

[MIT](LICENSE). Word lists are not part of this repo and keep their own licenses.
