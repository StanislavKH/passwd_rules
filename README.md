# passwdrules

Go package for validating passwords against a configurable policy. Returns the result of each rule, a message for each failure (English, Spanish, French or your own) and a strength estimate.

## Install

```sh
go get github.com/StanislavKH/passwdrules
```

Requires Go 1.23+.

## Usage

```go
import "github.com/StanislavKH/passwdrules"

cfg := passwdrules.DefaultConfig()
cfg.DictionaryDir = "/etc/myapp/dictionaries"

v, err := passwdrules.New(cfg)
if err != nil {
    return err
}
st := v.Validate(username, password)
if !st.Valid {
    for _, f := range st.Failed {
        fmt.Println(f.Rule, f.Message)
    }
}
```

Or use the package-level validator:

```go
if err := passwdrules.Init(cfg); err != nil {
    return err
}
st := passwdrules.Validate(username, password)
```

Until `Init` is called, `passwdrules.Validate` uses `DefaultConfig()` without a dictionary. A failed `Init` keeps the previous validator. Validators are safe for concurrent use.

More examples: [example_test.go](example_test.go).

## Result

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
    "common_password_rule": true,
    "pattern_rule": true,
    "dictionary_rule": true,
    "username_rule": false
  },
  "failed": [
    {
      "rule": "username_rule",
      "message": "Password must not contain your username or a variation of it."
    }
  ],
  "strength": { "score": 1, "label": "weak", "entropy_bits": 40.3 }
}
```

`failed` is `[]` when the password is valid. In Go: `st.Valid`, `st.Rules.UsernameRule`, `st.Failed[i].Rule`, `st.Failed[i].Message`, `st.FailedRules()`.

## Rules

| Rule | Checks |
|---|---|
| `min_length_rule` | at least `MinLength` characters (default 8) |
| `max_length_rule` | at most `MaxLength` characters (default 64) and `MaxBytes` bytes (off by default) |
| `letters_rule` | at least one letter |
| `numbers_or_symbols_rule` | at least one number or symbol |
| `allowed_chars_rule` | only letters, numbers and ``~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \ | ; : ' " , . < > / ?`` |
| `common_password_rule` | not one of the 100,000 most common passwords, or a variant of one |
| `pattern_rule` | not mostly keyboard runs, repeats or sequences |
| `dictionary_rule` | not a dictionary word or a short chain of words |
| `username_rule` | not the username or a variation of it |

`numbers_rule` and `symbols_rule` are informational and do not affect `valid`.

## Configuration

| Field | Default | Description |
|---|---|---|
| `MinLength` | 8 | `0` disables |
| `MaxLength` | 64 | `0` disables |
| `MaxBytes` | 0 | maximum UTF-8 bytes; set 72 for bcrypt |
| `MinUsernameLength` | 3 | shorter usernames only match exactly |
| `LetterScripts` | Latin | Unicode scripts counted as letters |
| `BlocklistDir` | — | folder with `*.txt` lists of more passwords to reject |
| `DictionaryDir` | — | folder with `*.txt` word lists |
| `DictOptions` | `MinWordLen: 3`, `MaxConcatWords: 3` | dictionary matching |
| `LoadOptions` | `MaxWords: 100000` | words per file; `-1` = no limit; `MinCount` |
| `Dictionary` | — | custom `Dictionary`, instead of `DictionaryDir` |
| `Messages` | English | message overrides |
| `DisabledRules` | — | rules to skip |
| `Logger` | `slog.Default()` | warnings |

`New` returns an error for an invalid configuration, a missing `DictionaryDir` or `BlocklistDir`, or both `DictionaryDir` and `Dictionary` set. A `DictionaryDir` without word lists logs a warning and the dictionary rule is skipped.

### Disabling rules

```go
cfg.DisabledRules = []string{passwdrules.RuleDictionary, passwdrules.RuleUsername}
```

A disabled rule is not evaluated, reports `true` and never appears in `failed`. With `dictionary_rule` disabled, `DictionaryDir` is not loaded.

## Messages

Messages use the configured limits, e.g. "Password must be at least 8 characters long.". English is the default; Spanish and French are built in:

```go
cfg.Messages = passwdrules.MessagesES() // or MessagesFR()
```

Override any message. Missing keys fall back to English; unknown keys are an error.

```go
cfg.Messages = passwdrules.Messages{
    passwdrules.RuleMinLength: "Use at least {min_length} characters.",
}
```

Keys are the rule names and `MsgMaxBytes`. Placeholders: `{min_length}`, `{max_length}`, `{max_bytes}`, `{symbols}`.

## Strength

`strength` estimates how hard the password is to guess. It does not affect `valid`.

| `score` | `label` | `entropy_bits` |
|---|---|---|
| 0 | `very_weak` | < 25 |
| 1 | `weak` | < 35 |
| 2 | `fair` | < 50 |
| 3 | `strong` | < 65 |
| 4 | `very_strong` | ≥ 65 |

`entropy_bits` is the cheapest way to build the password from:

- single characters: log2 of the character pool used (`a-z` 26, `A-Z` 26, `0-9` 10, symbols 31, other letters 32);
- keyboard runs, repeats and sequences: log2(length) + 5;
- years 1900–2099: log2(200);
- dates such as `12051990`, `05/12/1990`, `1990-12-05`, `5.12.90`: log2(31 × 12 × 200);
- dictionary words and names, also with leet: log2(rank) + 1, where rank is the position in the frequency list;
- repeated parts such as `dragondragon`: the part once, plus log2(number of repeats).

Common passwords score 0. Passwords failing `pattern_rule`, `dictionary_rule` or `username_rule` score at most 1. Without dictionaries, words are not recognized and scores are higher.

With the English word list:

| Password | Score |
|---|---|
| `P@ssw0rd!`, `Summer2024!`, `ilovemydog2020`, `05/12/1990`, `dragondragon` | 0 |
| `Horse7battery` | 1 |
| random 8 characters | 2 |
| `Xk9#dragonQz`, random 10 characters | 3 |
| `correct-horse-battery-staple`, random 12+ characters | 4 |

## Common passwords

`common_password_rule` rejects the passwords in the built-in list: the NCSC top 100,000 breached passwords (from Have I Been Pwned data), embedded in the package (835 KB, loaded on first use in about 20 ms, 4 MB of memory). The check ignores case, accents, leet and numbers or symbols around the password: `Password`, `P@ssw0rd`, `monkey123!` and `Dragon2024!` all fail.

Add your own lists, e.g. company or product names, with one password per line:

```go
cfg.BlocklistDir = "/etc/myapp/blocklist"
```

The lists are plain text: they are public, matching needs the original text to handle case, leet and variants, and plain text is smaller and easy to review.

## Dictionaries

Word lists are not part of the module. Keep them in your application:

```
/etc/myapp/dictionaries/
├── en.txt
├── es.txt
└── fr.txt
```

All `*.txt` files are loaded. Each line is `word` or `word count`, most common first; `#` lines are comments. Frequency lists for many languages are available at [wasi-master/wmkeyboard-data](https://github.com/wasi-master/wmkeyboard-data/blob/master/data/). By default the first 100,000 words of each file are loaded (about 50 ms and 4 MB per file).

A password fails `dictionary_rule` when, ignoring case, accents, leet and the numbers and symbols between words, it consists of one to `MaxConcatWords` words:

| Password | Result |
|---|---|
| `password`, `PASSWORD123`, `P@ssw0rd!` | fails |
| `Summer2024!Winter`, `SunFlowerDog`, `Corazón1!` | fails |
| `Xk9#dragonQz` | passes: the word is part of random text |
| `blue-sky-dog-sun!` | passes: more than 3 words |

Lower-level API: `LoadDictionaries`, `NewWordDictionary`, `WordDictionary.LoadFile`, `LoadReader`, `LoadFS` (e.g. with `embed.FS`) and `Add`.

## Username rule

After normalizing case, accents and leet, the password fails if it contains the username (`fred1`, `1fred`, `Fr3d!`), contains it with separators (`f.r.e.d1`), contains it reversed (`derf99!`), or is one edit away from it (`frde#1`). Usernames shorter than `MinUsernameLength` only match exactly.

## Pattern rule

The password fails if it consists of runs of 3+ characters with at most 2 other characters:

- keyboard runs, also reversed: `qwerty`, `asdf`, `1qaz2wsx`, `1q2w3e4r`, `!@#$`, AZERTY and QWERTZ rows;
- repeats of a character or a block of up to 4: `aaaa`, `ababab`;
- sequences of letters or digits: `abcd`, `9876`.

A pattern inside random text passes: `Gq7#asdf!Lm`.

## Letters and scripts

By default only Latin letters count, including accented ones (`á ñ é ç œ ß ł`). Other scripts fail `allowed_chars_rule`. To allow them:

```go
cfg.LetterScripts = []*unicode.RangeTable{unicode.Latin, unicode.Cyrillic}
cfg.LetterScripts = []*unicode.RangeTable{unicode.Letter} // any script
```

Input is NFC-normalized, so a letter followed by a combining accent counts as one letter.

## Length and bcrypt

`MaxLength` defaults to 64 characters, as NIST SP 800-63B recommends allowing at least 64. Passwords over the limit skip the pattern, dictionary and username rules, which keeps validation fast for long input.

bcrypt uses at most 72 bytes and `golang.org/x/crypto/bcrypt` rejects longer input. A 64-character password with accented or non-Latin letters can exceed 72 bytes, so set:

```go
cfg.MaxBytes = 72
```

## Performance

`Validate` takes about 15–70 µs and a few KB of memory for typical passwords, and about 230 µs at 64 characters, with the English word list loaded.

## Testing

```sh
go test ./...
go test -bench . -benchmem
go test -fuzz FuzzValidate -fuzztime 1m
PASSWDRULES_DICT_DIR=/path/to/dictionaries go test ./...   # with real word lists
```

## License

[MIT](LICENSE).
