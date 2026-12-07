package passwdrules

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestMessages(t *testing.T) {
	v, err := New(Config{MinLength: 10, MaxLength: 20})
	if err != nil {
		t.Fatal(err)
	}
	s := v.Validate("user", "1234")
	want := []Failure{
		{RuleMinLength, "Password must be at least 10 characters long."},
		{RuleLetters, "Password must contain at least one letter."},
		{RuleCommonPassword, "Password is too common. Choose a less predictable password."},
		{RulePattern, "Password must not be a keyboard pattern, repeated characters or a sequence (like qwerty, aaaa or 1234)."},
	}
	if !reflect.DeepEqual(s.Failed, want) {
		t.Errorf("Failed = %+v", s.Failed)
	}

	s = v.Validate("user", "Gq7#Lm2!pQx9zR4w)K8$v") // 21 chars
	if want := []Failure{{RuleMaxLength, "Password must be at most 20 characters long."}}; !reflect.DeepEqual(s.Failed, want) {
		t.Errorf("max length: %+v", s.Failed)
	}

	// Valid: "failed": [] in JSON.
	s = v.Validate("user", "Gq7#Lm2!pQx")
	b, _ := json.Marshal(s)
	if !s.Valid || !strings.Contains(string(b), `"failed":[]`) {
		t.Errorf("valid: %s", b)
	}
}

func TestMessages_MaxBytes(t *testing.T) {
	v, err := New(Config{MinLength: 8, MaxLength: 64, MaxBytes: 72})
	if err != nil {
		t.Fatal(err)
	}
	// 44 chars, 84 bytes: bytes message.
	s := v.Validate("user", "Gq7#"+strings.Repeat("é", 40))
	if len(s.Failed) != 1 || s.Failed[0].Rule != RuleMaxLength || !strings.Contains(s.Failed[0].Message, "at most 72 bytes") {
		t.Errorf("bytes message: %+v", s.Failed)
	}
	// 68 chars: characters message.
	s = v.Validate("user", strings.Repeat("Gq7#", 17)) // 68 chars, 68 bytes
	if len(s.Failed) != 1 || s.Failed[0].Rule != RuleMaxLength || !strings.Contains(s.Failed[0].Message, "at most 64 characters") {
		t.Errorf("chars message: %+v", s.Failed)
	}
}

func TestMessages_Languages(t *testing.T) {
	en := MessagesEN()
	for name, m := range map[string]Messages{"es": MessagesES(), "fr": MessagesFR()} {
		if len(m) != len(en) {
			t.Errorf("%s: %d messages, want %d", name, len(m), len(en))
		}
		for k := range en {
			if m[k] == "" {
				t.Errorf("%s: missing %q", name, k)
			}
		}
	}

	v, err := New(Config{MinLength: 8, Messages: MessagesES()})
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Validate("user", "abc"); s.Failed[0].Message != "La contraseña debe tener al menos 8 caracteres." {
		t.Errorf("es: %+v", s.Failed)
	}

	v, _ = New(Config{MinLength: 8, Messages: MessagesFR()})
	if s := v.Validate("user", "Gq7 #Lm2x"); !strings.Contains(s.Failed[0].Message, "~ ! @ # $") {
		t.Errorf("fr symbols placeholder: %+v", s.Failed)
	}
}

func TestMessages_Custom(t *testing.T) {
	v, err := New(Config{MinLength: 12, Messages: Messages{RuleMinLength: "Min {min_length}!"}})
	if err != nil {
		t.Fatal(err)
	}
	s := v.Validate("user", "zq")
	want := []Failure{
		{RuleMinLength, "Min 12!"},
		{RuleNumbersOrSymbols, "Password must contain at least one number or symbol (~ ! @ # $ % ^ & * ( ) - _ = + [ { ] } \\ | ; : ' \" , . < > / ?)."},
	}
	if !reflect.DeepEqual(s.Failed, want) {
		t.Errorf("custom + fallback: %+v", s.Failed)
	}

	if _, err := New(Config{Messages: Messages{"min_lenght_rule": "typo"}}); err == nil {
		t.Error("expected error for unknown message key")
	}

	// MessagesEN returns a copy.
	m := MessagesEN()
	m[RuleLetters] = "changed"
	if MessagesEN()[RuleLetters] == "changed" {
		t.Error("MessagesEN must return a copy")
	}
}
