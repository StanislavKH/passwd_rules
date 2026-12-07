package passwdrules

import (
	"fmt"
	"strconv"
	"strings"
)

// MsgMaxBytes is the message key for max_length_rule failing on MaxBytes.
const MsgMaxBytes = "max_length_rule.bytes"

// Messages maps rule names and MsgMaxBytes to messages. Placeholders:
// {min_length}, {max_length}, {max_bytes}, {symbols}.
type Messages map[string]string

// MessagesEN returns the English messages, the default.
func MessagesEN() Messages {
	return Messages{
		RuleMinLength:        "Password must be at least {min_length} characters long.",
		RuleMaxLength:        "Password must be at most {max_length} characters long.",
		MsgMaxBytes:          "Password is too long: it must be at most {max_bytes} bytes (accented and non-Latin letters take 2 or more bytes each).",
		RuleLetters:          "Password must contain at least one letter.",
		RuleNumbersOrSymbols: "Password must contain at least one number or symbol ({symbols}).",
		RuleAllowedChars:     "Password contains characters that are not allowed. Use letters, numbers and these symbols: {symbols}",
		RuleCommonPassword:   "Password is too common. Choose a less predictable password.",
		RulePattern:          "Password must not be a keyboard pattern, repeated characters or a sequence (like qwerty, aaaa or 1234).",
		RuleDictionary:       "Password must not be a dictionary word or a combination of common words.",
		RuleUsername:         "Password must not contain your username or a variation of it.",
	}
}

// MessagesES returns the Spanish messages.
func MessagesES() Messages {
	return Messages{
		RuleMinLength:        "La contraseña debe tener al menos {min_length} caracteres.",
		RuleMaxLength:        "La contraseña debe tener como máximo {max_length} caracteres.",
		MsgMaxBytes:          "La contraseña es demasiado larga: debe tener como máximo {max_bytes} bytes (las letras acentuadas y no latinas ocupan 2 o más bytes cada una).",
		RuleLetters:          "La contraseña debe contener al menos una letra.",
		RuleNumbersOrSymbols: "La contraseña debe contener al menos un número o un símbolo ({symbols}).",
		RuleAllowedChars:     "La contraseña contiene caracteres no permitidos. Use letras, números y estos símbolos: {symbols}",
		RuleCommonPassword:   "La contraseña es demasiado común. Elija una contraseña menos predecible.",
		RulePattern:          "La contraseña no debe ser un patrón de teclado, caracteres repetidos ni una secuencia (como qwerty, aaaa o 1234).",
		RuleDictionary:       "La contraseña no debe ser una palabra del diccionario ni una combinación de palabras comunes.",
		RuleUsername:         "La contraseña no debe contener su nombre de usuario ni una variación de este.",
	}
}

// MessagesFR returns the French messages.
func MessagesFR() Messages {
	return Messages{
		RuleMinLength:        "Le mot de passe doit contenir au moins {min_length} caractères.",
		RuleMaxLength:        "Le mot de passe doit contenir au plus {max_length} caractères.",
		MsgMaxBytes:          "Le mot de passe est trop long : il doit faire au plus {max_bytes} octets (les lettres accentuées et non latines occupent 2 octets ou plus chacune).",
		RuleLetters:          "Le mot de passe doit contenir au moins une lettre.",
		RuleNumbersOrSymbols: "Le mot de passe doit contenir au moins un chiffre ou un symbole ({symbols}).",
		RuleAllowedChars:     "Le mot de passe contient des caractères non autorisés. Utilisez des lettres, des chiffres et ces symboles : {symbols}",
		RuleCommonPassword:   "Ce mot de passe est trop courant. Choisissez un mot de passe moins prévisible.",
		RulePattern:          "Le mot de passe ne doit pas être une suite de touches du clavier, des caractères répétés ou une séquence (comme azerty, aaaa ou 1234).",
		RuleDictionary:       "Le mot de passe ne doit pas être un mot du dictionnaire ni une combinaison de mots courants.",
		RuleUsername:         "Le mot de passe ne doit pas contenir votre nom d'utilisateur ni une variante de celui-ci.",
	}
}

var symbolsList = func() string {
	parts := make([]string, 0, len(symbols))
	for _, r := range symbols {
		parts = append(parts, string(r))
	}
	return strings.Join(parts, " ")
}()

// buildMessages merges custom over English and fills placeholders.
func buildMessages(custom Messages, cfg Config) (Messages, error) {
	out := MessagesEN()
	for k, msg := range custom {
		if _, ok := out[k]; !ok {
			return nil, fmt.Errorf("passwdrules: unknown message key %q", k)
		}
		out[k] = msg
	}
	r := strings.NewReplacer(
		"{min_length}", strconv.Itoa(cfg.MinLength),
		"{max_length}", strconv.Itoa(cfg.MaxLength),
		"{max_bytes}", strconv.Itoa(cfg.MaxBytes),
		"{symbols}", symbolsList,
	)
	for k, msg := range out {
		out[k] = r.Replace(msg)
	}
	return out, nil
}
