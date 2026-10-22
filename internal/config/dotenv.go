package config

import (
	"os"
	"regexp"
	"strings"
)

// The .env parser follows python-dotenv (used by dexus-vault), so existing
// files mean the same thing: only ${NAME} and ${NAME:-default} are expanded,
// never a bare $NAME, so values such as passwords with "$" stay intact.
// Expansion looks at earlier values in the file first, then the environment.

var (
	dotenvKey   = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=`)
	dotenvBrace = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)
)

// readDotenv parses a .env file; a missing or unreadable file yields nothing.
func readDotenv(path string) map[string]string {
	data, err := os.ReadFile(path) // #nosec G304 -- path chosen by the operator
	if err != nil {
		return nil
	}
	return parseDotenv(string(data))
}

func parseDotenv(text string) map[string]string {
	values := map[string]string{}
	rest := text
	for rest != "" {
		line, remainder, _ := strings.Cut(rest, "\n")
		rest = remainder
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		match := dotenvKey.FindStringSubmatchIndex(line)
		if match == nil {
			continue
		}
		key := line[match[2]:match[3]]
		raw := strings.TrimLeft(line[match[1]:], " \t")

		var value string
		switch {
		case strings.HasPrefix(raw, `"`):
			value, rest = quoted(raw[1:]+"\n"+rest, '"')
			value = unescapeDouble(value)
		case strings.HasPrefix(raw, "'"):
			value, rest = quoted(raw[1:]+"\n"+rest, '\'')
			value = strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(value)
		default:
			value = unquoted(raw)
		}
		values[key] = expand(value, values)
	}
	return values
}

// quoted returns the text up to the closing quote (which may be on a later
// line) and the input after the rest of that line.
func quoted(text string, quote byte) (string, string) {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '\\' && i+1 < len(text) {
			b.WriteByte(c)
			b.WriteByte(text[i+1])
			i++
			continue
		}
		if c == quote {
			_, after, _ := strings.Cut(text[i+1:], "\n")
			return b.String(), after
		}
		b.WriteByte(c)
	}
	// unterminated: take the line as it is
	line, after, _ := strings.Cut(text, "\n")
	return line, after
}

func unescapeDouble(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\'`, `'`).Replace(s)
}

func unquoted(raw string) string {
	// an inline comment needs whitespace before the #
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			raw = raw[:i]
			break
		}
	}
	return strings.TrimSpace(raw)
}

func expand(value string, earlier map[string]string) string {
	return dotenvBrace.ReplaceAllStringFunc(value, func(ref string) string {
		parts := dotenvBrace.FindStringSubmatch(ref)
		if v, ok := earlier[parts[1]]; ok {
			return v
		}
		if v, ok := os.LookupEnv(parts[1]); ok {
			return v
		}
		return parts[2]
	})
}
