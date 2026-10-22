package config

import (
	"os"
	"testing"
)

// Expected values are the output of python-dotenv 1.2 (dotenv_values) for
// the same input, so .env files mean the same as in dexus-vault.
func TestDotenvMatchesPythonDotenv(t *testing.T) {
	t.Setenv("FROM_ENV", "env-value")
	os.Unsetenv("UNSET_VAR")
	text := `# comment
A=Pa$$W0RD
B="ab$1cd"
C='single $X ${A} \n'
D="double ${A} \n tab\t q\" back\\"
E=unquoted ${A} # inline comment
F=  spaced value  
export G=exported
H=${FROM_ENV}
I=${UNSET_VAR:-fallback}
J=${UNSET_VAR}
K="multi
line"
L=
M=x#nocomment
N="quoted" # trailing comment
O=$HOME_LIKE
`
	want := map[string]string{
		"A": "Pa$$W0RD",
		"B": "ab$1cd",
		"C": `single $X Pa$$W0RD \n`,
		"D": "double Pa$$W0RD \n tab\t q\" back\\",
		"E": "unquoted Pa$$W0RD",
		"F": "spaced value",
		"G": "exported",
		"H": "env-value",
		"I": "fallback",
		"J": "",
		"K": "multi\nline",
		"L": "",
		"M": "x#nocomment",
		"N": "quoted",
		"O": "$HOME_LIKE",
	}
	got := parseDotenv(text)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d keys, want %d: %v", len(got), len(want), got)
	}
}
