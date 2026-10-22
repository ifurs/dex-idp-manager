package source

import "testing"

func TestIsPlaintextRemote(t *testing.T) {
	cases := map[string]bool{
		"http://vault.example.com:8200": true,
		"http://10.0.0.5:8200":          true,
		"http://vault:8200":             true,
		"https://vault.example.com":     false,
		"http://127.0.0.1:8200":         false,
		"http://127.1.2.3":              false,
		"http://[::1]:8200":             false,
		"http://localhost:8200":         false,
		"http://dex.localhost":          false,
		"":                              false,
	}
	for url, want := range cases {
		if got := IsPlaintextRemote(url); got != want {
			t.Errorf("%q: got %v, want %v", url, got, want)
		}
	}
}
