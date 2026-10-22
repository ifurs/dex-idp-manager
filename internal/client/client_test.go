package client

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func mustClient(t *testing.T, data map[string]any) Client {
	t.Helper()
	base := map[string]any{"id": "app", "secret": "s3cret"}
	for k, v := range data {
		base[k] = v
	}
	c, err := FromMap(base)
	if err != nil {
		t.Fatalf("FromMap: %v", err)
	}
	return c
}

func TestListFieldsAcceptSourceFormats(t *testing.T) {
	cases := []struct {
		value any
		want  []string
	}{
		{[]any{"a", "b"}, []string{"a", "b"}},
		{"a,b", []string{"a", "b"}},
		{" a , b ,", []string{"a", "b"}},
		{`["a", "b"]`, []string{"a", "b"}},
		{"single", []string{"single"}},
		{"", []string{}},
		{nil, []string{}},
	}
	for _, tc := range cases {
		got := mustClient(t, map[string]any{"redirect_uris": tc.value}).RedirectURIs
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%#v: got %#v, want %#v", tc.value, got, tc.want)
		}
	}
}

func TestCamelCaseKeysAreAccepted(t *testing.T) {
	c := mustClient(t, map[string]any{"redirectUris": []any{"http://x"}, "logoUrl": "logo", "trustedPeers": "b"})
	if !reflect.DeepEqual(c.RedirectURIs, []string{"http://x"}) || c.LogoURL != "logo" || !reflect.DeepEqual(c.TrustedPeers, []string{"b"}) {
		t.Fatalf("camelCase not applied: %+v", c)
	}
}

func TestPublicAcceptsStringsFromTheVaultUI(t *testing.T) {
	for _, value := range []any{"true", "True", "yes", "1", true, float64(1)} {
		if !mustClient(t, map[string]any{"public": value}).Public {
			t.Errorf("%#v should be true", value)
		}
	}
	if _, err := FromMap(map[string]any{"id": "a", "secret": "s", "public": "maybe"}); err == nil {
		t.Error("'maybe' must be rejected")
	}
}

func TestConfidentialClientRequiresSecret(t *testing.T) {
	for _, data := range []map[string]any{{"id": "app"}, {"id": "app", "secret": ""}} {
		_, err := FromMap(data)
		if err == nil || !strings.Contains(err.Error(), "non-empty 'secret'") {
			t.Errorf("%v: got %v", data, err)
		}
	}
}

func TestPublicClientMayOmitSecret(t *testing.T) {
	if _, err := FromMap(map[string]any{"id": "app", "public": true}); err != nil {
		t.Fatal(err)
	}
}

func TestSecretIsNeverFormatted(t *testing.T) {
	c := mustClient(t, nil)
	encoded, _ := json.Marshal(c)
	for _, text := range []string{fmt.Sprint(c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), string(encoded)} {
		if strings.Contains(text, "s3cret") {
			t.Fatalf("secret leaked: %s", text)
		}
	}
	if c.Secret.Value() != "s3cret" {
		t.Fatal("Value must return the secret")
	}
}

func TestValidationErrorsNeverContainValues(t *testing.T) {
	_, err := FromMap(map[string]any{"id": "app", "secret": "hunter2", "redirect_uris": float64(42), "name": []any{"hunter2"}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "42") {
		t.Fatalf("value in error: %v", err)
	}
	for _, field := range []string{"redirect_uris", "name"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error should name %s: %v", field, err)
		}
	}
}

func TestInvalidRefreshTokenLifetime(t *testing.T) {
	if _, err := FromMap(map[string]any{"id": "a", "secret": "s", "refresh_token_lifetime": "forever"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestNonStringIDIsRejected(t *testing.T) {
	if _, err := FromMap(map[string]any{"id": float64(7), "secret": "s"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestProtoRoundTrip(t *testing.T) {
	c := mustClient(t, map[string]any{
		"name":                   "App",
		"redirect_uris":          []any{"http://x"},
		"allowed_connectors":     []any{"github"},
		"backchannel_logout_uri": "http://x/logout",
		"refresh_token_lifetime": "session",
	})
	if back := FromProto(c.ToProto()); !reflect.DeepEqual(back, c) {
		t.Fatalf("round trip changed the client:\n%+v\n%+v", back, c)
	}
}

func TestUpdateRequestAlwaysSetsOptionalFields(t *testing.T) {
	req := mustClient(t, nil).ToUpdateRequest()
	if req.BackchannelLogoutUri == nil || req.RefreshTokenLifetime == nil {
		t.Fatal("optional fields must be present so empty values clear them")
	}
}

func TestChangedFields(t *testing.T) {
	cases := []struct {
		name     string
		desired  map[string]any
		actual   map[string]any
		extended bool
		want     []string
	}{
		{"no changes", map[string]any{"name": "a"}, map[string]any{"name": "a"}, true, nil},
		{"order follows fields", map[string]any{"name": "b", "public": true}, map[string]any{"name": "a"}, true, []string{"public", "name"}},
		{"extended field", map[string]any{"allowed_connectors": []any{"github"}}, nil, true, []string{"allowed_connectors"}},
		{"extended ignored for old Dex", map[string]any{"allowed_connectors": []any{"github"}}, nil, false, nil},
		{"standalone equals default", map[string]any{"refresh_token_lifetime": "standalone"}, nil, true, nil},
	}
	for _, tc := range cases {
		got := ChangedFields(mustClient(t, tc.desired), mustClient(t, tc.actual), tc.extended)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEmptySecretOnPublicClientIsNotCompared(t *testing.T) {
	desired, _ := FromMap(map[string]any{"id": "app", "public": true})
	actual, _ := FromMap(map[string]any{"id": "app", "public": true, "secret": "x"})
	if changed := ChangedFields(desired, actual, true); changed != nil {
		t.Fatalf("got %v", changed)
	}
}

func TestNeedsRecreate(t *testing.T) {
	cases := []struct {
		desired map[string]any
		changed []string
		want    bool
	}{
		{map[string]any{"secret": "new"}, []string{"secret"}, true},
		{map[string]any{"public": true}, []string{"public"}, true},
		{map[string]any{"name": "new"}, []string{"name"}, false},
		{map[string]any{"redirect_uris": []any{"a"}}, []string{"redirect_uris"}, false},
		// UpdateClient cannot clear lists or strings
		{nil, []string{"redirect_uris"}, true},
		{nil, []string{"name"}, true},
		// ... except the fields with explicit presence
		{nil, []string{"backchannel_logout_uri"}, false},
		{nil, []string{"refresh_token_lifetime"}, false},
	}
	for _, tc := range cases {
		if got := NeedsRecreate(mustClient(t, tc.desired), tc.changed); got != tc.want {
			t.Errorf("%v %v: got %v, want %v", tc.desired, tc.changed, got, tc.want)
		}
	}
}

func TestKnownKeysIncludeBothForms(t *testing.T) {
	keys := KnownKeys()
	for _, key := range []string{"redirect_uris", "redirectUris", "id", "refreshTokenLifetime"} {
		if !keys[key] {
			t.Errorf("missing %s", key)
		}
	}
	if keys["client_id"] {
		t.Error("client_id is not a field")
	}
}
