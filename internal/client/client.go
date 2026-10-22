// Package client is the Dex OAuth2 client model shared by the secret sources,
// the sync engine and the Dex API wrapper.
package client

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	dexapi "github.com/dexidp/dex/api/v2"
)

// Secret holds a client secret. It formats as a mask everywhere (fmt, logs,
// JSON), so it cannot leak by accident; use Value for the real secret.
type Secret string

const mask = "**********"

func (s Secret) String() string               { return mask }
func (s Secret) GoString() string             { return mask }
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(mask) }
func (s Secret) Value() string                { return string(s) }

// Client is a Dex OAuth2 client as defined in a secret source.
type Client struct {
	ID                     string
	Secret                 Secret
	Public                 bool
	Name                   string
	LogoURL                string
	RedirectURIs           []string
	TrustedPeers           []string
	AllowedConnectors      []string
	SSOSharedWith          []string
	BackchannelLogoutURI   string
	PostLogoutRedirectURIs []string
	RefreshTokenLifetime   string
}

// Field names in the order they are compared and reported, with their
// camelCase alternative accepted in source data.
var fields = []struct{ snake, camel string }{
	{"id", "id"},
	{"secret", "secret"},
	{"public", "public"},
	{"name", "name"},
	{"logo_url", "logoUrl"},
	{"redirect_uris", "redirectUris"},
	{"trusted_peers", "trustedPeers"},
	{"allowed_connectors", "allowedConnectors"},
	{"sso_shared_with", "ssoSharedWith"},
	{"backchannel_logout_uri", "backchannelLogoutUri"},
	{"post_logout_redirect_uris", "postLogoutRedirectUris"},
	{"refresh_token_lifetime", "refreshTokenLifetime"},
}

// ExtendedFields need Dex API version 4 (Dex v2.46.0) or newer.
var ExtendedFields = []string{
	"allowed_connectors",
	"sso_shared_with",
	"backchannel_logout_uri",
	"post_logout_redirect_uris",
	"refresh_token_lifetime",
}

// RecreateFields cannot be changed in place: a change means delete and create.
var RecreateFields = []string{"secret", "public"}

// ClearableFields are the only ones UpdateClient can set to an empty value.
var ClearableFields = []string{"backchannel_logout_uri", "refresh_token_lifetime"}

// KnownKeys returns every key accepted in source data.
func KnownKeys() map[string]bool {
	keys := map[string]bool{}
	for _, f := range fields {
		keys[f.snake] = true
		keys[f.camel] = true
	}
	return keys
}

// ValidationError lists what is wrong with source data. Messages never
// contain input values, which may include the client secret.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string { return strings.Join(e.Problems, "; ") }

// FromMap validates source data (a decoded JSON object) into a Client.
// Lists may be JSON lists, JSON-encoded strings or comma separated strings,
// booleans may be strings such as "true", as written by the Vault UI.
func FromMap(data map[string]any) (Client, error) {
	var c Client
	v := &validator{data: data}
	c.ID = v.str("id", "id")
	if _, ok := v.lookup("id", "id"); ok && c.ID == "" && !v.failed("id") {
		v.problem("id", "String should have at least 1 character")
	}
	c.Secret = Secret(v.str("secret", "secret"))
	c.Public = v.boolean("public", "public")
	c.Name = v.str("name", "name")
	c.LogoURL = v.str("logo_url", "logoUrl")
	c.RedirectURIs = v.list("redirect_uris", "redirectUris")
	c.TrustedPeers = v.list("trusted_peers", "trustedPeers")
	c.AllowedConnectors = v.list("allowed_connectors", "allowedConnectors")
	c.SSOSharedWith = v.list("sso_shared_with", "ssoSharedWith")
	c.BackchannelLogoutURI = v.str("backchannel_logout_uri", "backchannelLogoutUri")
	c.PostLogoutRedirectURIs = v.list("post_logout_redirect_uris", "postLogoutRedirectUris")
	c.RefreshTokenLifetime = v.str("refresh_token_lifetime", "refreshTokenLifetime")
	switch c.RefreshTokenLifetime {
	case "", "standalone", "session":
	default:
		if !v.failed("refresh_token_lifetime") {
			v.problem("refresh_token_lifetime", "Input should be '', 'standalone' or 'session'")
		}
	}
	if _, ok := v.lookup("id", "id"); !ok {
		v.problem("id", "Field required")
	}
	if len(v.problems) == 0 && !c.Public && c.Secret == "" {
		// Dex generates a random secret for confidential clients created with an
		// empty one, which would never match the source and recreate it forever
		v.problem("secret", "a non-public client requires a non-empty 'secret'")
	}
	if len(v.problems) > 0 {
		return Client{}, &ValidationError{Problems: v.problems}
	}
	return c, nil
}

type validator struct {
	data     map[string]any
	problems []string
	bad      map[string]bool
}

func (v *validator) problem(field, message string) {
	if v.bad == nil {
		v.bad = map[string]bool{}
	}
	v.bad[field] = true
	v.problems = append(v.problems, field+": "+message)
}

func (v *validator) failed(field string) bool { return v.bad[field] }

func (v *validator) lookup(snake, camel string) (any, bool) {
	if value, ok := v.data[snake]; ok {
		return value, true
	}
	value, ok := v.data[camel]
	return value, ok
}

func (v *validator) str(snake, camel string) string {
	value, ok := v.lookup(snake, camel)
	if !ok {
		return ""
	}
	s, isString := value.(string)
	if !isString {
		v.problem(snake, "Input should be a valid string")
		return ""
	}
	return s
}

func (v *validator) boolean(snake, camel string) bool {
	value, ok := v.lookup(snake, camel)
	if !ok {
		return false
	}
	switch b := value.(type) {
	case bool:
		return b
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "true", "1", "yes", "on", "t", "y":
			return true
		case "false", "0", "no", "off", "f", "n":
			return false
		}
	case float64:
		if b == 1 {
			return true
		}
		if b == 0 {
			return false
		}
	case json.Number:
		if b == "1" {
			return true
		}
		if b == "0" {
			return false
		}
	}
	v.problem(snake, "Input should be a valid boolean")
	return false
}

func (v *validator) list(snake, camel string) []string {
	value, ok := v.lookup(snake, camel)
	if !ok || value == nil {
		return []string{}
	}
	if s, isString := value.(string); isString {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "[") {
			var decoded []any
			if json.Unmarshal([]byte(s), &decoded) == nil {
				value = decoded
			}
		}
		if _, still := value.(string); still {
			items := []string{}
			for _, item := range strings.Split(s, ",") {
				if item = strings.TrimSpace(item); item != "" {
					items = append(items, item)
				}
			}
			return items
		}
	}
	raw, isList := value.([]any)
	if !isList {
		v.problem(snake, "Input should be a valid list")
		return []string{}
	}
	items := make([]string, 0, len(raw))
	for _, item := range raw {
		s, isString := item.(string)
		if !isString {
			v.problem(snake, "Input should be a list of strings")
			return []string{}
		}
		items = append(items, s)
	}
	return items
}

// UsesExtendedFields returns the extended fields this client sets.
func (c Client) UsesExtendedFields() []string {
	var used []string
	for _, name := range ExtendedFields {
		if !isEmpty(c.field(name)) {
			used = append(used, name)
		}
	}
	return used
}

func (c Client) field(name string) any {
	switch name {
	case "id":
		return c.ID
	case "secret":
		return c.Secret.Value()
	case "public":
		return c.Public
	case "name":
		return c.Name
	case "logo_url":
		return c.LogoURL
	case "redirect_uris":
		return c.RedirectURIs
	case "trusted_peers":
		return c.TrustedPeers
	case "allowed_connectors":
		return c.AllowedConnectors
	case "sso_shared_with":
		return c.SSOSharedWith
	case "backchannel_logout_uri":
		return c.BackchannelLogoutURI
	case "post_logout_redirect_uris":
		return c.PostLogoutRedirectURIs
	case "refresh_token_lifetime":
		return c.RefreshTokenLifetime
	}
	panic("unknown field " + name)
}

func isEmpty(value any) bool {
	switch v := value.(type) {
	case string:
		return v == ""
	case bool:
		return !v
	case []string:
		return len(v) == 0
	}
	return value == nil
}

func normalized(c Client, name string) string {
	switch value := c.field(name).(type) {
	case []string:
		return strings.Join(value, "\x00")
	case bool:
		return fmt.Sprint(value)
	case string:
		if name == "refresh_token_lifetime" && value == "" {
			return "standalone"
		}
		return value
	}
	return ""
}

// ChangedFields returns the fields that differ between the source (desired)
// and Dex (actual). With extended=false, fields unknown to older Dex servers
// are ignored. An empty desired secret is not compared: Dex keeps its own.
func ChangedFields(desired, actual Client, extended bool) []string {
	var changed []string
	for _, f := range fields {
		name := f.snake
		if name == "id" || (!extended && slices.Contains(ExtendedFields, name)) {
			continue
		}
		if name == "secret" && desired.Secret == "" {
			continue
		}
		if normalized(desired, name) != normalized(actual, name) {
			changed = append(changed, name)
		}
	}
	return changed
}

// NeedsRecreate reports whether the change can only be applied by deleting
// and creating the client: UpdateClient cannot change secret or public, and
// treats empty values as "leave unchanged" except for the clearable fields.
func NeedsRecreate(desired Client, changed []string) bool {
	for _, name := range changed {
		if slices.Contains(RecreateFields, name) {
			return true
		}
		if !slices.Contains(ClearableFields, name) && isEmpty(desired.field(name)) {
			return true
		}
	}
	return false
}

// SortedKeys returns map keys in order, for stable messages.
func SortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// FromProto converts a client returned by Dex.
func FromProto(m *dexapi.Client) Client {
	return Client{
		ID:                     m.GetId(),
		Secret:                 Secret(m.GetSecret()),
		Public:                 m.GetPublic(),
		Name:                   m.GetName(),
		LogoURL:                m.GetLogoUrl(),
		RedirectURIs:           orEmpty(m.GetRedirectUris()),
		TrustedPeers:           orEmpty(m.GetTrustedPeers()),
		AllowedConnectors:      orEmpty(m.GetAllowedConnectors()),
		SSOSharedWith:          orEmpty(m.GetSsoSharedWith()),
		BackchannelLogoutURI:   m.GetBackchannelLogoutUri(),
		PostLogoutRedirectURIs: orEmpty(m.GetPostLogoutRedirectUris()),
		RefreshTokenLifetime:   m.GetRefreshTokenLifetime(),
	}
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// ToProto converts the client for CreateClient.
func (c Client) ToProto() *dexapi.Client {
	return &dexapi.Client{
		Id:                     c.ID,
		Secret:                 c.Secret.Value(),
		Public:                 c.Public,
		Name:                   c.Name,
		LogoUrl:                c.LogoURL,
		RedirectUris:           c.RedirectURIs,
		TrustedPeers:           c.TrustedPeers,
		AllowedConnectors:      c.AllowedConnectors,
		SsoSharedWith:          c.SSOSharedWith,
		BackchannelLogoutUri:   c.BackchannelLogoutURI,
		PostLogoutRedirectUris: c.PostLogoutRedirectURIs,
		RefreshTokenLifetime:   c.RefreshTokenLifetime,
	}
}

// ToUpdateRequest converts the client for UpdateClient. The optional fields
// are always set, so an empty value clears them.
func (c Client) ToUpdateRequest() *dexapi.UpdateClientReq {
	backchannel := c.BackchannelLogoutURI
	lifetime := c.RefreshTokenLifetime
	return &dexapi.UpdateClientReq{
		Id:                     c.ID,
		Name:                   c.Name,
		LogoUrl:                c.LogoURL,
		RedirectUris:           c.RedirectURIs,
		TrustedPeers:           c.TrustedPeers,
		AllowedConnectors:      c.AllowedConnectors,
		SsoSharedWith:          c.SSOSharedWith,
		BackchannelLogoutUri:   &backchannel,
		PostLogoutRedirectUris: c.PostLogoutRedirectURIs,
		RefreshTokenLifetime:   &lifetime,
	}
}
