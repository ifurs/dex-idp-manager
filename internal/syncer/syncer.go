// Package syncer reads the desired clients from a source, compares them with
// Dex, and creates, updates, recreates or prunes clients.
package syncer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/ifurs/dex-idp-manager/internal/client"
	"github.com/ifurs/dex-idp-manager/internal/source"
)

// Dex is the part of the Dex API the syncer uses.
type Dex interface {
	SupportsList() bool
	SupportsExtendedFields() bool
	GetClient(ctx context.Context, id string) (*client.Client, error)
	ListClientIDs(ctx context.Context) ([]string, error)
	CreateClient(ctx context.Context, c client.Client) error
	UpdateClient(ctx context.Context, c client.Client) error
	DeleteClient(ctx context.Context, id string) (bool, error)
}

// Secrets is the part of a source the syncer uses.
type Secrets interface {
	ReadSecrets(ctx context.Context) ([]source.Entry, error)
}

// Options control what a sync may do.
type Options struct {
	DryRun       bool
	Prune        bool
	PrunePrefix  string
	PruneExclude []string
}

// Operation is a change to one Dex client.
type Operation string

// Operations a sync can apply.
const (
	Create   Operation = "create"
	Update   Operation = "update"
	Recreate Operation = "recreate"
	Delete   Operation = "delete"
)

// Action is one planned change.
type Action struct {
	Operation Operation
	ClientID  string
	Client    *client.Client
	Fields    []string
}

func (a Action) describe() string {
	text := fmt.Sprintf("%s client '%s'", a.Operation, a.ClientID)
	if len(a.Fields) > 0 {
		text += fmt.Sprintf(" (changed: %s)", strings.Join(a.Fields, ", "))
	}
	return text
}

// OperationKey counts operations by kind and outcome (ok, failed, planned).
type OperationKey struct {
	Operation Operation
	Status    string
}

// Report is the outcome of one sync.
type Report struct {
	Clients    int
	Unchanged  int
	Invalid    int
	Errors     int
	Operations map[OperationKey]int
}

// OK reports whether the sync had no errors (invalid secrets are not errors).
func (r *Report) OK() bool { return r.Errors == 0 }

// Desired is the validated content of a source.
type Desired struct {
	Clients map[string]client.Client
	// Protected ids are never pruned: invalid, duplicated or unreadable secrets
	Protected map[string]bool
	Invalid   int
	// Complete is false when some secret could not be read or checked
	Complete bool
}

// CollectDesired validates entries and drops duplicated client ids.
func CollectDesired(entries []source.Entry, warn func(string), errorf func(string)) *Desired {
	state := &Desired{Clients: map[string]client.Client{}, Protected: map[string]bool{}, Complete: true}
	keysByID := map[string][]string{}
	known := client.KnownKeys()

	for _, entry := range entries {
		if entry.Err != "" {
			errorf(fmt.Sprintf("Cannot read secret '%s': %s", entry.Key, entry.Err))
			state.Complete = false
			state.Protected[entry.Key] = true
			continue
		}
		if entry.Data == nil {
			continue // deleted
		}
		data := make(map[string]any, len(entry.Data)+1)
		for k, v := range entry.Data {
			data[k] = v
		}
		// the secret's name is the client id unless the secret sets one
		if isEmptyValue(data["id"]) {
			data["id"] = entry.Key
		}
		clientID := fmt.Sprint(data["id"])
		var unknown []string
		for _, key := range client.SortedKeys(data) {
			if !known[key] {
				unknown = append(unknown, key)
			}
		}
		if len(unknown) > 0 {
			warn(fmt.Sprintf("Secret '%s' has unknown fields, ignored: %s", entry.Key, strings.Join(unknown, ", ")))
		}
		c, err := client.FromMap(data)
		if err != nil {
			warn(fmt.Sprintf("Secret '%s' is not a valid client: %s", entry.Key, err))
			state.Invalid++
			state.Protected[clientID] = true
			continue
		}
		keysByID[c.ID] = append(keysByID[c.ID], entry.Key)
		state.Clients[c.ID] = c
	}

	ids := make([]string, 0, len(keysByID))
	for id := range keysByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if keys := keysByID[id]; len(keys) > 1 {
			errorf(fmt.Sprintf("Client id '%s' is defined by several secrets (%s), leaving it untouched until fixed", id, strings.Join(keys, ", ")))
			delete(state.Clients, id)
			state.Protected[id] = true
			state.Invalid += len(keys)
		}
	}
	return state
}

// PlanClient decides what to do with one client.
func PlanClient(desired client.Client, actual *client.Client, extended bool) *Action {
	if actual == nil {
		return &Action{Operation: Create, ClientID: desired.ID, Client: &desired}
	}
	changed := client.ChangedFields(desired, *actual, extended)
	if len(changed) == 0 {
		return nil
	}
	op := Update
	if client.NeedsRecreate(desired, changed) {
		op = Recreate
	}
	return &Action{Operation: op, ClientID: desired.ID, Client: &desired, Fields: changed}
}

// Syncer runs syncs.
type Syncer struct {
	dex     Dex
	secrets Secrets
	options Options
	log     *slog.Logger
	// clients Dex refused to delete, such as static clients from its config
	unprunable map[string]bool
	warned     map[string]bool
}

// New returns a Syncer.
func New(dex Dex, secrets Secrets, options Options, log *slog.Logger) *Syncer {
	return &Syncer{dex: dex, secrets: secrets, options: options, log: log, unprunable: map[string]bool{}, warned: map[string]bool{}}
}

// warnOnce warns the first time; a problem repeats on every sync.
func (s *Syncer) warnOnce(message string) {
	if s.warned[message] {
		s.log.Debug(message)
		return
	}
	s.warned[message] = true
	s.log.Warn(message)
}

func (s *Syncer) logError(message string) { s.log.Error(message) }

func (s *Syncer) warnUnsupportedFields(c client.Client) {
	if used := c.UsesExtendedFields(); len(used) > 0 && !s.dex.SupportsExtendedFields() {
		s.warnOnce(fmt.Sprintf("Client '%s' sets %s, which need Dex v2.46.0 or newer, ignored", c.ID, strings.Join(used, ", ")))
	}
}

// Plan returns the actions that bring Dex to the desired state.
func (s *Syncer) Plan(ctx context.Context, state *Desired, report *Report) []Action {
	var actions []Action
	ids := make([]string, 0, len(state.Clients))
	for id := range state.Clients {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		c := state.Clients[id]
		s.warnUnsupportedFields(c)
		actual, err := s.dex.GetClient(ctx, id)
		if err != nil {
			s.log.Error(fmt.Sprintf("Cannot check client '%s' in Dex: %v", id, err))
			report.Errors++
			state.Complete = false
			continue
		}
		action := PlanClient(c, actual, s.dex.SupportsExtendedFields())
		if action == nil {
			s.log.Debug(fmt.Sprintf("Client '%s' is up to date", id))
			report.Unchanged++
			continue
		}
		actions = append(actions, *action)
	}
	if s.options.Prune {
		actions = append(actions, s.planPrune(ctx, state, report)...)
	}
	return actions
}

func (s *Syncer) planPrune(ctx context.Context, state *Desired, report *Report) []Action {
	if !s.dex.SupportsList() {
		return nil
	}
	if !state.Complete {
		s.log.Warn("Skipping prune, some clients could not be read or checked")
		return nil
	}
	if len(state.Clients) == 0 && len(state.Protected) == 0 {
		s.log.Warn("Skipping prune, no clients found in the source")
		return nil
	}
	existing, err := s.dex.ListClientIDs(ctx)
	if err != nil {
		s.log.Error(fmt.Sprintf("Skipping prune: %v", err))
		report.Errors++
		return nil
	}
	sort.Strings(existing)
	var actions []Action
	for _, id := range existing {
		_, desired := state.Clients[id]
		if desired || state.Protected[id] || slices.Contains(s.options.PruneExclude, id) ||
			s.unprunable[id] || !strings.HasPrefix(id, s.options.PrunePrefix) {
			continue
		}
		actions = append(actions, Action{Operation: Delete, ClientID: id})
	}
	return actions
}

func (s *Syncer) apply(ctx context.Context, a Action) error {
	switch a.Operation {
	case Create:
		return s.dex.CreateClient(ctx, *a.Client)
	case Update:
		return s.dex.UpdateClient(ctx, *a.Client)
	case Recreate:
		if _, err := s.dex.DeleteClient(ctx, a.ClientID); err != nil {
			return err
		}
		if err := s.dex.CreateClient(ctx, *a.Client); err != nil {
			return fmt.Errorf("client '%s' was deleted but could not be created again, will retry next sync: %w", a.ClientID, err)
		}
		return nil
	case Delete:
		if _, err := s.dex.DeleteClient(ctx, a.ClientID); err != nil {
			s.unprunable[a.ClientID] = true
			return err
		}
		return nil
	}
	return errors.New("unknown operation " + string(a.Operation))
}

// RunOnce runs one sync. It fails only when the source cannot be read.
func (s *Syncer) RunOnce(ctx context.Context) (*Report, error) {
	entries, err := s.secrets.ReadSecrets(ctx)
	if err != nil {
		return nil, err
	}
	state := CollectDesired(entries, s.warnOnce, s.logError)
	report := &Report{Clients: len(state.Clients), Invalid: state.Invalid, Operations: map[OperationKey]int{}}

	for _, action := range s.Plan(ctx, state, report) {
		if s.options.DryRun {
			s.log.Info("[dry-run] would " + action.describe())
			report.Operations[OperationKey{action.Operation, "planned"}]++
			continue
		}
		if err := s.apply(ctx, action); err != nil {
			s.log.Error(fmt.Sprintf("Failed to %s: %v", action.describe(), err))
			if action.Operation == Delete {
				s.log.Info(fmt.Sprintf("Client '%s' will not be pruned again", action.ClientID))
			}
			report.Operations[OperationKey{action.Operation, "failed"}]++
			report.Errors++
			continue
		}
		s.log.Info("Done: " + action.describe())
		report.Operations[OperationKey{action.Operation, "ok"}]++
	}

	s.log.Info(fmt.Sprintf("Sync finished: %d clients, %d unchanged, %d invalid, %d errors",
		report.Clients, report.Unchanged, report.Invalid, report.Errors))
	return report, nil
}

// isEmptyValue mirrors "not value" for decoded JSON.
func isEmptyValue(v any) bool {
	switch value := v.(type) {
	case nil:
		return true
	case string:
		return value == ""
	case bool:
		return !value
	case float64:
		return value == 0
	case []any:
		return len(value) == 0
	case map[string]any:
		return len(value) == 0
	}
	return false
}
