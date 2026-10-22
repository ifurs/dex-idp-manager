package syncer

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ifurs/dex-idp-manager/internal/client"
	"github.com/ifurs/dex-idp-manager/internal/source"
)

// fakeDex mimics Dex v2.46 semantics (see the dex-api skill): UpdateClient
// cannot change secret or public, static clients are listed but cannot be
// deleted, and the API version gates ListClients and the extended fields.
type fakeDex struct {
	apiVersion int
	clients    map[string]client.Client
	static     map[string]bool
	calls      [][2]string
	fail       map[[2]string]bool
}

func newFakeDex() *fakeDex {
	return &fakeDex{apiVersion: 4, clients: map[string]client.Client{}, static: map[string]bool{}, fail: map[[2]string]bool{}}
}

func (f *fakeDex) check(method, id string) error {
	f.calls = append(f.calls, [2]string{method, id})
	if f.fail[[2]string{method, id}] {
		return errors.New(method + " " + id + ": injected failure")
	}
	return nil
}

func (f *fakeDex) SupportsList() bool           { return f.apiVersion >= 3 }
func (f *fakeDex) SupportsExtendedFields() bool { return f.apiVersion >= 4 }

func (f *fakeDex) GetClient(_ context.Context, id string) (*client.Client, error) {
	if err := f.check("get", id); err != nil {
		return nil, err
	}
	if c, ok := f.clients[id]; ok {
		return &c, nil
	}
	return nil, nil
}

func (f *fakeDex) ListClientIDs(context.Context) ([]string, error) {
	if err := f.check("list", "*"); err != nil {
		return nil, err
	}
	var ids []string
	for id := range f.clients {
		ids = append(ids, id)
	}
	for id := range f.static {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (f *fakeDex) CreateClient(_ context.Context, c client.Client) error {
	if err := f.check("create", c.ID); err != nil {
		return err
	}
	if _, ok := f.clients[c.ID]; ok {
		return errors.New("already exists")
	}
	f.clients[c.ID] = c
	return nil
}

func (f *fakeDex) UpdateClient(_ context.Context, c client.Client) error {
	if err := f.check("update", c.ID); err != nil {
		return err
	}
	old := f.clients[c.ID]
	c.Secret, c.Public = old.Secret, old.Public
	f.clients[c.ID] = c
	return nil
}

func (f *fakeDex) DeleteClient(_ context.Context, id string) (bool, error) {
	if err := f.check("delete", id); err != nil {
		return false, err
	}
	if f.static[id] {
		return false, errors.New("static clients: read-only cannot delete client")
	}
	_, existed := f.clients[id]
	delete(f.clients, id)
	return existed, nil
}

func (f *fakeDex) mutations() [][2]string {
	var out [][2]string
	for _, c := range f.calls {
		if c[0] != "get" && c[0] != "list" {
			out = append(out, c)
		}
	}
	return out
}

type fakeSource struct {
	secrets map[string]map[string]any
	errors  map[string]string
	err     error
}

func (f *fakeSource) ReadSecrets(context.Context) ([]source.Entry, error) {
	if f.err != nil {
		return nil, f.err
	}
	var entries []source.Entry
	for _, key := range sortedKeys(f.secrets) {
		entries = append(entries, source.Entry{Key: key, Data: f.secrets[key]})
	}
	for key, err := range f.errors {
		entries = append(entries, source.Entry{Key: key, Err: err})
	}
	return entries, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func mk(id string, data map[string]any) client.Client {
	full := map[string]any{"id": id, "secret": "s"}
	for k, v := range data {
		full[k] = v
	}
	c, err := client.FromMap(full)
	if err != nil {
		panic(err)
	}
	return c
}

func run(t *testing.T, dex *fakeDex, src *fakeSource, opts Options) (*Report, string) {
	t.Helper()
	logs := &bytes.Buffer{}
	report, err := New(dex, src, opts, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))).RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return report, logs.String()
}

func wantMutations(t *testing.T, dex *fakeDex, want ...[2]string) {
	t.Helper()
	got := dex.mutations()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mutations %v, want %v", got, want)
	}
}

func TestCreatesMissingClients(t *testing.T) {
	dex := newFakeDex()
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s", "name": "App"}}}, Options{})
	if !report.OK() || dex.clients["app"].Name != "App" {
		t.Fatalf("report %+v clients %+v", report, dex.clients)
	}
	wantMutations(t, dex, [2]string{"create", "app"})
}

func TestIDDefaultsToSecretKey(t *testing.T) {
	dex := newFakeDex()
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"from-key": {"secret": "s"}, "other": {"id": "explicit", "secret": "s"}}}, Options{})
	if _, ok := dex.clients["from-key"]; !ok {
		t.Fatal("from-key missing")
	}
	if _, ok := dex.clients["explicit"]; !ok {
		t.Fatal("explicit missing")
	}
}

func TestUnchangedClientsAreLeftAlone(t *testing.T) {
	dex := newFakeDex()
	dex.clients["app"] = mk("app", map[string]any{"name": "App"})
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s", "name": "App"}}}, Options{})
	wantMutations(t, dex)
	if report.Unchanged != 1 {
		t.Fatalf("report %+v", report)
	}
}

func TestUpdatesInPlaceWhenPossible(t *testing.T) {
	dex := newFakeDex()
	dex.clients["app"] = mk("app", map[string]any{"redirect_uris": []any{"http://a"}})
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s", "redirect_uris": []any{"http://a", "http://b"}}}}, Options{})
	wantMutations(t, dex, [2]string{"update", "app"})
	if got := dex.clients["app"].RedirectURIs; !reflect.DeepEqual(got, []string{"http://a", "http://b"}) {
		t.Fatalf("got %v", got)
	}
	if report.Operations[OperationKey{Update, "ok"}] != 1 {
		t.Fatalf("report %+v", report.Operations)
	}
}

func TestRecreatesWhenSecretChanges(t *testing.T) {
	dex := newFakeDex()
	dex.clients["app"] = mk("app", map[string]any{"secret": "old"})
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "new"}}}, Options{})
	wantMutations(t, dex, [2]string{"delete", "app"}, [2]string{"create", "app"})
	if dex.clients["app"].Secret.Value() != "new" {
		t.Fatal("secret not changed")
	}
}

func TestRecreatesWhenAListMustBeCleared(t *testing.T) {
	dex := newFakeDex()
	dex.clients["app"] = mk("app", map[string]any{"trusted_peers": []any{"other"}})
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}}, Options{})
	wantMutations(t, dex, [2]string{"delete", "app"}, [2]string{"create", "app"})
	if len(dex.clients["app"].TrustedPeers) != 0 {
		t.Fatal("trusted peers not cleared")
	}
}

func TestFailedRecreateIsReported(t *testing.T) {
	dex := newFakeDex()
	dex.clients["app"] = mk("app", map[string]any{"secret": "old"})
	dex.fail[[2]string{"create", "app"}] = true
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "new"}}}, Options{})
	if report.OK() || report.Operations[OperationKey{Recreate, "failed"}] != 1 {
		t.Fatalf("report %+v", report)
	}
}

func TestInvalidSecretsAreCountedAndSkipped(t *testing.T) {
	dex := newFakeDex()
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{
		"good": {"secret": "s"}, "no-secret": {"name": "x"}, "bad-type": {"secret": "s", "public": "maybe"},
	}}, Options{})
	if len(dex.clients) != 1 || report.Invalid != 2 || !report.OK() {
		t.Fatalf("clients %v report %+v", dex.clients, report)
	}
}

func TestValidationErrorsDoNotLogSecretValues(t *testing.T) {
	_, logs := run(t, newFakeDex(), &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "hunter2", "redirect_uris": float64(42)}}}, Options{})
	if !strings.Contains(logs, "redirect_uris") || strings.Contains(logs, "hunter2") {
		t.Fatalf("logs: %s", logs)
	}
}

func TestUnknownFieldsAreWarnedAbout(t *testing.T) {
	_, logs := run(t, newFakeDex(), &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s", "redirect_uri": "typo"}}}, Options{})
	if !strings.Contains(logs, "unknown fields, ignored: redirect_uri") {
		t.Fatalf("logs: %s", logs)
	}
}

func TestDuplicateIDsAreNotTouched(t *testing.T) {
	dex := newFakeDex()
	dex.clients["dup"] = mk("dup", map[string]any{"name": "current"})
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{
		"a": {"id": "dup", "secret": "s", "name": "one"}, "b": {"id": "dup", "secret": "s", "name": "two"},
	}}, Options{})
	wantMutations(t, dex)
	if dex.clients["dup"].Name != "current" || report.Invalid != 2 {
		t.Fatalf("clients %v report %+v", dex.clients, report)
	}
}

func TestDeletedSecretsAreIgnored(t *testing.T) {
	state := CollectDesired([]source.Entry{{Key: "gone"}}, func(string) {}, func(string) {})
	if len(state.Clients) != 0 || !state.Complete {
		t.Fatalf("state %+v", state)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	dex := newFakeDex()
	dex.clients["old"] = mk("old", nil)
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{"new": {"secret": "s"}}}, Options{DryRun: true, Prune: true})
	wantMutations(t, dex)
	if report.Operations[OperationKey{Create, "planned"}] != 1 || report.Operations[OperationKey{Delete, "planned"}] != 1 {
		t.Fatalf("report %+v", report.Operations)
	}
}

func TestDexErrorsAreReported(t *testing.T) {
	dex := newFakeDex()
	dex.fail[[2]string{"get", "app"}] = true
	report, _ := run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}}, Options{})
	if report.OK() {
		t.Fatal("must not be ok")
	}
	wantMutations(t, dex)
}

func TestSourceErrorFailsTheSync(t *testing.T) {
	_, err := New(newFakeDex(), &fakeSource{err: &source.Error{Message: "denied"}}, Options{}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))).RunOnce(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestExtendedFieldsAreSyncedOnNewDex(t *testing.T) {
	dex := newFakeDex()
	dex.clients["app"] = mk("app", nil)
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s", "allowed_connectors": []any{"github"}}}}, Options{})
	if got := dex.clients["app"].AllowedConnectors; !reflect.DeepEqual(got, []string{"github"}) {
		t.Fatalf("got %v", got)
	}
}

func TestExtendedFieldsDoNotLoopOnOldDex(t *testing.T) {
	dex := newFakeDex()
	dex.apiVersion = 3
	dex.clients["app"] = mk("app", nil)
	src := &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s", "allowed_connectors": []any{"github"}}}}
	logs := &bytes.Buffer{}
	syncer := New(dex, src, Options{}, slog.New(slog.NewTextHandler(logs, nil)))
	syncer.RunOnce(context.Background())
	syncer.RunOnce(context.Background())
	wantMutations(t, dex)
	if strings.Count(logs.String(), "need Dex v2.46.0") != 1 {
		t.Fatalf("logs: %s", logs)
	}
}

func TestRepeatedProblemsAreWarnedOnce(t *testing.T) {
	logs := &bytes.Buffer{}
	syncer := New(newFakeDex(), &fakeSource{secrets: map[string]map[string]any{"bad": {"name": "no secret"}}}, Options{}, slog.New(slog.NewTextHandler(logs, nil)))
	syncer.RunOnce(context.Background())
	syncer.RunOnce(context.Background())
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings: %s", n, logs)
	}
}

// --- pruning

func prune(extra ...func(*Options)) Options {
	o := Options{Prune: true}
	for _, f := range extra {
		f(&o)
	}
	return o
}

func TestPruneIsOffByDefault(t *testing.T) {
	dex := newFakeDex()
	dex.clients["orphan"] = mk("orphan", nil)
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}}, Options{})
	if _, ok := dex.clients["orphan"]; !ok {
		t.Fatal("pruned without SYNC_PRUNE")
	}
}

func TestPruneDeletesOrphans(t *testing.T) {
	dex := newFakeDex()
	dex.clients["orphan"] = mk("orphan", nil)
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}}, prune())
	if _, ok := dex.clients["orphan"]; ok || len(dex.clients) != 1 {
		t.Fatalf("clients %v", dex.clients)
	}
}

func TestPruneRespectsPrefixAndExclude(t *testing.T) {
	dex := newFakeDex()
	for _, id := range []string{"vault-a", "vault-keep", "manual"} {
		dex.clients[id] = mk(id, nil)
	}
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"vault-app": {"secret": "s"}}},
		prune(func(o *Options) { o.PrunePrefix = "vault-"; o.PruneExclude = []string{"vault-keep"} }))
	if got := sortedKeys(dex.clients); !reflect.DeepEqual(got, []string{"manual", "vault-app", "vault-keep"}) {
		t.Fatalf("clients %v", got)
	}
}

func TestPruneKeepsClientsWithInvalidSecrets(t *testing.T) {
	dex := newFakeDex()
	dex.clients["broken"] = mk("broken", nil)
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}, "broken": {"name": "missing secret"}}}, prune())
	if _, ok := dex.clients["broken"]; !ok {
		t.Fatal("pruned a client whose secret is only invalid")
	}
}

func TestPruneSkippedWhenSourceReadIsPartial(t *testing.T) {
	dex := newFakeDex()
	dex.clients["orphan"] = mk("orphan", nil)
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}, errors: map[string]string{"unreadable": "permission denied"}}, prune())
	if _, ok := dex.clients["orphan"]; !ok {
		t.Fatal("pruned on partial data")
	}
}

func TestPruneSkippedWhenSourceIsEmpty(t *testing.T) {
	dex := newFakeDex()
	dex.clients["orphan"] = mk("orphan", nil)
	run(t, dex, &fakeSource{}, prune())
	if _, ok := dex.clients["orphan"]; !ok {
		t.Fatal("pruned with an empty source")
	}
}

func TestPruneSkippedOnDexWithoutListClients(t *testing.T) {
	dex := newFakeDex()
	dex.apiVersion = 2
	dex.clients["orphan"] = mk("orphan", nil)
	run(t, dex, &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}}, prune())
	if _, ok := dex.clients["orphan"]; !ok {
		t.Fatal("pruned without ListClients")
	}
}

func TestStaticClientsAreTriedOnce(t *testing.T) {
	dex := newFakeDex()
	dex.static["static-app"] = true
	src := &fakeSource{secrets: map[string]map[string]any{"app": {"secret": "s"}}}
	syncer := New(dex, src, prune(), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	first, _ := syncer.RunOnce(context.Background())
	second, _ := syncer.RunOnce(context.Background())
	if first.OK() || !second.OK() {
		t.Fatalf("first %+v second %+v", first, second)
	}
	n := 0
	for _, m := range dex.mutations() {
		if m == [2]string{"delete", "static-app"} {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("static client delete attempts: %d", n)
	}
}
