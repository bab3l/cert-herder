package sqlstore

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jmoiron/sqlx"

	"github.com/cert-herder/cert-herder/internal/domain"
	"github.com/cert-herder/cert-herder/internal/keystore"
	"github.com/cert-herder/cert-herder/internal/store/sqltest"
)

func TestStore_masterKeyRotation(t *testing.T) {
	checkMasterKeyRotation(t, openTestDB(t).db, dialectSQLite)
}

// checkMasterKeyRotation runs against every supported database, starting from an empty one.
func checkMasterKeyRotation(t *testing.T, db *sqlx.DB, dialect string) {
	t.Helper()
	ctx := t.Context()
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(before)
	var texts []string // the keys, which must not be shown
	newKey := func() *keystore.MasterKey {
		t.Helper()
		text, err := keystore.GenerateMasterKey()
		if err != nil {
			t.Fatal(err)
		}
		k, err := keystore.ParseMasterKey(text)
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, text)
		return k
	}
	start := func(master *keystore.MasterKey, others ...*keystore.MasterKey) testStore {
		t.Helper()
		s := newTestStore(db, dialect)
		if n, err := s.EnableEncryption(ctx, master, others...); err != nil || n != 0 {
			t.Fatalf("start: encrypted %d, %v", n, err)
		}
		return s
	}
	wrapped := func() map[string]string {
		t.Helper()
		rows, err := db.Query(`SELECT id, wrapped_key || master_key_id FROM data_keys`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		m := map[string]string{}
		for rows.Next() {
			var id, key string
			if err := rows.Scan(&id, &key); err != nil {
				t.Fatal(err)
			}
			m[id] = key
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// refused shows that a start fails with a clear error and changes nothing.
	refused := func(what, text string, master *keystore.MasterKey, others ...*keystore.MasterKey) error {
		t.Helper()
		was := wrapped()
		_, err := New(db, dialect).EnableEncryption(ctx, master, others...)
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: got %v, want %q", what, err, text)
			return errors.New("no error")
		}
		if !maps.Equal(was, wrapped()) {
			t.Errorf("%s: something was changed", what)
		}
		for _, k := range texts {
			if strings.Contains(err.Error(), k) {
				t.Errorf("%s: the error shows a key", what)
			}
		}
		return err
	}

	first, second, third := newKey(), newKey(), newKey()
	var data, other keyFixture
	s := start(first)
	data.write(t, s)
	tenant := &domain.Tenant{Name: "rotation"}
	if err := s.CreateTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	inTenant := func(s testStore) testStore { return s.Tenant(tenant.ID).(*tenantStore) }
	other.write(t, inTenant(s))
	readAll := func(s testStore) {
		t.Helper()
		data.read(t, s)
		other.read(t, inTenant(s))
	}

	if err := refused("the old key is missing", first.ID(), second); !errors.Is(err, keystore.ErrWrongMasterKey) {
		t.Errorf("got %v", err)
	}
	if err := refused("a wrong old key", first.ID(), second, third); !errors.Is(err, keystore.ErrWrongMasterKey) {
		t.Errorf("got %v", err)
	}
	_ = refused("one key twice", "twice", first, first)
	_ = refused("one old key twice", "twice", second, first, first)
	was := wrapped()
	readAll(start(first, second)) // swapped, or the first step with several replicas
	if !maps.Equal(was, wrapped()) {
		t.Error("an unused key changed something")
	}

	// A replica that knows both keys and has not read anything yet, and one that knows only the old key but has
	// loaded the data keys, keep working.
	both := newTestStore(db, dialect)
	both.master, both.others = first, []*keystore.MasterKey{second}
	readAll(start(second, first))
	if maps.Equal(was, wrapped()) {
		t.Error("the data keys were not changed")
	}
	readAll(both)
	readAll(s)
	readAll(start(second))
	_ = refused("the old key after the rotation", second.ID(), first)

	// Of several data keys one cannot be read. Whichever comes first, none is changed.
	for id := range wrapped() {
		var good string
		if err := db.Get(&good, db.Rebind(`SELECT wrapped_key FROM data_keys WHERE id = ?`), id); err != nil {
			t.Fatal(err)
		}
		set := func(v string) {
			t.Helper()
			if _, err := db.Exec(db.Rebind(`UPDATE data_keys SET wrapped_key = ? WHERE id = ?`), v, id); err != nil {
				t.Fatal(err)
			}
		}
		set("AAAA" + good[4:])
		_ = refused("a damaged data key", id, third, second)
		set(good)
	}
	readAll(start(third, first, second)) // more than one old key

	// Replicas that start together, some of them still with the former setting.
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			keys := []*keystore.MasterKey{first, third}
			if i%3 == 0 {
				keys = []*keystore.MasterKey{third, first}
			}
			s := newTestStore(db, dialect)
			if _, err := s.EnableEncryption(ctx, keys[0], keys[1]); err != nil {
				t.Error(err)
				return
			}
			readAll(s)
		})
	}
	wg.Wait()
	readAll(start(first, third))
	readAll(start(first))

	for _, k := range texts {
		if strings.Contains(logs.String(), k) {
			t.Error("a key was logged")
		}
	}
	if !strings.Contains(logs.String(), "no longer needed") || !strings.Contains(logs.String(), first.ID()) {
		t.Errorf("nothing says that the old key can go: %s", logs.String())
	}
}

// After a rotation, even one interrupted before its last step, the database file does not hold the data key as
// the old master key encrypted it.
func TestStore_masterKeyRotation_leavesNothingBehind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rotate.db")
	db, err := Open(dialectSQLite, "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sqltest.Migrate(t, db, Migrate)
	first, second := testMasterKey(t), testMasterKey(t)
	if _, err := New(db, dialectSQLite).EnableEncryption(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	var old string
	if err := db.Get(&old, `SELECT wrapped_key FROM data_keys`); err != nil {
		t.Fatal(err)
	}
	crashed := New(db, dialectSQLite)
	crashed.master, crashed.others = second, []*keystore.MasterKey{first}
	if err := crashed.rotateMasterKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := New(db, dialectSQLite).EnableEncryption(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(old[:32])) {
		t.Error("the former value is still in the file")
	}
}

// Without enough disk space SQLite cannot rewrite its file. The service starts all the same, and tries again.
func TestStore_startsWithoutSpaceToVacuum(t *testing.T) {
	s, ctx := openTestDB(t), t.Context()
	keys := make([]*keystore.MasterKey, 2)
	for i := range keys {
		text, err := keystore.GenerateMasterKey()
		if err == nil {
			keys[i], err = keystore.ParseMasterKey(text)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	start := func(removed int, master *keystore.MasterKey, others ...*keystore.MasterKey) {
		t.Helper()
		if _, err := New(s.db, dialectSQLite).EnableEncryption(ctx, master, others...); err != nil {
			t.Fatal(err)
		}
		var got int
		if err := s.db.Get(&got, `SELECT MIN(plaintext_removed) FROM data_keys`); err != nil || got != removed {
			t.Errorf("plaintext_removed is %d, %v; want %d", got, err, removed)
		}
	}
	start(1, keys[0])
	// VACUUM attaches a database, and ten are the most there can be.
	for i := range 10 {
		if _, err := s.db.Exec(fmt.Sprintf("ATTACH ':memory:' AS full%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	start(0, keys[1], keys[0])
	start(0, keys[1])
	for i := range 10 {
		if _, err := s.db.Exec(fmt.Sprintf("DETACH full%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	start(1, keys[1])
}
