package db

import (
	"testing"
	"testing/fstest"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/stub"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

func migrationFS(versions ...string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for _, v := range versions {
		fsys[v+"_x.up.sql"] = &fstest.MapFile{Data: []byte("SELECT " + v)}
		fsys[v+"_x.down.sql"] = &fstest.MapFile{Data: []byte("SELECT 0")}
	}
	return fsys
}

// TestUpSchemaStates covers the states a starting app can meet. The one that
// broke deploys is "ahead": after an image rollback the older build found a
// schema version it has no file for, and Up made it exit before it listened.
func TestUpSchemaStates(t *testing.T) {
	cases := []struct {
		name    string
		version int // -1: no version recorded
		dirty   bool
		want    Migration
		applied int
		wantErr bool
	}{
		{name: "empty", version: -1, want: Migration{Version: 3, Latest: 3}, applied: 3},
		{name: "behind", version: 2, want: Migration{Version: 3, Latest: 3}, applied: 1},
		{name: "current", version: 3, want: Migration{Version: 3, Latest: 3}},
		{name: "ahead", version: 5, want: Migration{Version: 5, Latest: 3, Ahead: true}},
		{name: "dirty", version: 2, dirty: true, wantErr: true},
		{name: "ahead and dirty", version: 5, dirty: true, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src, err := iofs.New(migrationFS("000001", "000002", "000003"), ".")
			if err != nil {
				t.Fatal(err)
			}
			latest, err := latestVersion(src)
			if err != nil {
				t.Fatal(err)
			}
			drv, err := (&stub.Stub{}).Open("stub://")
			if err != nil {
				t.Fatal(err)
			}
			st := drv.(*stub.Stub)
			st.CurrentVersion, st.IsDirty = c.version, c.dirty
			m, err := migrate.NewWithInstance("iofs", src, "stub", st)
			if err != nil {
				t.Fatal(err)
			}
			got, err := up(m, latest)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
			if len(st.MigrationSequence) != c.applied {
				t.Errorf("applied %d migrations, want %d", len(st.MigrationSequence), c.applied)
			}
			if st.CurrentVersion != c.version && c.applied == 0 {
				t.Errorf("schema version moved from %d to %d", c.version, st.CurrentVersion)
			}
		})
	}
}

// TestLatestVersionEmpty: an image that lost its migration files must not look
// like an older build on a newer schema.
func TestLatestVersionEmpty(t *testing.T) {
	src, err := iofs.New(fstest.MapFS{}, ".")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := latestVersion(src); err == nil {
		t.Fatalf("got version %d, want an error", v)
	}
}
