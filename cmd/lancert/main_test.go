package main

import (
	"database/sql"
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"go.lucor.dev/lancert/internal/registration"
)

// TestStartupRejectsStaticCNAMEConflicts checks that Lancert rejects conflicts
// with other DNS records and saved registrations before it starts serving.
func TestStartupRejectsStaticCNAMEConflicts(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	path := filepath.Join(dir, coreDatabaseName)
	state, err := registration.Open(path)
	require.NoError(t, err)
	targetIP := netip.MustParseAddr("192.168.1.50")
	active, err := state.Register(t.Context(), targetIP)
	require.NoError(t, err)
	disabled, err := state.Register(t.Context(), targetIP)
	require.NoError(t, err)
	require.NoError(t, state.Close())

	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE registrations SET status='disabled',disabled_at=123 WHERE id=?`, disabled.ID)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	before, err := os.ReadFile(path)
	require.NoError(t, err)
	t.Setenv("LANCERT_ZONE", "lancert.dev")
	t.Setenv("LANCERT_SERVER_IP", "192.0.2.53")
	t.Setenv("LANCERT_DATA_DIR", dir)
	t.Setenv("LANCERT_STATIC_TXT", `{"txt":{"values":["verification"]}}`)
	t.Setenv("LANCERT_STATIC_MX", `{"mx":{"records":[{"exchange":"example.net."}]}}`)
	t.Setenv("LANCERT_IP_HASH_SALT", "test-salt")
	t.Setenv("LANCERT_TRUSTED_PROXY", "")
	t.Setenv("LANCERT_DNS_ADDR", "invalid address")
	t.Setenv("LANCERT_HTTP_ADDR", "invalid address")

	for _, tt := range []struct {
		name  string
		owner string
		mx    string
		error string
	}{
		{
			name:  "active registration owner",
			owner: active.Hostname,
			error: "conflicts with an existing registration",
		},
		{
			name:  "active wildcard namespace",
			owner: "www." + active.Hostname,
			error: "conflicts with an existing registration",
		},
		{
			name:  "active ACME namespace",
			owner: "_acme-challenge." + active.Hostname,
			error: "reserved for ACME",
		},
		{
			name:  "disabled registration namespace",
			owner: "deep.service." + disabled.Hostname + ".lancert.dev.",
			error: "conflicts with an existing registration",
		},
		{
			name:  "nameserver",
			owner: "NS1.LANCERT.DEV.",
			error: "conflicts with a nameserver",
		},
		{
			name:  "static TXT owner",
			owner: "txt",
			error: "conflicts with LANCERT_STATIC_TXT",
		},
		{
			name:  "static MX owner",
			owner: "mx",
			error: "conflicts with LANCERT_STATIC_MX",
		},
		{
			name:  "static MX exchange points to CNAME",
			owner: " Exchange ",
			mx:    `{"@":{"records":[{"exchange":" EXCHANGE.LANCERT.DEV "}]}}`,
			error: `LANCERT_STATIC_MX owner "lancert.dev." has exchange "exchange.lancert.dev." configured as a static CNAME`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			previousFlags, previousArgs := flag.CommandLine, os.Args
			t.Cleanup(func() {
				flag.CommandLine = previousFlags
				os.Args = previousArgs
			})
			flag.CommandLine = flag.NewFlagSet("lancert", flag.ContinueOnError)
			flag.CommandLine.SetOutput(io.Discard)
			os.Args = []string{"lancert"}
			t.Setenv("LANCERT_STATIC_CNAME", `{"`+tt.owner+`":{"target":"example.net."}}`)
			if tt.mx != "" {
				t.Setenv("LANCERT_STATIC_MX", tt.mx)
			}

			require.ErrorContains(t, run(), tt.error)
			require.NoFileExists(t, filepath.Join(dir, metricsDatabaseName))
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, before, after, "startup changed the registration database")
		})
	}
}
