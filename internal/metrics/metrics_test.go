package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPersistenceUTCAndP95(t *testing.T) {
	now := time.Date(2026, 7, 21, 23, 59, 30, 0, time.UTC)
	clock := func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "metrics.db")
	s, err := Open(path, WithClock(clock), WithoutBackground())
	require.NoError(t, err)
	for range 18 {
		s.RecordDNSQuery("registration-1")
		s.RecordResponse(true, time.Millisecond)
	}
	for range 2 {
		s.RecordDNSQuery("registration-1")
		s.RecordResponse(false, 100*time.Millisecond)
	}
	s.RecordChallengeUpdate("registration-1", "acme.sh", "acme.sh/3.0.7")
	s.RecordChallengeUpdate("registration-1", "acme.sh", "acme.sh/3.0.7")
	require.NoError(t, s.Flush(context.Background()))
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	snap := s.Snapshot()
	require.Equal(t, uint64(20), snap.Queries24H)
	require.Equal(t, uint64(18), snap.WriteSuccesses24H)
	require.Equal(t, uint64(20), snap.RecentQueries)
	require.Equal(t, 100*time.Millisecond, snap.ResponseP95)
	require.Len(t, snap.DailyLookups, 30)
	require.Equal(t, DailyLookup{Date: "2026-07-21", Queries: 20}, snap.DailyLookups[29])
	require.Equal(t, uint64(20), snap.RegisteredQueries30D)
	require.Equal(t, uint64(20), snap.RegisteredQueriesTotal)
	require.Equal(t, []RegistrationLookup{{RegistrationID: "registration-1", Queries: 20}}, snap.RegistrationLookups30D)
	require.Equal(t, []ClientFamilyActivity{{ClientFamily: "acme.sh", AcceptedUpdates: 2}}, snap.ClientFamilies)
	require.Equal(t, uint64(1), snap.ActiveRegistrations30D)
	require.Equal(t, uint64(1), snap.ACMEActiveRegistrations30D)
	require.Equal(t, uint64(2), snap.ChallengeUpdates30D)
	require.NoError(t, s.Close(context.Background()))

	s, err = Open(path, WithClock(clock), WithoutBackground())
	require.NoError(t, err)
	require.Equal(t, uint64(20), s.Snapshot().Queries24H)
	require.Equal(t, []ClientFamilyActivity{{ClientFamily: "acme.sh", AcceptedUpdates: 2}}, s.Snapshot().ClientFamilies)
	// Crossing midnight creates a separate UTC-date aggregate.
	now = now.Add(time.Minute)
	s.RecordDNSQuery("registration-1")
	s.RecordResponse(true, time.Millisecond)
	require.NoError(t, s.Close(context.Background()))
}

func TestSSLMateMetricsCountIssuedAndReissuedByAuthority(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)
	require.NoError(t, s.InitializeSSLMate(context.Background(), time.Date(2026, 8, 21, 8, 0, 0, 0, time.UTC)))
	add := func(tbs, issuer, hostname string, domains []string, at time.Time, revoked bool) {
		event := CertificateIssuance{
			TBS: tbs, Issuer: issuer, CAADomains: domains,
			DNSNames:  []string{hostname + ".lancert.dev"},
			NotBefore: at, NotAfter: at.Add(90 * 24 * time.Hour), Revoked: &revoked,
			Registrations: []RegistrationIssuance{{Hostname: hostname}},
		}
		require.NoError(t, s.RecordSSLMatePage(context.Background(), []CertificateIssuance{event}, tbs, false))
	}
	leDomains := []string{"letsencrypt.org"}
	add("baseline", "Let's Encrypt", "alpha", leDomains, time.Date(2026, 8, 22, 0, 0, 0, 0, time.UTC), false)
	add("renewal", "Let's Encrypt", "alpha", leDomains, time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC), false)
	add("new-set", "Let's Encrypt", "beta", leDomains, time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), false)
	add("revoked", "Let's Encrypt", "gamma", leDomains, time.Date(2026, 10, 1, 1, 0, 0, 0, time.UTC), true)
	add("other-ca", "Example CA", "delta", []string{"example.test"}, time.Date(2026, 10, 1, 2, 0, 0, 0, time.UTC), false)
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	snapshot := s.Snapshot()
	require.Equal(t, uint64(3), snapshot.Certificates7D)
	require.Equal(t, uint64(1), snapshot.Reissued7D)
	require.Equal(t, uint64(4), snapshot.CertificatesTotal)
	require.Equal(t, uint64(2), snapshot.LEAdoptedHostnames)
	require.Equal(t, time.Date(2026, 8, 21, 0, 0, 0, 0, time.UTC), snapshot.CertificateHistorySince)
	require.False(t, snapshot.CertificateBootstrapComplete)
	require.Equal(t, []CAActivity{{Issuer: "Let's Encrypt", Issuances: 4, Reissued: 1, Revoked: 1, Hostnames: 3}, {Issuer: "Example CA", Issuances: 1, Reissued: 0, Revoked: 0, Hostnames: 1}}, snapshot.CertificatesByCA)
	require.NoError(t, s.Close(context.Background()))
}

func TestSSLMateRevocationSnapshotUpdatesKnownIssuanceOnly(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)
	require.NoError(t, s.InitializeSSLMate(context.Background(), time.Date(2026, 8, 21, 0, 0, 0, 0, time.UTC)))
	notRevoked := false
	issuanceAt := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, s.RecordSSLMatePage(context.Background(), []CertificateIssuance{{TBS: "known", Issuer: "Let's Encrypt", CAADomains: []string{"letsencrypt.org"}, DNSNames: []string{"alpha.lancert.dev"}, NotBefore: issuanceAt, NotAfter: issuanceAt.Add(90 * 24 * time.Hour), Revoked: &notRevoked, Registrations: []RegistrationIssuance{{Hostname: "alpha"}}}}, "1", true))
	refreshAfter, due, err := s.SSLMateRevocationState(context.Background(), now)
	require.NoError(t, err)
	require.True(t, due)
	require.Empty(t, refreshAfter)

	revoked, revokedAt, checkedAt := true, now.Add(-time.Hour), now
	require.NoError(t, s.RecordSSLMateRevocationPage(context.Background(), []CertificateIssuance{{TBS: "known", Revoked: &revoked, RevocationTime: &revokedAt, RevocationCheckedAt: &checkedAt}, {TBS: "not-stored", Revoked: &revoked}}, "1", false))
	refreshAfter, due, err = s.SSLMateRevocationState(context.Background(), now)
	require.NoError(t, err)
	require.True(t, due)
	require.Equal(t, "1", refreshAfter)

	require.NoError(t, s.RecordSSLMateRevocationPage(context.Background(), nil, "", true))
	refreshAfter, due, err = s.SSLMateRevocationState(context.Background(), now)
	require.NoError(t, err)
	require.False(t, due)
	require.Empty(t, refreshAfter)
	var storedRevoked, storedRevokedAt, storedCheckedAt int64
	require.NoError(t, s.db.QueryRow(`SELECT revoked,revocation_time,revocation_checked_at FROM sslmate_issuances WHERE tbs_sha256='known'`).Scan(&storedRevoked, &storedRevokedAt, &storedCheckedAt))
	require.Equal(t, int64(1), storedRevoked)
	require.Equal(t, revokedAt.Unix(), storedRevokedAt)
	require.Equal(t, checkedAt.Unix(), storedCheckedAt)
	var associations int
	require.NoError(t, s.db.QueryRow(`SELECT count(*) FROM sslmate_registration_issuances WHERE tbs_sha256='known'`).Scan(&associations))
	require.Equal(t, 1, associations)
	require.NoError(t, s.Close(context.Background()))
}

func TestDateOfNormalizesNonUTCTime(t *testing.T) {
	local := time.Date(2026, 7, 21, 23, 30, 0, 0, time.FixedZone("local", 3600))
	require.Equal(t, "2026-07-21", dateOf(local))
}

func TestRegistrationActivityIsRetained(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)
	_, err = s.db.Exec(`INSERT INTO registration_activity_daily(date,registration_id,dns_queries,challenge_updates) VALUES('2026-06-16','old',1,1)`)
	require.NoError(t, err)
	s.RecordDNSQuery("current")
	require.NoError(t, s.Flush(context.Background()))

	var rows int
	require.NoError(t, s.db.QueryRow(`SELECT count(*) FROM registration_activity_daily WHERE registration_id='old'`).Scan(&rows))
	require.Equal(t, 1, rows)
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	snap := s.Snapshot()
	require.Equal(t, uint64(1), snap.ActiveRegistrations30D)
	require.Zero(t, snap.ACMEActiveRegistrations30D)
	require.NoError(t, s.Close(context.Background()))
}

func TestConcurrentRecordFlushSnapshot(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithoutBackground())
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				s.RecordDNSQuery("registration-1")
				s.RecordResponse(true, time.Millisecond)
			}
		}()
	}
	for range 5 {
		require.NoError(t, s.Flush(context.Background()))
	}
	wg.Wait()
	require.NoError(t, s.Flush(context.Background()))
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	require.Equal(t, uint64(4000), s.Snapshot().Queries24H)
	require.NoError(t, s.Close(context.Background()))
}

func TestUnavailable(t *testing.T) {
	_, err := Open(t.TempDir(), WithoutBackground())
	require.Error(t, err)
	snap := UnavailableSnapshot(err)
	require.True(t, snap.Unavailable)
	var recorder Recorder = Disabled{}
	recorder.RecordDNSQuery("")
	recorder.RecordChallengeUpdate("", "", "")
	recorder.RecordResponse(false, 0)
}

func TestQueriesAndResponsesAreIndependent(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 30, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)

	// A query for an unknown owner still contributes to operational DNS totals.
	s.RecordDNSQuery("")
	s.RecordResponse(true, 2*time.Millisecond)
	// One response containing two registered questions records two queries, but
	// still only one response-write observation.
	s.RecordDNSQuery("registration-1")
	s.RecordDNSQuery("registration-2")
	s.RecordResponse(false, 300*time.Millisecond)
	require.NoError(t, s.Flush(context.Background()))
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	snap := s.Snapshot()
	require.Equal(t, uint64(3), snap.Queries24H)
	require.Equal(t, uint64(2), snap.RegisteredQueries30D)
	require.Equal(t, uint64(2), snap.RegisteredQueriesTotal)
	require.Equal(t, uint64(2), snap.WriteAttempts24H)
	require.Equal(t, uint64(1), snap.WriteSuccesses24H)
	require.Equal(t, uint64(2), snap.ActiveRegistrations30D)
	var latencyCount, latencySumUS, latencyMaxUS uint64
	require.NoError(t, s.db.QueryRow(`SELECT latency_count,latency_sum_us,latency_max_us FROM dns_hourly`).Scan(&latencyCount, &latencySumUS, &latencyMaxUS))
	require.Equal(t, uint64(2), latencyCount)
	require.Equal(t, uint64((302 * time.Millisecond).Microseconds()), latencySumUS)
	require.Equal(t, uint64((300 * time.Millisecond).Microseconds()), latencyMaxUS)
	require.True(t, snap.ResponseP95Overflow)
	require.Equal(t, LatencyBounds[len(LatencyBounds)-1], snap.ResponseP95)
	require.NoError(t, s.Close(context.Background()))
}

func TestDatabaseModeAndPragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.db")
	require.NoError(t, os.WriteFile(path, nil, 0o644))
	s, err := Open(path, WithoutBackground())
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	var journal string
	var timeout int
	require.NoError(t, s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journal))
	require.Equal(t, "delete", journal)
	require.NoError(t, s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&timeout))
	require.Equal(t, 5000, timeout)
	var version int
	var dirty bool
	require.NoError(t, s.db.QueryRow(`SELECT version,dirty FROM schema_migrations`).Scan(&version, &dirty))
	require.Equal(t, 5, version)
	require.False(t, dirty)
	_, err = s.db.Exec(`INSERT INTO client_user_agent_daily(date,client_family,user_agent,accepted_updates) VALUES('2026-07-21','other',?,1)`, strings.Repeat("a", maxStoredUserAgentBytes+1))
	require.Error(t, err)
	require.NoError(t, s.Close(context.Background()))
}

func TestRecentWindowUsesStartupTime(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)
	s.RecordDNSQuery("registration-1")
	now = now.Add(15 * time.Second)
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	require.Equal(t, 15*time.Second, s.Snapshot().RecentWindow)
	require.Equal(t, uint64(1), s.Snapshot().RecentQueries)
	now = now.Add(-time.Minute)
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	require.Zero(t, s.Snapshot().RecentWindow)
	require.Zero(t, s.Snapshot().RecentQueries)
	require.NoError(t, s.Close(context.Background()))
}

func TestRegistrationActivityAccumulatesAfterReopen(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "metrics.db")
	open := func() *Store {
		s, err := Open(path, WithClock(func() time.Time { return now }), WithoutBackground())
		require.NoError(t, err)
		return s
	}

	s := open()
	s.RecordDNSQuery("registration-1")
	s.RecordChallengeUpdate("registration-1", "acme.sh", "acme.sh/3.0.7")
	require.NoError(t, s.Close(context.Background()))

	s = open()
	s.RecordDNSQuery("registration-1")
	s.RecordDNSQuery("registration-2")
	require.NoError(t, s.Flush(context.Background()))
	var queries, updates uint64
	require.NoError(t, s.db.QueryRow(`SELECT dns_queries,challenge_updates FROM registration_activity_daily WHERE registration_id='registration-1'`).Scan(&queries, &updates))
	require.Equal(t, uint64(2), queries)
	require.Equal(t, uint64(1), updates)
	var clientFamily string
	require.NoError(t, s.db.QueryRow(`SELECT client_family FROM client_activity_daily WHERE date='2026-07-21'`).Scan(&clientFamily))
	require.Equal(t, "acme.sh", clientFamily)
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	require.Equal(t, uint64(2), s.Snapshot().ActiveRegistrations30D)
	require.Equal(t, uint64(1), s.Snapshot().ACMEActiveRegistrations30D)
	require.Equal(t, []ClientFamilyActivity{{ClientFamily: "acme.sh", AcceptedUpdates: 1}}, s.Snapshot().ClientFamilies)
	require.NoError(t, s.Close(context.Background()))
}

func TestChallengeUpdateBoundsClientFamily(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)

	s.RecordChallengeUpdate("registration-1", ClientFamily("unbounded-value"), "custom-client/1.0")
	require.NoError(t, s.Flush(context.Background()))
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	require.Equal(t, []ClientFamilyActivity{{ClientFamily: ClientFamilyOther, AcceptedUpdates: 1}}, s.Snapshot().ClientFamilies)
	require.NoError(t, s.Close(context.Background()))
}

func TestClientUserAgentActivity(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)

	s.RecordChallengeUpdate("registration-1", ClientFamilyLego, "Lego/v4.21.0")
	s.RecordChallengeUpdate("registration-1", ClientFamilyLego, "Lego/v4.21.0")
	s.RecordChallengeUpdate("registration-2", ClientFamilyLego, "go-acme/lego/v4.21.0")
	s.RecordChallengeUpdate("registration-3", ClientFamilyUnknown, "")
	s.RecordChallengeUpdate("registration-4", ClientFamilyFromUserAgent("goacmedns (linux; amd64)"), "goacmedns (linux; amd64)")
	require.NoError(t, s.Flush(context.Background()))

	rows, err := s.db.Query(`SELECT client_family,user_agent,accepted_updates FROM client_user_agent_daily ORDER BY client_family,user_agent`)
	require.NoError(t, err)
	defer rows.Close()
	type activity struct {
		family    string
		userAgent string
		updates   uint64
	}
	var activities []activity
	for rows.Next() {
		var item activity
		require.NoError(t, rows.Scan(&item.family, &item.userAgent, &item.updates))
		activities = append(activities, item)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []activity{
		{family: "goacmedns", userAgent: "goacmedns (linux; amd64)", updates: 1},
		{family: "lego", userAgent: "Lego/v4.21.0", updates: 2},
		{family: "lego", userAgent: "go-acme/lego/v4.21.0", updates: 1},
		{family: "unknown", userAgent: "", updates: 1},
	}, activities)
	var goACMEDNSUpdates uint64
	require.NoError(t, s.db.QueryRow(`SELECT accepted_updates FROM client_activity_daily WHERE date='2026-07-21' AND client_family='goacmedns'`).Scan(&goACMEDNSUpdates))
	require.Equal(t, uint64(1), goACMEDNSUpdates)

	var legoUpdates uint64
	require.NoError(t, s.db.QueryRow(`SELECT accepted_updates FROM client_activity_daily WHERE date='2026-07-21' AND client_family='lego'`).Scan(&legoUpdates))
	require.Equal(t, uint64(3), legoUpdates)
	require.NoError(t, s.Close(context.Background()))
}

func TestClientUserAgentFlushFailureRetriesBothAggregates(t *testing.T) {
	now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)
	_, err = s.db.Exec(`DROP TABLE client_user_agent_daily`)
	require.NoError(t, err)

	s.RecordChallengeUpdate("registration-1", ClientFamilyACMESh, "acme.sh/3.0.7")
	require.Error(t, s.Flush(context.Background()))
	_, err = s.db.Exec(`CREATE TABLE client_user_agent_daily (date TEXT NOT NULL, client_family TEXT NOT NULL, user_agent TEXT NOT NULL, accepted_updates INTEGER NOT NULL, PRIMARY KEY (date,client_family,user_agent))`)
	require.NoError(t, err)
	require.NoError(t, s.Flush(context.Background()))

	var familyUpdates, userAgentUpdates uint64
	require.NoError(t, s.db.QueryRow(`SELECT accepted_updates FROM client_activity_daily WHERE client_family='acme.sh'`).Scan(&familyUpdates))
	require.NoError(t, s.db.QueryRow(`SELECT accepted_updates FROM client_user_agent_daily WHERE client_family='acme.sh'`).Scan(&userAgentUpdates))
	require.Equal(t, uint64(1), familyUpdates)
	require.Equal(t, uint64(1), userAgentUpdates)
	require.NoError(t, s.Close(context.Background()))
}

func BenchmarkRecordMethods(b *testing.B) {
	s := &Store{
		cfg:           config{now: time.Now},
		pendingHourly: make(map[time.Time]aggregate),
		pendingDaily:  make(map[string]map[string]registrationActivity),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		s.RecordDNSQuery("registration-1")
		s.RecordChallengeUpdate("registration-1", "acme.sh", "acme.sh/3.0.7")
		s.RecordResponse(true, time.Millisecond)
	}
}

func TestCertificateThirtyDayWindow(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "metrics.db"), WithClock(func() time.Time { return now }), WithoutBackground())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close(context.Background())) })
	require.NoError(t, s.InitializeSSLMate(context.Background(), now.Add(-31*24*time.Hour)))
	for _, event := range []CertificateIssuance{
		{TBS: "outside", NotBefore: now.Add(-30*24*time.Hour - time.Second)},
		{TBS: "boundary", NotBefore: now.Add(-30 * 24 * time.Hour)},
		{TBS: "inside", NotBefore: now.Add(-29*24*time.Hour - 12*time.Hour)},
	} {
		event.CAADomains = []string{"letsencrypt.org"}
		event.NotAfter = now.Add(time.Hour)
		event.Registrations = []RegistrationIssuance{{Hostname: "alpha"}}
		require.NoError(t, s.RecordSSLMatePage(context.Background(), []CertificateIssuance{event}, event.TBS, false))
	}
	require.NoError(t, s.RebuildSnapshot(context.Background()))
	require.Equal(t, uint64(2), s.Snapshot().Certificates30D)
}
