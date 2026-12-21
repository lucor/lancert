package registration

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

const (
	challengeA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	challengeB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	challengeC = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
)

func TestRegisterShapesAndValidation(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	credentials, err := s.Register(context.Background(), netip.MustParseAddr("192.168.1.50"))
	require.NoError(t, err)
	assert.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, credentials.ID)
	assert.Regexp(t, `^[a-z]+-[a-z]+$`, credentials.Hostname)
	assert.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, credentials.Username)
	assert.Len(t, credentials.Password, 40)
	assert.Regexp(t, `^[A-Za-z0-9_-]{40}$`, credentials.Password)

	for _, addr := range []netip.Addr{
		{}, netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("169.254.1.1"),
		netip.MustParseAddr("fc00::1"), netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:192.168.1.1"),
	} {
		_, err := s.Register(context.Background(), addr)
		assert.ErrorIs(t, err, ErrInvalidAddress)
	}
}

func TestRegisterPersistsAndReloadsCanonicalULA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s, err := Open(path)
	require.NoError(t, err)
	credentials, err := s.Register(context.Background(), netip.MustParseAddr("FD12:3456:789A:0001:0000:0000:0000:0025"))
	require.NoError(t, err)
	var targetIP string
	require.NoError(t, s.db.QueryRow(`SELECT target_ip FROM registrations WHERE id=?`, credentials.ID).Scan(&targetIP))
	assert.Equal(t, "fd12:3456:789a:1::25", targetIP)
	require.NoError(t, s.Close())

	s, err = Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	registration, ok := s.Lookup(credentials.Hostname)
	require.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("fd12:3456:789a:1::25"), registration.TargetIP)
}

func TestPersistenceDigestPermissionsUsageAndEphemeralChallenges(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "core.db")
	now := time.Date(2026, time.August, 2, 10, 20, 30, 0, time.UTC)
	s, err := Open(path, WithClock(func() time.Time { return now }))
	require.NoError(t, err)
	credentials, err := s.Register(context.Background(), netip.MustParseAddr("172.16.0.1"))
	require.NoError(t, err)

	var digest []byte
	require.NoError(t, s.db.QueryRow(`SELECT api_key_digest FROM registrations WHERE id=?`, credentials.ID).Scan(&digest))
	assert.Len(t, digest, 32)
	assert.NotEqual(t, []byte(credentials.Password), digest)
	var targetIP string
	require.NoError(t, s.db.QueryRow(`SELECT target_ip FROM registrations WHERE id=?`, credentials.ID).Scan(&targetIP))
	assert.Equal(t, "172.16.0.1", targetIP)
	var challengeCount int64
	var challengeUpdatedAt sql.NullInt64
	require.NoError(t, s.db.QueryRow(`SELECT challenge_count,challenge_updated_at FROM registrations WHERE id=?`, credentials.ID).Scan(&challengeCount, &challengeUpdatedAt))
	assert.Zero(t, challengeCount)
	assert.False(t, challengeUpdatedAt.Valid)
	var challengeTables int
	require.NoError(t, s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='challenge_slots'`).Scan(&challengeTables))
	assert.Zero(t, challengeTables)
	assert.NoError(t, updateChallenge(s, credentials.Username, credentials.Password, credentials.Hostname, challengeA))
	assert.NoError(t, updateChallenge(s, credentials.Username, credentials.Password, credentials.Hostname, challengeB))
	assert.Equal(t, [2]string{challengeB, challengeA}, mustLookup(t, s, credentials.Hostname).Challenges)
	require.NoError(t, s.db.QueryRow(`SELECT challenge_count,challenge_updated_at FROM registrations WHERE id=?`, credentials.ID).Scan(&challengeCount, &challengeUpdatedAt))
	assert.Equal(t, int64(2), challengeCount)
	assert.Equal(t, sql.NullInt64{Int64: now.Unix(), Valid: true}, challengeUpdatedAt)
	require.NoError(t, s.Close())

	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	dbInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
	assert.Equal(t, os.FileMode(0o600), dbInfo.Mode().Perm())
	file, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(file), credentials.Password)
	assert.NotContains(t, string(file), challengeA)
	assert.NotContains(t, string(file), challengeB)

	s, err = Open(path, WithClock(func() time.Time { return now }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	registration, ok := s.Lookup(credentials.Hostname)
	require.True(t, ok)
	assert.Equal(t, credentials.ID, registration.ID)
	assert.Equal(t, credentials.Hostname, registration.Hostname)
	assert.Equal(t, netip.MustParseAddr("172.16.0.1"), registration.TargetIP)
	assert.Empty(t, registration.Challenges, "ephemeral challenges must not survive restart")
	assert.NoError(t, updateChallenge(s, credentials.Username, credentials.Password, credentials.Hostname, challengeC))
	require.NoError(t, s.db.QueryRow(`SELECT challenge_count FROM registrations WHERE id=?`, credentials.ID).Scan(&challengeCount))
	assert.Equal(t, int64(3), challengeCount)

	var busyTimeout int
	var journalMode string
	require.NoError(t, s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busyTimeout))
	require.NoError(t, s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode))
	assert.Equal(t, 5000, busyTimeout)
	assert.Equal(t, "delete", journalMode)
}

func TestSchemaMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	var version int
	var dirty bool
	require.NoError(t, s.db.QueryRow(`SELECT version,dirty FROM schema_migrations`).Scan(&version, &dirty))
	assert.Equal(t, 1, version)
	assert.False(t, dirty)
}

// TestUsageStats checks lifecycle counts and the historical aggregates retained
// after disabling a registration that has used DNS-01.
func TestUsageStats(t *testing.T) {
	now := time.Date(2026, time.August, 21, 12, 0, 0, 0, time.UTC)
	s, err := Open(":memory:", WithClock(func() time.Time { return now }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	empty, err := s.UsageStats(context.Background())
	require.NoError(t, err)
	assert.Zero(t, empty.Hostnames)
	assert.Zero(t, empty.EnabledHostnames)
	assert.Zero(t, empty.DisabledHostnames)

	first, err := s.Register(context.Background(), netip.MustParseAddr("192.168.1.10"))
	require.NoError(t, err)
	_, err = s.Register(context.Background(), netip.MustParseAddr("192.168.1.10"))
	require.NoError(t, err)
	require.NoError(t, updateChallenge(s, first.Username, first.Password, first.Hostname, challengeA))
	now = now.AddDate(0, 0, 1)
	_, err = s.Register(context.Background(), netip.MustParseAddr("10.42.0.1"))
	require.NoError(t, err)
	now = now.AddDate(0, 0, 1)
	_, err = s.Register(context.Background(), netip.MustParseAddr("172.16.2.3"))
	require.NoError(t, err)

	usage, err := s.UsageStats(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(4), usage.Hostnames)
	assert.Equal(t, usage.Hostnames, usage.EnabledHostnames)
	assert.Zero(t, usage.DisabledHostnames)
	assert.Equal(t, uint64(3), usage.PrivateIPs)
	assert.Equal(t, uint64(1), usage.ACMEActiveHostnames)
	assert.Equal(t, time.Date(2026, time.August, 21, 12, 0, 0, 0, time.UTC), usage.Since)
	assert.Len(t, usage.RegistrationTargets, 4)
	assert.Equal(t, "192.168.1.10", usage.RegistrationTargets[first.ID])
	assert.Equal(t, []DailyUsage{
		{Date: "2026-08-21", Hostnames: 2, PrivateIPs: 1},
		{Date: "2026-08-22", Hostnames: 1, PrivateIPs: 1},
		{Date: "2026-08-23", Hostnames: 1, PrivateIPs: 1},
	}, usage.Daily)
	assert.Equal(t, []NetworkUsage{
		{Network: "10.0.0.0/8", Hostnames: 1, PrivateIPs: 1},
		{Network: "172.16.0.0/12", Hostnames: 1, PrivateIPs: 1},
		{Network: "192.168.0.0/16", Hostnames: 2, PrivateIPs: 1},
	}, usage.Blocks)
	assert.Equal(t, []NetworkUsage{
		{Network: "192.168.1.0/24", Hostnames: 2, PrivateIPs: 1},
		{Network: "10.42.0.0/24", Hostnames: 1, PrivateIPs: 1},
		{Network: "172.16.2.0/24", Hostnames: 1, PrivateIPs: 1},
	}, usage.Prefixes)
	assert.Equal(t, []PrivateIPUsage{
		{IP: "192.168.1.10", Hostnames: 2, ACMEActiveHostnames: 1},
		{IP: "10.42.0.1", Hostnames: 1},
		{IP: "172.16.2.3", Hostnames: 1},
	}, usage.IPs)

	require.NoError(t, s.Disable(context.Background(), first.Username, first.Password, first.Hostname))
	mixed, err := s.UsageStats(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(3), mixed.EnabledHostnames)
	assert.Equal(t, uint64(1), mixed.DisabledHostnames)
	assert.Equal(t, mixed.Hostnames, mixed.EnabledHostnames+mixed.DisabledHostnames)

	usage.EnabledHostnames--
	usage.DisabledHostnames++
	assert.Equal(t, usage, mixed, "disabling a hostname changes only the lifecycle counts")
}

func TestUsageStatsKeepsIPv6Separate(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	first, err := s.Register(context.Background(), netip.MustParseAddr("fd12:3456:789a:1::25"))
	require.NoError(t, err)
	_, err = s.Register(context.Background(), netip.MustParseAddr("fd12:3456:789a:1::25"))
	require.NoError(t, err)
	_, err = s.Register(context.Background(), netip.MustParseAddr("fd12:3456:789a:1::26"))
	require.NoError(t, err)
	require.NoError(t, updateChallenge(s, first.Username, first.Password, first.Hostname, challengeA))

	usage, err := s.UsageStats(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(3), usage.Hostnames)
	assert.Equal(t, uint64(2), usage.PrivateIPs)
	assert.Equal(t, "fd12:3456:789a:1::25", usage.RegistrationTargets[first.ID])
	assert.Equal(t, []NetworkUsage{{Network: "fd00::/8", Hostnames: 3, PrivateIPs: 2}}, usage.IPv6Blocks)
	assert.Equal(t, []NetworkUsage{{Network: "fd12:3456:789a:1::/64", Hostnames: 3, PrivateIPs: 2}}, usage.IPv6Prefixes)
	assert.Equal(t, []PrivateIPUsage{
		{IP: "fd12:3456:789a:1::25", Hostnames: 2, ACMEActiveHostnames: 1},
		{IP: "fd12:3456:789a:1::26", Hostnames: 1},
	}, usage.IPv6IPs)
	assert.Empty(t, usage.Prefixes)
	assert.Empty(t, usage.IPs)
}

func TestRegisterAddsSuffixAfterPlainHostnameCollisions(t *testing.T) {
	var suffixRequests int
	hostnameGenerator := func(_ io.Reader, withSuffix bool) (string, error) {
		if withSuffix {
			suffixRequests++
			return "quiet-otter-k7", nil
		}
		return "quiet-otter", nil
	}
	s, err := Open(":memory:", func(cfg *config) { cfg.hostnameGenerator = hostnameGenerator })
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	first, err := s.Register(context.Background(), netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	second, err := s.Register(context.Background(), netip.MustParseAddr("10.0.0.2"))
	require.NoError(t, err)

	assert.Equal(t, "quiet-otter", first.Hostname)
	assert.Equal(t, "quiet-otter-k7", second.Hostname)
	assert.Equal(t, 1, suffixRequests)
}

// TestRegisterSkipsStaticCNAMENamespaces checks that registration skips reserved
// names with and without a suffix.
func TestRegisterSkipsStaticCNAMENamespaces(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.NoError(t, s.ReserveStaticCNAMELabels([]string{"quiet-otter", "quiet-otter-k7"}))

	var suffixRequests int
	// Try the reserved names before returning an available name.
	s.hostnameGenerator = func(_ io.Reader, withSuffix bool) (string, error) {
		if !withSuffix {
			return "quiet-otter", nil
		}
		suffixRequests++
		if suffixRequests == 1 {
			return "quiet-otter-k7", nil
		}
		return "quiet-otter-a2", nil
	}

	got, err := s.Register(t.Context(), netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	assert.Equal(t, "quiet-otter-a2", got.Hostname)
	assert.Equal(t, 2, suffixRequests)
	var stored int
	require.NoError(t, s.db.QueryRow(`SELECT count(*) FROM registrations`).Scan(&stored))
	assert.Equal(t, 1, stored)
}

// TestAuthorizationChallengeValidationAndReplacement checks ownership, the
// challenge wire format, and the ordering of published values.
func TestAuthorizationChallengeValidationAndReplacement(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	c, err := s.Register(context.Background(), netip.MustParseAddr("10.1.2.3"))
	require.NoError(t, err)

	for _, test := range []struct{ user, key, subdomain string }{
		{"unknown", c.Password, c.Hostname},
		{c.Username, "bad", c.Hostname},
		{c.Username, c.Password, "other"},
	} {
		assert.ErrorIs(t, updateChallenge(s, test.user, test.key, test.subdomain, challengeA), ErrForbidden)
	}
	assert.ErrorIs(t, updateChallenge(s, c.Username, c.Password, c.Hostname, "bad"), ErrInvalidChallenge)
	assert.ErrorIs(t, updateChallenge(s, c.Username, "bad", c.Hostname, "bad"), ErrForbidden)
	for _, value := range []string{
		challengeA[:42] + "=",
		challengeA[:42] + "+",
		challengeA[:42] + "/",
		challengeA[:21] + "\n" + challengeA[22:],
		challengeA[:21] + "\r" + challengeA[22:],
		challengeA + "A",
	} {
		assert.ErrorIs(t, updateChallenge(s, c.Username, c.Password, c.Hostname, value), ErrInvalidChallenge, "%q", value)
	}

	registrationID, err := s.UpdateChallenge(context.Background(), c.Username, c.Password, c.Hostname, challengeA)
	require.NoError(t, err)
	assert.Equal(t, c.ID, registrationID)
	require.NoError(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeB))
	assert.Equal(t, [2]string{challengeB, challengeA}, mustLookup(t, s, c.Hostname).Challenges)
	require.NoError(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeA))
	assert.Equal(t, [2]string{challengeA, challengeB}, mustLookup(t, s, c.Hostname).Challenges)
	require.NoError(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeC))
	assert.Equal(t, [2]string{challengeC, challengeA}, mustLookup(t, s, c.Hostname).Challenges)
	// Keep accepting every base64url character at the end of the value.
	value := challengeA[:38] + "az9-_"
	require.NoError(t, updateChallenge(s, c.Username, c.Password, c.Hostname, value))
	assert.Equal(t, [2]string{value, challengeC}, mustLookup(t, s, c.Hostname).Challenges)
}

func TestConcurrentUpdatesKeepLatestCommittedDistinctValues(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	c, err := s.Register(context.Background(), netip.MustParseAddr("192.168.2.2"))
	require.NoError(t, err)

	values := make([]string, 12)
	for i := range values {
		values[i] = string(bytes.Repeat([]byte{byte('A' + i)}, 43))
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(values))
	for _, value := range values {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- updateChallenge(s, c.Username, c.Password, c.Hostname, value)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	view := mustLookup(t, s, c.Hostname)
	assert.NotEmpty(t, view.Challenges[0])
	assert.NotEmpty(t, view.Challenges[1])
	assert.NotEqual(t, view.Challenges[0], view.Challenges[1])
	var challengeCount int64
	var challengeUpdatedAt sql.NullInt64
	require.NoError(t, s.db.QueryRow(`SELECT challenge_count,challenge_updated_at FROM registrations WHERE id=?`, c.ID).Scan(&challengeCount, &challengeUpdatedAt))
	assert.Equal(t, int64(12), challengeCount)
	assert.True(t, challengeUpdatedAt.Valid)
}

// TestDisablePersistsAndReservesHostname verifies the withdrawal survives a
// restart and that the hostname remains reserved in both allocation paths.
func TestDisablePersistsAndReservesHostname(t *testing.T) {
	clock := time.Unix(123, 0)
	path := filepath.Join(t.TempDir(), "core.db")
	s, err := Open(path, WithClock(func() time.Time { return clock }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	addr := netip.MustParseAddr("10.0.0.8")
	c, err := s.Register(ctx, addr)
	require.NoError(t, err)
	_, err = s.UpdateChallenge(ctx, c.Username, c.Password, c.Hostname, challengeA)
	require.NoError(t, err)
	_, err = s.UpdateChallenge(ctx, c.Username, c.Password, c.Hostname, challengeB)
	require.NoError(t, err)
	require.NoError(t, s.Disable(ctx, c.Username, c.Password, c.Hostname))
	_, active := s.Lookup(c.Hostname)
	assert.False(t, active)
	assert.Empty(t, s.challenges.Lookup(c.Hostname))
	assert.ErrorIs(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeC), ErrForbidden)
	require.NoError(t, s.Close())

	reopened, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	_, active = reopened.Lookup(c.Hostname)
	assert.False(t, active)
	require.NoError(t, reopened.Disable(ctx, c.Username, c.Password, c.Hostname))
	assert.ErrorIs(t, reopened.Disable(ctx, c.Username, "wrong", c.Hostname), ErrForbidden)
	var status string
	var disabledAt int64
	require.NoError(t, reopened.db.QueryRow(`SELECT status,disabled_at FROM registrations WHERE id=?`, c.ID).Scan(&status, &disabledAt))
	assert.Equal(t, "disabled", status)
	assert.Equal(t, clock.Unix(), disabledAt)

	assert.ErrorContains(t, reopened.ReserveStaticCNAMELabels([]string{c.Hostname}), "conflicts with an existing registration")
	// Force the generator to retry the disabled hostname before offering another.
	reopened.hostnameGenerator = func(_ io.Reader, withSuffix bool) (string, error) {
		if withSuffix {
			return c.Hostname + "-ab", nil
		}
		return c.Hostname, nil
	}
	other, err := reopened.Register(ctx, addr)
	require.NoError(t, err)
	assert.Equal(t, c.Hostname+"-ab", other.Hostname)
}

// TestCertificateRegistrationsIncludesDisabled verifies hostname ordering before
// and after a registration is disabled.
func TestCertificateRegistrationsIncludesDisabled(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	defer s.Close()

	ctx := t.Context()
	addr := netip.MustParseAddr("10.0.0.8")
	first, err := s.Register(ctx, addr)
	require.NoError(t, err)
	second, err := s.Register(ctx, addr)
	require.NoError(t, err)

	hostnames := []string{first.Hostname, second.Hostname}
	slices.Sort(hostnames)
	want := []CertificateRegistration{
		{Hostname: hostnames[0]},
		{Hostname: hostnames[1]},
	}
	registrations, err := s.CertificateRegistrations(ctx)
	require.NoError(t, err)
	require.Equal(t, want, registrations)

	require.NoError(t, s.Disable(ctx, first.Username, first.Password, first.Hostname))
	registrations, err = s.CertificateRegistrations(ctx)
	require.NoError(t, err)
	assert.Equal(t, want, registrations)
}

// TestDisableRequiresMatchingCredentials verifies that failed authentication
// leaves both the target registration and the caller's registration active.
func TestDisableRequiresMatchingCredentials(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	ctx := t.Context()
	c, err := s.Register(ctx, netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	other, err := s.Register(ctx, netip.MustParseAddr("10.0.0.2"))
	require.NoError(t, err)

	assert.ErrorIs(t, s.Disable(ctx, "unknown", c.Password, c.Hostname), ErrForbidden)
	assert.ErrorIs(t, s.Disable(ctx, c.Username, "wrong", c.Hostname), ErrForbidden)
	assert.ErrorIs(t, s.Disable(ctx, c.Username, c.Password, other.Hostname), ErrForbidden)
	assert.ErrorIs(t, s.Disable(ctx, other.Username, c.Password, c.Hostname), ErrForbidden)
	assert.Equal(t, c.ID, mustLookup(t, s, c.Hostname).ID)
	assert.Equal(t, other.ID, mustLookup(t, s, other.Hostname).ID)
}

// TestDisablePersistenceFailureKeepsActiveState ensures a rejected database
// write leaves the registration and its challenges available.
func TestDisablePersistenceFailureKeepsActiveState(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	ctx := t.Context()
	c, err := s.Register(ctx, netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	require.NoError(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeA))
	_, err = s.db.Exec(`CREATE TRIGGER reject_disable BEFORE UPDATE OF status ON registrations
		BEGIN SELECT RAISE(ABORT, 'disabled write rejected'); END`)
	require.NoError(t, err)
	require.ErrorContains(t, s.Disable(ctx, c.Username, c.Password, c.Hostname), "disabled write rejected")
	assert.Equal(t, [2]string{challengeA}, mustLookup(t, s, c.Hostname).Challenges)
	var status string
	var disabledAt sql.NullInt64
	require.NoError(t, s.db.QueryRow(`SELECT status,disabled_at FROM registrations WHERE id=?`, c.ID).Scan(&status, &disabledAt))
	assert.Equal(t, "active", status)
	assert.False(t, disabledAt.Valid)
	require.NoError(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeB))
}

// TestDisableSerializesConcurrentChallengeUpdates verifies a challenge can only
// be persisted before disabling and cannot remain published afterward.
func TestDisableSerializesConcurrentChallengeUpdates(t *testing.T) {
	s, err := Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	ctx := t.Context()
	c, err := s.Register(ctx, netip.MustParseAddr("10.0.0.1"))
	require.NoError(t, err)
	_, err = s.db.Exec(`CREATE TRIGGER reject_late_challenge BEFORE UPDATE OF challenge_count ON registrations
		WHEN OLD.status = 'disabled' BEGIN SELECT RAISE(ABORT, 'challenge persisted after disable'); END`)
	require.NoError(t, err)

	start := make(chan struct{})
	// updateCount gives multiple writers a chance to contend with the disable.
	const updateCount = 12
	updates := make(chan error, updateCount)
	for range updateCount {
		go func() {
			<-start
			updates <- updateChallenge(s, c.Username, c.Password, c.Hostname, challengeA)
		}()
	}
	close(start)
	require.NoError(t, s.Disable(ctx, c.Username, c.Password, c.Hostname))
	var accepted int
	for range updateCount {
		if err := <-updates; err == nil {
			accepted++
		} else {
			assert.ErrorIs(t, err, ErrForbidden)
		}
	}
	var persisted int
	require.NoError(t, s.db.QueryRow(`SELECT challenge_count FROM registrations WHERE id=?`, c.ID).Scan(&persisted))
	assert.Equal(t, accepted, persisted)
	assert.Empty(t, s.challenges.Lookup(c.Hostname))
	assert.ErrorIs(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeB), ErrForbidden)
}

func TestDisabledRegistrationExcludedAfterReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core.db")
	s, err := Open(path)
	require.NoError(t, err)
	c, err := s.Register(context.Background(), netip.MustParseAddr("10.0.0.8"))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE registrations SET status='disabled',disabled_at=123 WHERE id=?`, c.ID)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	s, err = Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	_, ok := s.Lookup(c.Hostname)
	assert.False(t, ok)
	assert.ErrorIs(t, updateChallenge(s, c.Username, c.Password, c.Hostname, challengeA), ErrForbidden)
}

func TestAPIKeyDigestDomainSeparator(t *testing.T) {
	digest := digestKey("test-secret")
	assert.Equal(t, "99212d29cdbf45962d48b8fa9fd96c930f3e785d61863dc0c180e1365b81c87a", fmt.Sprintf("%x", digest))
}

func mustLookup(t *testing.T, s *Store, hostname string) Registration {
	t.Helper()
	r, ok := s.Lookup(hostname)
	require.True(t, ok)
	return r
}

func updateChallenge(s *Store, username, key, subdomain, value string) error {
	_, err := s.UpdateChallenge(context.Background(), username, key, subdomain, value)
	return err
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("random failed") }
