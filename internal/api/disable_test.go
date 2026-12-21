package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lucor.dev/lancert/internal/dnssrv"
)

// disableDNSRecorder captures DNS attribution without relying on asynchronous
// metrics persistence.
type disableDNSRecorder struct {
	queries chan string
}

// RecordDNSQuery delivers the registration ID even for unattributed queries.
func (r disableDNSRecorder) RecordDNSQuery(id string) { r.queries <- id }

// RecordResponse discards response metrics outside the scope of the test.
func (disableDNSRecorder) RecordResponse(bool, time.Duration) {}

// TestDisableWithdrawsLiveDNS verifies that the HTTP endpoint withdraws
// registration answers from the running authoritative DNS service.
func TestDisableWithdrawsLiveDNS(t *testing.T) {
	api := newTestAPI(t)
	limits := NewLimits(t.Context())
	realIP := NewRealIP(netip.Prefix{})
	ipHasher := NewIPHasher("test-salt")
	api.handler = Chain(api.handler, realIP.Middleware, ipHasher.Middleware, limits.Middleware)
	registered := register(t, api)
	registration, active := api.store.Lookup(registered.Subdomain)
	require.True(t, active)
	headers := map[string]string{
		"Content-Type": "application/json",
		"X-Api-User":   registered.Username,
		"X-Api-Key":    registered.Password,
	}
	update := []byte(`{"subdomain":"` + registered.Subdomain + `","txt":"` + testChallenge + `"}`)
	require.Equal(t, http.StatusOK, perform(api.handler, http.MethodPost, "/update", update, headers).Code)

	const zone = "lancert.dev."
	const staticName = "verify.lancert.dev."
	recorder := disableDNSRecorder{queries: make(chan string, 8)}
	server := dnssrv.New(dnssrv.Config{
		Zone:     zone,
		SOAMname: "ns1.lancert.dev.",
		SOARname: "hostmaster.lancert.dev.",
		StaticTXT: map[string]dnssrv.StaticTXTRecord{
			staticName: {
				Values: []string{"verification"},
				TTL:    600,
			},
		},
		Recorder: recorder,
	}, api.store)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe("127.0.0.1:0", func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("DNS startup failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("DNS startup timed out")
	}
	t.Cleanup(func() {
		require.NoError(t, server.Shutdown())
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("DNS shutdown timed out")
		}
	})

	// query checks the wire reply and its associated registration attribution.
	query := func(name string, qtype uint16, wantID string) *dns.Msg {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		request := new(dns.Msg)
		dnsutil.SetQuestion(request, name, qtype)
		response, _, err := new(dns.Client).Exchange(ctx, request, "udp", server.PacketConnAddr().String())
		require.NoError(t, err)
		assert.True(t, response.Authoritative)
		select {
		case id := <-recorder.queries:
			assert.Equal(t, wantID, id, name)
		case <-ctx.Done():
			t.Fatal("DNS attribution timed out")
		}
		return response
	}
	names := []string{registered.Hostname + ".", "app." + registered.Hostname + ".", registered.FullDomain + "."}
	types := []uint16{dns.TypeA, dns.TypeA, dns.TypeTXT}
	for i, name := range names {
		response := query(name, types[i], registration.ID)
		assert.Equal(t, uint16(dns.RcodeSuccess), response.Rcode, name)
		require.Len(t, response.Answer, 1, name)
	}
	staticBefore := query(staticName, dns.TypeTXT, "")
	require.Len(t, staticBefore.Answer, 1)

	body := []byte(`{"subdomain":"` + registered.Subdomain + `"}`)
	response := perform(api.handler, http.MethodPost, "/disable", body, headers)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.JSONEq(t, `{"status":"disabled"}`, response.Body.String())
	assert.Equal(t, "application/json", response.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.Equal(t, "nosniff", response.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", response.Header().Get("X-Frame-Options"))
	assert.Equal(t, "2", response.Header().Get(compatibilityHeader))
	for i, name := range names {
		response := query(name, types[i], "")
		assert.Equal(t, uint16(dns.RcodeNameError), response.Rcode, name)
		assert.Empty(t, response.Answer, name)
		require.Len(t, response.Ns, 1, name)
		soa, ok := response.Ns[0].(*dns.SOA)
		require.True(t, ok, name)
		assert.Equal(t, zone, soa.Hdr.Name)
	}
	staticAfter := query(staticName, dns.TypeTXT, "")
	assert.Equal(t, staticBefore.Rcode, staticAfter.Rcode)
	assert.Equal(t, staticBefore.Answer, staticAfter.Answer)
	response = perform(api.handler, http.MethodPost, "/disable", body, headers)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.JSONEq(t, `{"status":"disabled"}`, response.Body.String())
	response = perform(api.handler, http.MethodPost, "/update", update, headers)
	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.JSONEq(t, `{"error":"forbidden"}`, response.Body.String())
}

// TestDisableRequestValidation checks the public API errors for malformed
// requests and requests without matching credentials.
func TestDisableRequestValidation(t *testing.T) {
	api := newTestAPI(t)
	registered := register(t, api)
	body := `{"subdomain":"` + registered.Subdomain + `"}`
	for name, malformed := range map[string]string{
		"empty body":           "",
		"null body":            "null",
		"missing subdomain":    `{}`,
		"empty subdomain":      `{"subdomain":""}`,
		"wrong subdomain type": `{"subdomain":42}`,
		"unknown field":        `{"subdomain":"example","other":true}`,
		"invalid JSON":         `{"subdomain":`,
		"trailing JSON":        body + `{}`,
		"oversized body":       body + strings.Repeat(" ", maxRequestBody),
	} {
		t.Run(name, func(t *testing.T) {
			response := perform(api.handler, http.MethodPost, "/disable", []byte(malformed), map[string]string{
				"X-Api-User": registered.Username,
				"X-Api-Key":  registered.Password,
			})
			assert.Equal(t, http.StatusBadRequest, response.Code)
			assert.JSONEq(t, `{"error":"bad_request"}`, response.Body.String())
		})
	}
	for _, tt := range []struct {
		name string
		user string
		key  string
		body string
	}{
		{
			name: "missing username",
			key:  registered.Password,
			body: body,
		},
		{
			name: "missing key",
			user: registered.Username,
			body: body,
		},
		{
			name: "long username",
			user: strings.Repeat("x", 129),
			key:  registered.Password,
			body: body,
		},
		{
			name: "long key",
			user: registered.Username,
			key:  strings.Repeat("x", 129),
			body: body,
		},
		{
			name: "unknown username",
			user: "unknown",
			key:  registered.Password,
			body: body,
		},
		{
			name: "wrong key",
			user: registered.Username,
			key:  "wrong",
			body: body,
		},
		{
			name: "wrong subdomain",
			user: registered.Username,
			key:  registered.Password,
			body: `{"subdomain":"other"}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			response := perform(api.handler, http.MethodPost, "/disable", []byte(tt.body), map[string]string{
				"X-Api-User": tt.user,
				"X-Api-Key":  tt.key,
			})
			assert.Equal(t, http.StatusUnauthorized, response.Code)
			assert.JSONEq(t, `{"error":"forbidden"}`, response.Body.String())
		})
	}
	_, active := api.store.Lookup(registered.Subdomain)
	assert.True(t, active)
	assert.Equal(t, http.StatusOK, perform(api.handler, http.MethodGet, "/health", nil, nil).Code)
}

// TestDisableStorageFailureDegradesHealth verifies a database error changes
// readiness and returns the standard API error.
func TestDisableStorageFailureDegradesHealth(t *testing.T) {
	api := newTestAPI(t)
	registered := register(t, api)
	require.NoError(t, api.store.Close())
	response := perform(api.handler, http.MethodPost, "/disable", []byte(`{"subdomain":"`+registered.Subdomain+`"}`), map[string]string{
		"X-Api-User": registered.Username,
		"X-Api-Key":  registered.Password,
	})
	assert.Equal(t, http.StatusInternalServerError, response.Code)
	assert.JSONEq(t, `{"error":"db_error"}`, response.Body.String())
	assert.Equal(t, http.StatusServiceUnavailable, perform(api.handler, http.MethodGet, "/health", nil, nil).Code)
}
