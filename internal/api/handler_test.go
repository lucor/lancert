package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lucor.dev/lancert/internal/metrics"
	"go.lucor.dev/lancert/internal/registration"
)

const testChallenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type testAPI struct {
	handler  http.Handler
	store    *registration.Store
	recorder *testMetricsRecorder
}

type testMetricsRecorder struct {
	challengeUpdates []string
	clientFamilies   []metrics.ClientFamily
	userAgents       []string
}

func (*testMetricsRecorder) RecordDNSQuery(string) {}

func (r *testMetricsRecorder) RecordChallengeUpdate(registrationID string, clientFamily metrics.ClientFamily, userAgent string) {
	r.challengeUpdates = append(r.challengeUpdates, registrationID)
	r.clientFamilies = append(r.clientFamilies, clientFamily)
	r.userAgents = append(r.userAgents, userAgent)
}

func (*testMetricsRecorder) RecordResponse(bool, time.Duration) {}

func newTestAPI(t *testing.T) testAPI {
	t.Helper()
	store, err := registration.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	snapshot := func() metrics.Snapshot {
		return metrics.Snapshot{
			Queries24H:                 42,
			RegisteredQueries30D:       42,
			RegisteredQueriesTotal:     84,
			ClientFamilies:             []metrics.ClientFamilyActivity{{ClientFamily: "lancert-cli", AcceptedUpdates: 10}},
			DailyLookups:               []metrics.DailyLookup{{Date: "2026-07-30", Queries: 42}},
			ACMEActiveRegistrations30D: 3,
			ResponseP95:                1500 * time.Microsecond,
			FreshAt:                    time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC),
		}
	}
	recorder := &testMetricsRecorder{}
	h := NewWithBuildInfo(store, "lancert.dev.", snapshot, recorder, BuildInfo{Version: "v2", CommitHash: "abcdef"})
	return testAPI{handler: Chain(h, Recover, SecurityHeaders), store: store, recorder: recorder}
}

func perform(handler http.Handler, method, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func register(t *testing.T, api testAPI) registrationResponse {
	t.Helper()
	response := perform(api.handler, http.MethodPost, "/register/192.168.1.50", nil, nil)
	require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	var registered registrationResponse
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &registered))
	return registered
}

func TestHomepagePublicSuffixFAQ(t *testing.T) {
	api := newTestAPI(t)
	response := perform(api.handler, http.MethodGet, "/", nil, nil)
	require.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), "Is lancert.dev on the Public Suffix List?")
	assert.Contains(t, response.Body.String(), `href="https://publicsuffix.org/"`)
	assert.Contains(t, response.Body.String(), "helping isolate cookies between different Lancert hostnames")
}

// TestHomepageRegistrationAndContactFAQ verifies the FAQ guidance for disabling registrations and contacting the project.
func TestHomepageRegistrationAndContactFAQ(t *testing.T) {
	api := newTestAPI(t)
	response := perform(api.handler, http.MethodGet, "/", nil, nil)
	require.Equal(t, http.StatusOK, response.Code)

	body := response.Body.String()
	assert.Contains(t, body, `<summary>How do I disable my registration?</summary>
      <p>You can disable your registration with the <a href="/docs/cli#disable">Lancert CLI</a> or the <a href="/docs/api">API</a>. Use your existing registration credentials.</p>`)
	assert.Contains(t, body, `<summary>Where can I ask a question or report a problem?</summary>
      <p>Use the <a href="https://github.com/lucor/lancert">Lancert project on GitHub</a>. We’ll do our best to respond.</p>`)
	assert.Contains(t, body, `<summary>How can I report abuse?</summary>
      <p>At <a href="mailto:abuse@lancert.dev">abuse@lancert.dev</a>, we only handle abuse reports. Include the affected hostname and any relevant details. For other requests, see the answer above.</p>`)
}

func TestHomepageSupportSectionsAndLinks(t *testing.T) {
	api := newTestAPI(t)
	response := perform(api.handler, http.MethodGet, "/", nil, nil)
	require.Equal(t, http.StatusOK, response.Code)

	body := response.Body.String()
	usingIndex := strings.Index(body, `<h2 id="community-title">Using Lancert?</h2>`)
	supportIndex := strings.Index(body, `<h2 id="support-lancert-title">Support Lancert</h2>`)
	letsEncryptIndex := strings.Index(body, `<h2 id="support-title">Support Let’s Encrypt</h2>`)
	require.NotEqual(t, -1, usingIndex)
	require.NotEqual(t, -1, supportIndex)
	require.NotEqual(t, -1, letsEncryptIndex)
	assert.Less(t, usingIndex, supportIndex)
	assert.Less(t, supportIndex, letsEncryptIndex)

	assert.Contains(t, body, `Lancert is a free and independent open source project.`)
	assert.Contains(t, body, `If you find Lancert useful, you can support its development, maintenance, and infrastructure through <a href="https://github.com/sponsors/lucor">GitHub Sponsors</a> or <a href="https://liberapay.com/lucor">Liberapay</a>.`)
	assert.NotContains(t, body, `support-links`)
	assert.NotContains(t, body, `https://lucor.dev/projects/#funding`)
}

func TestRegisterContract(t *testing.T) {
	api := newTestAPI(t)
	response := perform(api.handler, http.MethodPost, "/register/192.168.1.50", nil, map[string]string{"Accept-Encoding": "gzip"})
	require.Equal(t, http.StatusCreated, response.Code)
	assert.Equal(t, "application/json", response.Header().Get("Content-Type"))
	assert.Equal(t, CompatibilityVersion, response.Header().Get(compatibilityHeader))
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	assert.Empty(t, response.Header().Get("Content-Encoding"))

	var registered registrationResponse
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &registered))
	assert.Regexp(t, `^[a-z]+-[a-z]+(?:-[a-z2-7]{2})?\.lancert\.dev$`, registered.Hostname)
	assert.Regexp(t, `^[a-z]+-[a-z]+(?:-[a-z2-7]{2})?$`, registered.Subdomain)
	assert.Equal(t, "_acme-challenge."+registered.Subdomain+".lancert.dev", registered.FullDomain)
	assert.NotEmpty(t, registered.Username)
	assert.Len(t, registered.Password, 40)
	_, ok := api.store.Lookup(registered.Subdomain)
	assert.True(t, ok)
}

func TestRegisterRejectsUnsupportedRoutesAddressesAndBodies(t *testing.T) {
	api := newTestAPI(t)
	tests := []struct {
		method string
		path   string
		body   []byte
		status int
	}{
		{http.MethodPost, "/register", nil, http.StatusNotFound},
		{http.MethodPost, "/register/192.168.1.50/extra", nil, http.StatusNotFound},
		{http.MethodGet, "/register/192.168.1.50", nil, http.StatusMethodNotAllowed},
		{http.MethodPost, "/register/8.8.8.8", nil, http.StatusBadRequest},
		{http.MethodPost, "/register/127.0.0.1", nil, http.StatusBadRequest},
		{http.MethodPost, "/register/fc00::1", nil, http.StatusBadRequest},
		{http.MethodPost, "/register/fd12:3456:789a:1::25", nil, http.StatusCreated},
		{http.MethodPost, "/register/fd12%3A3456%3A789a%3A1%3A%3A25", nil, http.StatusCreated},
		{http.MethodPost, "/register/192.168.1.50", []byte("x"), http.StatusBadRequest},
	}
	for _, test := range tests {
		response := perform(api.handler, test.method, test.path, test.body, nil)
		assert.Equal(t, test.status, response.Code, "%s %s", test.method, test.path)
	}
}

func TestAcmeDNSUpdateContract(t *testing.T) {
	api := newTestAPI(t)
	registered := register(t, api)
	body, err := json.Marshal(updateRequest{Subdomain: registered.Subdomain, TXT: testChallenge})
	require.NoError(t, err)
	response := perform(api.handler, http.MethodPost, "/update", body, map[string]string{
		"Content-Type": "application/json",
		"X-Api-User":   registered.Username,
		"X-Api-Key":    registered.Password,
		"User-Agent":   "acme.sh/3.0.7 (https://github.com/acmesh-official/acme.sh)",
	})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.JSONEq(t, `{"txt":"`+testChallenge+`"}`, response.Body.String())
	state, ok := api.store.Lookup(registered.Subdomain)
	require.True(t, ok)
	assert.Equal(t, testChallenge, state.Challenges[0])
	assert.Equal(t, []string{state.ID}, api.recorder.challengeUpdates)
	assert.Equal(t, []metrics.ClientFamily{metrics.ClientFamilyACMESh}, api.recorder.clientFamilies)
	assert.Equal(t, []string{"acme.sh/3.0.7 (https://github.com/acmesh-official/acme.sh)"}, api.recorder.userAgents)
}

func TestUpdateAuthorizationAndValidationResponses(t *testing.T) {
	api := newTestAPI(t)
	registered := register(t, api)
	validBody := `{"subdomain":"` + registered.Subdomain + `","txt":"` + testChallenge + `"}`
	tests := []struct {
		name    string
		body    string
		user    string
		key     string
		status  int
		errorID string
	}{
		{"missing headers", validBody, "", "", http.StatusUnauthorized, "forbidden"},
		{"unknown user", validBody, "unknown", registered.Password, http.StatusUnauthorized, "forbidden"},
		{"bad key", validBody, registered.Username, "bad", http.StatusUnauthorized, "forbidden"},
		{"other subdomain", `{"subdomain":"other","txt":"` + testChallenge + `"}`, registered.Username, registered.Password, http.StatusUnauthorized, "forbidden"},
		{"authenticated bad txt", `{"subdomain":"` + registered.Subdomain + `","txt":"bad"}`, registered.Username, registered.Password, http.StatusBadRequest, "bad_txt"},
		{"bad auth hides bad txt", `{"subdomain":"` + registered.Subdomain + `","txt":"bad"}`, registered.Username, "bad", http.StatusUnauthorized, "forbidden"},
		{"unknown field", `{"subdomain":"` + registered.Subdomain + `","txt":"` + testChallenge + `","other":true}`, registered.Username, registered.Password, http.StatusBadRequest, "bad_request"},
		{"trailing JSON", validBody + `{}`, registered.Username, registered.Password, http.StatusBadRequest, "bad_request"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := perform(api.handler, http.MethodPost, "/update", []byte(test.body), map[string]string{
				"X-Api-User": test.user,
				"X-Api-Key":  test.key,
			})
			assert.Equal(t, test.status, response.Code)
			assert.JSONEq(t, `{"error":"`+test.errorID+`"}`, response.Body.String())
		})
	}
	assert.Empty(t, api.recorder.challengeUpdates)
	assert.Empty(t, api.recorder.clientFamilies)
	assert.Empty(t, api.recorder.userAgents)
}

func TestHealthAndStatus(t *testing.T) {
	api := newTestAPI(t)
	health := perform(api.handler, http.MethodGet, "/health", nil, nil)
	assert.Equal(t, http.StatusOK, health.Code)
	assert.JSONEq(t, `{"status":"ok"}`, health.Body.String())

	status := perform(api.handler, http.MethodGet, "/status", nil, nil)
	assert.Equal(t, http.StatusOK, status.Code)
	assert.JSONEq(t, `{
		"status":"operational",
		"version":"v2",
		"commit":"abcdef",
		"api_version":"2",
		"metrics":{
			"available":true,
			"queries_24h":42,
			"acme_active_registrations_30d":3,
			"response_p95_ms":1.5,
			"certificate_bootstrap_complete":false,
			"lets_encrypt_certificates_7d":0,
			"lets_encrypt_reissued_7d":0,
			"lets_encrypt_adopted_hostnames":0,
			"updated_at":"2026-07-30T12:00:00Z",
			"certificates_observed_30d":0,
			"certificates_observed_total":0,
			"certificate_monitor_degraded":false
		}
	}`, status.Body.String())
}

func TestSecurityTxt(t *testing.T) {
	api := newTestAPI(t)
	response := perform(api.handler, http.MethodGet, "/.well-known/security.txt", nil, nil)

	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, "text/plain; charset=utf-8", response.Header().Get("Content-Type"))
	assert.Equal(t, "Contact: mailto:security@lucor.dev\n"+
		"Expires: 2027-12-01T00:00:00Z\n"+
		"Preferred-Languages: en, it\n"+
		"Canonical: https://lancert.dev/.well-known/security.txt\n"+
		"Policy: https://lucor.dev/projects/#security\n", response.Body.String())
}

// TestPublicPages verifies that the public documentation and website routes render.
func TestPublicPages(t *testing.T) {
	api := newTestAPI(t)
	tests := []struct {
		path     string
		contains []string
		headers  map[string]string
	}{
		{"/assets/lancert-logo.svg", []string{"<svg"}, nil},
		{"/", []string{"Local HTTPS for private IP addresses", "lancert </span><span class=\"t-url\">192.168.1.50", "Prefer your own ACME client", "Why use lancert for local HTTPS", "How local HTTPS works", "Example: Caddy", "Let’s Encrypt", "rate limits", "lancert renew", "What do I trust Lancert with?"}, nil},
		{"/docs", []string{"Documentation", "Lancert CLI", "Use your own ACME client", "CLI", "Let’s Encrypt", "Renewal", "Certbot", "Lego", "acme.sh", "/docs/api"}, nil},
		{"/privacy", []string{"<h1>Privacy</h1>", `main { max-width:1040px`, "No cookies.", "We use Umami", "User-Agent", "a hash of your API key", "are public DNS records", "15 minutes", "are not deleted automatically", "cdn.jsdelivr.net"}, nil},
		{"/terms", []string{"<h1>Terms of Service</h1>", `main { max-width:1040px`, "without a service-level agreement", "Acceptable use", "Credentials and public DNS", "does not revoke certificates", "mailto:abuse@lancert.dev", "Nothing in these terms excludes", `aria-current="page">Terms`}, nil},
		{
			path: "/docs/cli",
			contains: []string{
				"CLI Quickstart",
				"Install the CLI",
				"brew install lucor/tap/lancert",
				"go install go.lucor.dev/lancert-cli/cmd/lancert@latest",
				`aria-label="Target address"`,
				`aria-controls="target-discovery"`,
				`aria-selected="true">Discover`,
				"Detected private IP addresses:",
				"172.17.15.11 (utun4)",
				"192.168.0.9  (en0)",
				"Choose the address where your application is reachable, then run:",
				"lancert &lt;address&gt;",
				"lancert 192.168.1.50",
				"lancert fd12:3456:789a:1::25",
				"Let’s Encrypt",
				"rate limits",
				"lancert renew",
				"Disable a registration",
				"existing locally managed registration",
				"shows the registered hostname and asks for confirmation",
				"lancert disable 192.168.1.50",
				"lancert disable fd12:3456:789a:1::25",
				"<code>--yes</code> to skip confirmation",
				"lancert disable --yes 192.168.1.50",
				"Disabling a registration is permanent.",
				"withdraws the registration’s DNS records and prevents further DNS-01 updates",
				"until their TTL expires",
				"After the server confirms the change and local cleanup succeeds",
				"<code>lancert list</code> no longer shows the registration and <code>lancert renew</code> skips it",
				"Existing certificates, private keys, backups, and ACME account state stay on your machine",
				"Disabling does not revoke issued certificates",
				"Before disabling, save any certificate authority information you need to revoke certificates outside Lancert",
				"<code>lancert &lt;private-ip&gt;</code> again creates a new registration with a new hostname",
				"Prefer another ACME client",
			},
		},
		{"/docs/acme-clients", []string{"Use your own ACME client", "Register the target IP", "one-time-secret", "Certbot", "Lego", "acme.sh", "Caddy", "Nginx", "Traefik", "Renew the certificate"}, nil},
		{"/docs/api", []string{"api-reference", `data-url="/openapi.yaml"`, "Lancert v2", "POST /disable", "until their TTL expires", "does not revoke certificates"}, nil},
		{"/status", []string{"lancert status", "Overview", "Adoption", "Registered hostnames", "DNS-01 active", "New hostnames", "With a Let's Encrypt certificate", "Network insights", "IPv4", "IPv6 ULA", "IPv4 /24", "IPv6 /64", "ACME client activity", "Certificate activity", "lancert-cli", "42"}, map[string]string{"Accept": "text/html"}},
		{"/openapi.yaml", []string{"openapi: 3.1.0", "/register/{ip}", "/update", "/disable:", "const: disabled"}, nil},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			response := perform(api.handler, http.MethodGet, test.path, nil, test.headers)
			assert.Equal(t, http.StatusOK, response.Code)
			if strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
				assert.Contains(t, response.Body.String(), `href="/privacy"`)
				assert.Contains(t, response.Body.String(), `href="/terms"`)
				assert.Empty(t, response.Header().Values("Set-Cookie"))
			}
			for _, expected := range test.contains {
				assert.Contains(t, response.Body.String(), expected)
			}
			for _, obsolete := range []string{"lancert-registration.json", "clients/", "download PEM", "certificate downloads", "Certificate availability", "confirms ARI renewal", "Suspended"} {
				assert.NotContains(t, response.Body.String(), obsolete)
			}
		})
	}
	assert.Equal(t, http.StatusNotFound, perform(api.handler, http.MethodGet, "/docs/web-servers", nil, nil).Code)
}

func TestStatusShowsStatisticsSince(t *testing.T) {
	api := newTestAPI(t)
	register(t, api)

	response := perform(api.handler, http.MethodGet, "/status", nil, map[string]string{"Accept": "text/html"})
	require.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), "Usage statistics since")
}

// TestStatusRegistrationBreakdown verifies that the overview shows current
// registration counts alongside the all-time total.
func TestStatusRegistrationBreakdown(t *testing.T) {
	api := newTestAPI(t)
	headers := map[string]string{"Accept": "text/html"}

	empty := perform(api.handler, http.MethodGet, "/status", nil, headers)
	require.Equal(t, http.StatusOK, empty.Code)
	assert.Contains(t, empty.Body.String(), `>Registered hostnames</div><div class="value">0</div><p class="context">0 enabled · 0 disabled</p>`)

	first := register(t, api)
	register(t, api)

	enabled := perform(api.handler, http.MethodGet, "/status", nil, headers)
	require.Equal(t, http.StatusOK, enabled.Code)
	assert.Contains(t, enabled.Body.String(), `>Registered hostnames</div><div class="value">2</div><p class="context">2 enabled · 0 disabled</p>`)

	disabled := perform(api.handler, http.MethodPost, "/disable", []byte(`{"subdomain":"`+first.Subdomain+`"}`), map[string]string{
		"X-Api-User": first.Username,
		"X-Api-Key":  first.Password,
	})
	require.Equal(t, http.StatusOK, disabled.Code, disabled.Body.String())

	mixed := perform(api.handler, http.MethodGet, "/status", nil, headers)
	require.Equal(t, http.StatusOK, mixed.Code)
	assert.Contains(t, mixed.Body.String(), `>Registered hostnames</div><div class="value">2</div><p class="context">1 enabled · 1 disabled</p>`)
	assert.Equal(t, 4, strings.Count(mixed.Body.String(), `<article class="card">`))
	assert.Regexp(t, `aria-label="Cumulative registered hostnames from [12] to 2"`, mixed.Body.String())
}

func TestStatusDNSActivityShowsDailyQueries(t *testing.T) {
	api := newTestAPI(t)
	response := perform(api.handler, http.MethodGet, "/status", nil, map[string]string{"Accept": "text/html"})

	require.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), "The latest day may be partial.")
	assert.Contains(t, response.Body.String(), `aria-label="Jul 30: 42 DNS queries"`)
	assert.NotContains(t, response.Body.String(), `class="chart-total"`)
}

func TestStatusGrowthRangeSelection(t *testing.T) {
	api := newTestAPI(t)
	headers := map[string]string{"Accept": "text/html"}
	empty := perform(api.handler, http.MethodGet, "/status", nil, headers)
	require.Equal(t, http.StatusOK, empty.Code)
	assert.Contains(t, empty.Body.String(), "No registration history is available yet.")
	register(t, api)

	for _, window := range []string{"all", "30", "90"} {
		t.Run(window, func(t *testing.T) {
			path := "/status"
			if window != "all" {
				path += "?growth=" + window
			}
			response := perform(api.handler, http.MethodGet, path, nil, headers)
			require.Equal(t, http.StatusOK, response.Code)
			body := response.Body.String()
			assert.NotContains(t, body, `href="?growth=`)
			assert.Contains(t, body, `aria-label="Cumulative registered hostnames from 1 to 1"`)
			assert.Contains(t, body, `class="growth-plot" viewBox="0 10 600 140" preserveAspectRatio="none"`)
			assert.NotContains(t, body, "growth-axis")
			assert.NotContains(t, body, "Show data")
			assert.Less(t, strings.Index(body, "<h3>New hostnames</h3>"), strings.Index(body, `<h3 id="growth">Hostnames over time</h3>`))
			assert.NotContains(t, body, `<h3 id="growth">Hostnames over time</h3><p>`)
		})
	}
}

func TestStatusPageSeparatesMetricAvailabilityFromServiceHealth(t *testing.T) {
	api := newTestAPI(t)
	handler := New(api.store, "lancert.dev.", func() metrics.Snapshot {
		return metrics.Snapshot{
			Unavailable: true,
			Degraded:    true,
		}
	}, nil)
	response := perform(handler, http.MethodGet, "/status", nil, map[string]string{"Accept": "text/html"})
	require.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), "Service operational")
	assert.Contains(t, response.Body.String(), "Some aggregate usage data is currently unavailable.")
	assert.NotContains(t, response.Body.String(), "<h2>DNS activity</h2>")
}

func TestSiteNavigationAndFooter(t *testing.T) {
	api := newTestAPI(t)
	for _, path := range []string{"/", "/docs", "/docs/cli", "/docs/acme-clients", "/docs/api", "/status", "/privacy", "/terms"} {
		t.Run(path, func(t *testing.T) {
			response := perform(api.handler, http.MethodGet, path, nil, map[string]string{"Accept": "text/html"})
			require.Equal(t, http.StatusOK, response.Code)
			body := response.Body.String()
			_, afterNav, found := strings.Cut(body, `<nav class="site-nav" aria-label="Main navigation">`)
			require.True(t, found, "main navigation is missing")
			mainNav, _, found := strings.Cut(afterNav, "</nav>")
			require.True(t, found)
			assert.Equal(t, 4, strings.Count(mainNav, "<a "), "logo and three primary links")
			for _, target := range []string{"/", "/docs", "/status", "https://github.com/lucor/lancert"} {
				assert.Contains(t, mainNav, `href="`+target+`"`)
			}
			assert.NotContains(t, mainNav, "/privacy")
			assert.NotContains(t, mainNav, "/terms")
			assert.Contains(t, mainNav, `class="github-star"`)
			assert.Contains(t, mainNav, "Star on GitHub")
			assert.Contains(t, mainNav, `aria-hidden="true"`)
			assert.Contains(t, mainNav, `target="_blank" rel="noopener noreferrer"`)
			assert.Contains(t, mainNav, `aria-label="Star lancert on GitHub (opens in a new tab)"`)
			assert.Equal(t, 1, strings.Count(body, "Star on GitHub"))

			_, afterFooter, found := strings.Cut(body, `<footer class="site-footer">`)
			require.True(t, found, "site footer is missing")
			footer, _, found := strings.Cut(afterFooter, "</footer>")
			require.True(t, found)
			assert.Equal(t, 1, strings.Count(body, "<footer"))
			assert.Contains(t, footer, `A project by <a href="https://lucor.dev">Luca Corbo</a>`)
			assert.Contains(t, footer, `aria-label="Footer navigation"`)
			assert.Equal(t, 3, strings.Count(footer, "<a "), "author and two legal links")
			assert.NotContains(t, footer, "Open source")
			assert.NotContains(t, footer, `href="https://github.com/lucor/lancert"`)
			assert.NotContains(t, footer, `href="/status"`)
			assert.Contains(t, footer, `href="/privacy"`)
			assert.Contains(t, footer, `href="/terms"`)
			assert.NotContains(t, footer, "MIT-licensed")
			assert.NotContains(t, footer, "without warranty")

			docs := path == "/docs" || strings.HasPrefix(path, "/docs/")
			_, afterDocs, found := strings.Cut(body, `<nav class="docs-nav" aria-label="Documentation navigation">`)
			require.Equal(t, docs, found)
			if docs {
				docsNav, _, found := strings.Cut(afterDocs, "</nav>")
				require.True(t, found)
				assert.Equal(t, 4, strings.Count(docsNav, "<a "))
				assert.Equal(t, 1, strings.Count(docsNav, `aria-current="page"`))
				assert.Contains(t, docsNav, `href="`+path+`" aria-current="page"`)
				assert.Contains(t, mainNav, `href="/docs" class="is-active"`)
			} else if path == "/privacy" || path == "/terms" {
				assert.Contains(t, footer, `href="`+path+`" aria-current="page"`)
			} else {
				assert.Contains(t, mainNav, `aria-current="page"`)
			}
		})
	}
}

func TestAnalyticsOnlyOnCanonicalHost(t *testing.T) {
	api := newTestAPI(t)
	paths := []string{"/", "/privacy", "/terms", "/docs", "/docs/cli", "/docs/acme-clients", "/docs/api", "/status"}
	hosts := map[string]bool{
		"lancert.dev":         true,
		"lancert.dev:443":     true,
		"lancert.dev.":        true,
		"preview.lancert.dev": false,
		"localhost:8443":      false,
	}

	for host, expected := range hosts {
		for _, path := range paths {
			t.Run(host+path, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				request.Host = host
				if path == "/status" {
					request.Header.Set("Accept", "text/html")
				}
				response := httptest.NewRecorder()
				api.handler.ServeHTTP(response, request)

				tracked := strings.Contains(response.Body.String(), "analytics.lucor.dev/script.js")
				assert.Equal(t, expected, tracked)
				assert.Contains(t, response.Header().Values("Vary"), "Host")
			})
		}
	}
}

func TestUsageCharts(t *testing.T) {
	now := time.Date(2026, time.August, 24, 12, 0, 0, 0, time.UTC)
	registrations, dns := usageCharts(
		[]registration.DailyUsage{{Date: "2026-08-23", Hostnames: 2, PrivateIPs: 1}},
		[]metrics.DailyLookup{{Date: "2026-08-24", Queries: 50}},
		now,
	)
	require.Len(t, registrations, 30)
	require.Len(t, dns, 30)
	assert.Equal(t, usageChartPoint{Date: "2026-08-23", Label: "Aug 23", Hostnames: 2, PrivateIPs: 1, Height: 100}, registrations[28])
	assert.Equal(t, usageChartPoint{Date: "2026-08-24", Label: "Aug 24", Queries: 50, Height: 100}, dns[29])
}

func TestAdoptionSummary(t *testing.T) {
	usage := registration.Usage{
		Hostnames: 10, ACMEActiveHostnames: 7,
		Daily: []registration.DailyUsage{
			{Date: "2026-08-22", Hostnames: 2},
			{Date: "2026-09-14", Hostnames: 3},
			{Date: "2026-09-20", Hostnames: 4},
			{Date: "2026-09-21", Hostnames: 100},
		},
	}
	rate, new7, new30 := adoptionSummary(usage, time.Date(2026, 9, 20, 12, 0, 0, 0, time.UTC))
	assert.Equal(t, "70.0%", rate)
	assert.Equal(t, uint64(7), new7)
	assert.Equal(t, uint64(9), new30)
}

func TestUsageTablesAddRegisteredDNSQueries(t *testing.T) {
	usage := registration.Usage{
		Hostnames: 3,
		RegistrationTargets: map[string]string{
			"one":   "192.168.1.10",
			"two":   "192.168.1.10",
			"three": "10.42.0.1",
		},
		Prefixes: []registration.NetworkUsage{
			{Network: "192.168.1.0/24", Hostnames: 2, PrivateIPs: 1},
			{Network: "10.42.0.0/24", Hostnames: 1, PrivateIPs: 1},
		},
		IPs: []registration.PrivateIPUsage{
			{IP: "192.168.1.10", Hostnames: 2, ACMEActiveHostnames: 1},
			{IP: "10.42.0.1", Hostnames: 1, ACMEActiveHostnames: 1},
		},
	}
	lookups := []metrics.RegistrationLookup{
		{RegistrationID: "one", Queries: 20},
		{RegistrationID: "two", Queries: 5},
		{RegistrationID: "three", Queries: 50},
		{RegistrationID: "removed", Queries: 100},
	}

	ipv4, _ := usageTables(usage, lookups, 10)
	assert.Equal(t, []networkUsageView{
		{NetworkUsage: usage.Prefixes[0], DNSQueries30D: 25, Width: 67},
		{NetworkUsage: usage.Prefixes[1], DNSQueries30D: 50, Width: 34},
	}, ipv4.TopPrefixes)
	assert.Equal(t, []privateIPUsageView{
		{PrivateIPUsage: usage.IPs[0], DNSQueries30D: 25},
		{PrivateIPUsage: usage.IPs[1], DNSQueries30D: 50},
	}, ipv4.TopIPs)
	assert.Equal(t, []networkUsageView{ipv4.TopPrefixes[1], ipv4.TopPrefixes[0]}, ipv4.DNSPrefixes)
	assert.Equal(t, []privateIPUsageView{ipv4.TopIPs[1], ipv4.TopIPs[0]}, ipv4.DNSIPs)
}

func TestUsageTablesKeepIPv6QueriesSeparate(t *testing.T) {
	usage := registration.Usage{
		Hostnames: 1,
		RegistrationTargets: map[string]string{
			"ula": "fd12:3456:789a:1::25",
		},
		IPv6Prefixes: []registration.NetworkUsage{
			{Network: "fd12:3456:789a:1::/64", Hostnames: 1, PrivateIPs: 1},
		},
		IPv6IPs: []registration.PrivateIPUsage{
			{IP: "fd12:3456:789a:1::25", Hostnames: 1},
		},
	}
	lookups := []metrics.RegistrationLookup{{RegistrationID: "ula", Queries: 9}}

	ipv4, ipv6 := usageTables(usage, lookups, 10)
	assert.Empty(t, ipv4.TopPrefixes)
	assert.Empty(t, ipv4.TopIPs)
	assert.Equal(t, uint64(9), ipv6.TopPrefixes[0].DNSQueries30D)
	assert.Equal(t, uint64(9), ipv6.TopIPs[0].DNSQueries30D)
	assert.Equal(t, uint64(9), ipv6.DNSPrefixes[0].DNSQueries30D)
	assert.Equal(t, uint64(9), ipv6.DNSIPs[0].DNSQueries30D)
}

func TestReadinessLifecycleIsStickyDuringShutdown(t *testing.T) {
	api := newTestAPI(t)
	handler := New(api.store, "lancert.dev.", nil, nil)

	handler.PrepareStartup()
	assert.Equal(t, http.StatusServiceUnavailable, perform(handler, http.MethodGet, "/health", nil, nil).Code)
	handler.MarkReady()
	assert.Equal(t, http.StatusOK, perform(handler, http.MethodGet, "/health", nil, nil).Code)
	handler.BeginShutdown()
	handler.MarkReady()
	assert.Equal(t, http.StatusServiceUnavailable, perform(handler, http.MethodGet, "/health", nil, nil).Code)
}

func TestStorageFailureDegradesHealth(t *testing.T) {
	api := newTestAPI(t)
	require.NoError(t, api.store.Close())
	response := perform(api.handler, http.MethodPost, "/register/10.0.0.1", nil, nil)
	assert.Equal(t, http.StatusInternalServerError, response.Code)
	assert.JSONEq(t, `{"error":"db_error"}`, response.Body.String())
	health := perform(api.handler, http.MethodGet, "/health", nil, nil)
	assert.Equal(t, http.StatusServiceUnavailable, health.Code)
	assert.JSONEq(t, `{"status":"degraded"}`, health.Body.String())
}

func TestUpdateBodyLimit(t *testing.T) {
	api := newTestAPI(t)
	registered := register(t, api)
	response := perform(api.handler, http.MethodPost, "/update", []byte(strings.Repeat("x", maxRequestBody+1)), map[string]string{
		"X-Api-User": registered.Username,
		"X-Api-Key":  registered.Password,
	})
	assert.Equal(t, http.StatusBadRequest, response.Code)
}
