package dnsconfig

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lucor.dev/lancert/internal/dnssrv"
)

// TestParseStaticCNAME checks how names and TTLs are read from the settings.
func TestParseStaticCNAME(t *testing.T) {
	records, err := ParseStaticCNAME(`{
		" Send ": {"target": " Example.Provider.NET "},
		"BOUNCE.LANCERT.DEV.": {"ttl": 0, "target": "_service-2.example.net."},
		"route.mail": {"ttl": 900, "target": "notlancert.dev."}
	}`, "LANCERT.DEV")
	require.NoError(t, err)
	assert.Equal(t, map[string]dnssrv.StaticCNAMERecord{
		"send.lancert.dev.": {
			TTL:    300,
			Target: "example.provider.net.",
		},
		"bounce.lancert.dev.": {Target: "_service-2.example.net."},
		"route.mail.lancert.dev.": {
			TTL:    900,
			Target: "notlancert.dev.",
		},
	}, records)
}

// TestParseStaticCNAMERejectsInvalidConfiguration checks that invalid JSON and
// invalid DNS names are rejected.
func TestParseStaticCNAMERejectsInvalidConfiguration(t *testing.T) {
	tests := map[string]string{
		"invalid JSON":              `{`,
		"empty object":              `{}`,
		"null object":               `null`,
		"non-object":                `[]`,
		"trailing JSON":             `{"send":{"target":"example.net"}} {}`,
		"unknown property":          `{"send":{"target":"example.net","extra":0}}`,
		"duplicate owner key":       `{"send":{"target":"example.net"},"send":{"target":"other.net"}}`,
		"duplicate normalized name": `{"send":{"target":"example.net"},"SEND.LANCERT.DEV.":{"target":"other.net"}}`,
		"duplicate target key":      `{"send":{"target":"example.net","target":"other.net"}}`,
		"array of targets":          `{"send":{"target":["example.net"]}}`,
		"no target":                 `{"send":{"ttl":100}}`,
		"null target":               `{"send":{"target":null}}`,
		"blank target":              `{"send":{"target":" "}}`,
		"negative TTL":              `{"send":{"ttl":-1,"target":"example.net"}}`,
		"oversized TTL":             `{"send":{"ttl":4294967296,"target":"example.net"}}`,
		"apex shorthand":            `{"@":{"target":"example.net"}}`,
		"absolute apex":             `{"lancert.dev.":{"target":"example.net"}}`,
		"outside owner":             `{"other.example.":{"target":"example.net"}}`,
		"wildcard owner":            `{"*.send":{"target":"example.net"}}`,
		"ACME owner":                `{"_ACME-CHALLENGE.send":{"target":"example.net"}}`,
		"malformed owner":           `{"send..mail":{"target":"example.net"}}`,
		"malformed target":          `{"send":{"target":"example..net"}}`,
		"space in target":           `{"send":{"target":"example net"}}`,
		"slash in target":           `{"send":{"target":"example.net/path"}}`,
		"long target label":         `{"send":{"target":"` + strings.Repeat("a", 64) + `.net"}}`,
		"IPv4 address":              `{"send":{"target":"192.0.2.1."}}`,
		"IPv6 address":              `{"send":{"target":"2001:db8::1"}}`,
		"wildcard target":           `{"send":{"target":"*.example.net."}}`,
		"root target":               `{"send":{"target":"."}}`,
		"zone target":               `{"send":{"target":"lancert.dev."}}`,
		"in-zone target":            `{"send":{"target":"OTHER.LANCERT.DEV"}}`,
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseStaticCNAME(raw, "lancert.dev.")
			require.ErrorContains(t, err, "LANCERT_STATIC_CNAME")
		})
	}
}

// TestParseStaticCNAMEUnset checks that an empty setting creates no aliases.
func TestParseStaticCNAMEUnset(t *testing.T) {
	records, err := ParseStaticCNAME("", "lancert.dev.")
	require.NoError(t, err)
	assert.Nil(t, records)
}

// TestStaticCNAMERegistrationLabels checks for DNS record conflicts and checks
// which labels the aliases reserve.
func TestStaticCNAMERegistrationLabels(t *testing.T) {
	cfg := dnssrv.Config{
		Zone:      "LANCERT.DEV.",
		NSRecords: []string{"NS1.LANCERT.DEV."},
		StaticTXT: map[string]dnssrv.StaticTXTRecord{"txt.lancert.dev.": {}},
		StaticMX:  map[string]dnssrv.StaticMXRecord{"mx.lancert.dev.": {}},
	}
	for name, conflict := range map[string]string{
		"ns1": "nameserver",
		"txt": "LANCERT_STATIC_TXT",
		"mx":  "LANCERT_STATIC_MX",
	} {
		t.Run(name, func(t *testing.T) {
			config := cfg
			var err error
			config.StaticCNAME, err = ParseStaticCNAME(`{"`+name+`":{"target":"example.net"}}`, cfg.Zone)
			require.NoError(t, err)
			_, err = StaticCNAMERegistrationLabels(config)
			require.ErrorContains(t, err, conflict)
		})
	}

	var err error
	cfg.StaticCNAME, err = ParseStaticCNAME(`{
		"send": {"target": "example.net"},
		"service.route.txt": {"target": "other.example.net"}
	}`, cfg.Zone)
	require.NoError(t, err)
	cfg.StaticMX, err = ParseStaticMX(`{
		"@": {"records": [{"exchange": "outside.example.net."}, {"exchange": "direct.lancert.dev."}]},
		"null-mail": {"records": [{"exchange": "."}]}
	}`, cfg.Zone)
	require.NoError(t, err)
	labels, err := StaticCNAMERegistrationLabels(cfg)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"send", "txt"}, labels)
}
