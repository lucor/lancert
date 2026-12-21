package dnsconfig

import (
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"codeberg.org/miekg/dns/dnsutil"

	"go.lucor.dev/lancert/internal/dnssrv"
)

// defaultStaticCNAMETTL is the TTL in seconds when the configuration omits it.
const defaultStaticCNAMETTL uint32 = 300

// staticCNAMETargetCharacters checks the allowed characters in a CNAME target.
var staticCNAMETargetCharacters = regexp.MustCompile(`^[a-z0-9_.-]+$`)

// staticCNAMEConfig holds the TTL and target for one alias in the JSON settings.
type staticCNAMEConfig struct {
	TTL    *uint32 `json:"ttl"`
	Target string  `json:"target"`
}

// ParseStaticCNAME reads LANCERT_STATIC_CNAME and converts names to lowercase
// DNS names that end in a dot.
func ParseStaticCNAME(raw, zone string) (map[string]dnssrv.StaticCNAMERecord, error) {
	if raw == "" {
		return nil, nil
	}

	// Repeated JSON keys could hide an earlier alias or target.
	var configured map[string]staticCNAMEConfig
	if err := json.Unmarshal([]byte(raw), &configured, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME JSON: %w", err)
	}
	if len(configured) == 0 {
		return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME: at least one record is required")
	}

	zone = strings.ToLower(dnsutil.Fqdn(zone))
	records := make(map[string]dnssrv.StaticCNAMERecord, len(configured))
	for configuredName, record := range configured {
		name, err := staticRecordFQDN(configuredName, zone)
		if err != nil {
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: %w", configuredName, err)
		}
		switch {
		case name == zone:
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: the zone apex cannot have a CNAME", configuredName)
		case strings.Contains(name, "*"):
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: wildcard owners are not supported", configuredName)
		}
		if _, exists := records[name]; exists {
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: duplicate normalized name %s", configuredName, name)
		}
		target, err := staticCNAMETarget(record.Target, zone)
		if err != nil {
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME record %q: %w", configuredName, err)
		}
		ttl := defaultStaticCNAMETTL
		if record.TTL != nil {
			ttl = *record.TTL
		}
		records[name] = dnssrv.StaticCNAMERecord{
			TTL:    ttl,
			Target: target,
		}
	}
	return records, nil
}

// staticCNAMETarget checks that the target is outside the zone and returns its
// full DNS name.
func staticCNAMETarget(configuredTarget, zone string) (string, error) {
	target := strings.ToLower(strings.TrimSpace(configuredTarget))
	switch {
	case target == "":
		return "", fmt.Errorf("target must not be empty")
	case target == ".":
		return "", fmt.Errorf("target must not be the DNS root")
	case strings.Contains(target, "*"):
		return "", fmt.Errorf("target must not contain a wildcard")
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(target, ".")); err == nil {
		return "", fmt.Errorf("target %q must be a DNS name, not an IP address", configuredTarget)
	}
	target = dnsutil.Fqdn(target)
	// IsName checks DNS name length and label length. It allows spaces.
	if !dnsutil.IsName(target) || !staticCNAMETargetCharacters.MatchString(target) {
		return "", fmt.Errorf("target %q is not a valid DNS name", configuredTarget)
	}
	if target == zone || strings.HasSuffix(target, "."+zone) {
		return "", fmt.Errorf("target %q must be outside zone %s", configuredTarget, zone)
	}
	return target, nil
}

// StaticCNAMERegistrationLabels checks for conflicts with other static records.
// It returns the label just before the zone name for each CNAME.
func StaticCNAMERegistrationLabels(cfg dnssrv.Config) ([]string, error) {
	if len(cfg.StaticCNAME) == 0 {
		return nil, nil
	}
	zoneSuffix := "." + strings.ToLower(dnsutil.Fqdn(cfg.Zone))
	labels := make([]string, 0, len(cfg.StaticCNAME))
	for name := range cfg.StaticCNAME {
		for _, ns := range cfg.NSRecords {
			if strings.EqualFold(name, dnsutil.Fqdn(ns)) {
				return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: conflicts with a nameserver", name)
			}
		}
		if _, exists := cfg.StaticTXT[name]; exists {
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: conflicts with LANCERT_STATIC_TXT", name)
		}
		if _, exists := cfg.StaticMX[name]; exists {
			return nil, fmt.Errorf("invalid LANCERT_STATIC_CNAME name %q: conflicts with LANCERT_STATIC_MX", name)
		}
		relative := strings.TrimSuffix(name, zoneSuffix)
		// A registration uses this label for its own name, wildcard, and ACME challenge.
		labels = append(labels, relative[strings.LastIndexByte(relative, '.')+1:])
	}
	for name, rrset := range cfg.StaticMX {
		for _, record := range rrset.Records {
			if _, alias := cfg.StaticCNAME[record.Exchange]; alias {
				return nil, fmt.Errorf("invalid LANCERT_STATIC_MX owner %q has exchange %q configured as a static CNAME", name, record.Exchange)
			}
		}
	}
	return labels, nil
}
