// Copyright (C) 2016, 2023 Opsmate, Inc.
//
// This Source Code Form is subject to the terms of the Mozilla
// Public License, v. 2.0. If a copy of the MPL was not distributed
// with this file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This software is distributed WITHOUT A WARRANTY OF ANY KIND.
// See the Mozilla Public License for details.

package monitor

import (
	"bufio"
	"fmt"
	"golang.org/x/net/idna"
	"io"
	"net/netip"
	"software.sslmate.com/src/certspotter"
	"strings"
)

type WatchItem struct {
	domain       []string
	acceptSuffix bool
	network      netip.Prefix // valid if the item is an IP address or a CIDR block, in which case domain is unused
}

type WatchList []WatchItem

func ParseWatchItem(str string) (WatchItem, error) {
	fields := strings.Fields(str)
	if len(fields) == 0 {
		return WatchItem{}, fmt.Errorf("empty domain")
	}
	domain := fields[0]

	for _, field := range fields[1:] {
		switch {
		case strings.HasPrefix(field, "valid_at:"):
			// Ignore for backwards compatibility
		default:
			return WatchItem{}, fmt.Errorf("unknown parameter %q", field)
		}
	}

	if network, ok, err := parseWatchNetwork(domain); err != nil {
		return WatchItem{}, err
	} else if ok {
		return WatchItem{network: network}, nil
	}

	if domain == "." {
		// "." as in root zone -> matches everything
		return WatchItem{
			domain:       []string{},
			acceptSuffix: true,
		}, nil
	}

	acceptSuffix := false
	if strings.HasPrefix(domain, ".") {
		acceptSuffix = true
		domain = domain[1:]
	}

	asciiDomain, err := idna.ToASCII(strings.ToLower(strings.TrimRight(domain, ".")))
	if err != nil {
		return WatchItem{}, fmt.Errorf("invalid domain %q (%w)", domain, err)
	}
	return WatchItem{
		domain:       strings.Split(asciiDomain, "."),
		acceptSuffix: acceptSuffix,
	}, nil
}

// parseWatchNetwork parses an IP address ("192.0.2.1", "2001:db8::1") or a CIDR block
// ("192.0.2.0/24", "2001:db8::/32").  ok is false if str is neither, and hence a DNS name.
func parseWatchNetwork(str string) (network netip.Prefix, ok bool, err error) {
	if strings.Contains(str, "/") {
		network, err := netip.ParsePrefix(str)
		if err != nil {
			return netip.Prefix{}, false, fmt.Errorf("invalid CIDR block %q", str)
		}
		if network.Addr().Is4In6() {
			return netip.Prefix{}, false, fmt.Errorf("invalid CIDR block %q (write IPv4 blocks in IPv4 notation)", str)
		}
		if network != network.Masked() {
			return netip.Prefix{}, false, fmt.Errorf("invalid CIDR block %q (host bits are set; did you mean %s?)", str, network.Masked())
		}
		return network, true, nil
	}
	addr, err := netip.ParseAddr(str)
	if err != nil {
		return netip.Prefix{}, false, nil
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, false, fmt.Errorf("invalid IP address %q (zones are not allowed)", str)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true, nil
}

func ReadWatchList(reader io.Reader) (WatchList, error) {
	items := make(WatchList, 0, 50)
	scanner := bufio.NewScanner(reader)
	lineNo := 0
	for scanner.Scan() {
		line := scanner.Text()
		lineNo++
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		item, err := ParseWatchItem(line)
		if err != nil {
			return nil, fmt.Errorf("%w on line %d", err, lineNo)
		}
		items = append(items, item)
	}
	return items, scanner.Err()
}

func (item WatchItem) String() string {
	if item.network.IsValid() {
		if item.network.IsSingleIP() {
			return item.network.Addr().String()
		}
		return item.network.String()
	}
	if item.acceptSuffix {
		return "." + strings.Join(item.domain, ".")
	} else {
		return strings.Join(item.domain, ".")
	}
}

func (item WatchItem) matchesIPAddress(ipaddr netip.Addr) bool {
	return item.network.Contains(ipaddr) // false if the item is a DNS name
}

func (item WatchItem) matchesDNSName(dnsName []string) bool {
	if item.network.IsValid() {
		return false
	}
	watchDomain := item.domain
	for len(dnsName) > 0 && len(watchDomain) > 0 {
		certLabel := dnsName[len(dnsName)-1]
		watchLabel := watchDomain[len(watchDomain)-1]

		if !dnsLabelMatches(certLabel, watchLabel) {
			return false
		}

		dnsName = dnsName[:len(dnsName)-1]
		watchDomain = watchDomain[:len(watchDomain)-1]
	}
	return len(watchDomain) == 0 && (item.acceptSuffix || len(dnsName) == 0)
}

func dnsLabelMatches(certLabel string, watchLabel string) bool {
	// For fail-safe behavior, if a label was unparsable, it matches everything.
	// Similarly, redacted labels match everything, since the label _might_ be
	// for a name we're interested in.

	return certLabel == "*" ||
		certLabel == "?" ||
		certLabel == certspotter.UnparsableDNSLabelPlaceholder ||
		certspotter.MatchesWildcard(watchLabel, certLabel)
}

func (list WatchList) Matches(identifiers *certspotter.Identifiers) (bool, WatchItem) {
	dnsNames := make([][]string, len(identifiers.DNSNames))
	for i, dnsName := range identifiers.DNSNames {
		dnsNames[i] = strings.Split(dnsName, ".")
	}
	ipAddrs := make([]netip.Addr, 0, len(identifiers.IPAddrs))
	for _, ipaddr := range identifiers.IPAddrs {
		if addr, ok := netip.AddrFromSlice(ipaddr); ok {
			ipAddrs = append(ipAddrs, addr.Unmap())
		}
	}
	for _, item := range list {
		for _, ipaddr := range ipAddrs {
			if item.matchesIPAddress(ipaddr) {
				return true, item
			}
		}
		for _, dnsName := range dnsNames {
			if item.matchesDNSName(dnsName) {
				return true, item
			}
		}
	}
	return false, WatchItem{}
}
