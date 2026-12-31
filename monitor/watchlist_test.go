// This Source Code Form is subject to the terms of the Mozilla
// Public License, v. 2.0. If a copy of the MPL was not distributed
// with this file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This software is distributed WITHOUT A WARRANTY OF ANY KIND.
// See the Mozilla Public License for details.

package monitor

import (
	"net"
	"strings"
	"testing"

	"software.sslmate.com/src/certspotter"
)

func TestWatchListMatches(t *testing.T) {
	tests := []struct {
		watch string
		dns   []string
		ips   []string
		want  bool
	}{
		{watch: "192.0.2.1", ips: []string{"192.0.2.1"}, want: true},
		{watch: "192.0.2.1", ips: []string{"192.0.2.2"}},
		{watch: "192.0.2.1", dns: []string{"192.0.2.1.example.com"}},
		{watch: "::ffff:192.0.2.1", ips: []string{"192.0.2.1"}, want: true},
		{watch: "192.0.2.0/24", ips: []string{"198.51.100.1", "192.0.2.77"}, want: true},
		{watch: "192.0.2.0/24", ips: []string{"192.0.3.1", "2001:db8::1"}},
		{watch: "2001:DB8:0::1", ips: []string{"2001:db8::1"}, want: true},
		{watch: "2001:db8::/32", ips: []string{"2001:db8:ffff::1"}, want: true},
		{watch: "2001:db8::/32", ips: []string{"2001:db9::1", "192.0.2.1"}},
		{watch: "0.0.0.0/0", ips: []string{"2001:db8::1"}},
		{watch: "example.com", dns: []string{"example.com"}, ips: []string{"192.0.2.1"}, want: true},
		{watch: "example.com", ips: []string{"192.0.2.1"}},
		{watch: "example.com", dns: []string{"www.example.com"}},
		{watch: ".example.com", dns: []string{"www.example.com"}, want: true},
		{watch: "www.example.com", dns: []string{"*.example.com"}, want: true},
	}
	for _, test := range tests {
		list, err := ReadWatchList(strings.NewReader(test.watch + "\n"))
		if err != nil {
			t.Errorf("%s: %s", test.watch, err)
			continue
		}
		ids := certspotter.NewIdentifiers()
		ids.DNSNames = append(ids.DNSNames, test.dns...)
		for _, ip := range test.ips {
			addr := net.ParseIP(ip)
			if v4 := addr.To4(); v4 != nil {
				addr = v4 // as in a certificate
			}
			ids.AddIPAddress(addr)
		}
		if got, _ := list.Matches(ids); got != test.want {
			t.Errorf("%s: Matches(%v, %v) = %v, want %v", test.watch, test.dns, test.ips, got, test.want)
		}
	}
}

func TestParseWatchItemNetworks(t *testing.T) {
	for str, want := range map[string]string{
		"192.0.2.1":        "192.0.2.1",
		"192.0.2.1/32":     "192.0.2.1",
		"192.0.2.0/24":     "192.0.2.0/24",
		"2001:DB8::0:1":    "2001:db8::1",
		"2001:db8::/32":    "2001:db8::/32",
		"::ffff:192.0.2.1": "192.0.2.1",
	} {
		item, err := ParseWatchItem(str)
		if err != nil {
			t.Errorf("%s: %s", str, err)
		} else if item.String() != want {
			t.Errorf("%s: String() = %s, want %s", str, item, want)
		}
	}
	for _, str := range []string{"192.0.2.1/24", "192.0.2.0/33", "fe80::1%eth0", "example.com/24", "::ffff:192.0.2.0/120"} {
		if item, err := ParseWatchItem(str); err == nil {
			t.Errorf("%s: parsed as %s, want an error", str, item)
		}
	}
}
