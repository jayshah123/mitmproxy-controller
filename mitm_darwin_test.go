//go:build darwin

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseExternalMitmproxyPIDsExcludesControllerAndNoServer(t *testing.T) {
	psSample := strings.Join([]string{
		"  100 ./mitmproxy-controller",
		"  101 /opt/homebrew/bin/mitmproxy-controller --flag",
		"  102 /usr/bin/vim /Users/jay/mitmproxy-controller/mitm.go",
		"  103 /opt/homebrew/bin/mitmdump --no-server -r /tmp/cap.mitm --set hardump=/tmp/out.har",
		"  201 /opt/homebrew/bin/mitmweb --set listen_host=0.0.0.0 --set listen_port=8899",
		"  202 /opt/homebrew/opt/python@3.13/bin/python3.13 -s /opt/homebrew/bin/mitmdump --set listen_port=8899",
		"  203 /usr/bin/python3 -m mitmproxy.tools.web --no-web-open-browser",
		"  204 /Users/John Doe/venv/bin/mitmproxy --set listen_port=8899",
		"  205 mitmweb",
	}, "\n")

	got := parseExternalMitmproxyPIDs(psSample, 100)
	want := []int{201, 202, 203, 204, 205}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseExternalMitmproxyPIDs() = %v, want %v", got, want)
	}

	// Self PID is always excluded even if the binary name matches.
	gotExcludeSelf := parseExternalMitmproxyPIDs("  205 mitmweb\n", 205)
	if len(gotExcludeSelf) != 0 {
		t.Fatalf("expected self PID 205 to be excluded, got %v", gotExcludeSelf)
	}
}
