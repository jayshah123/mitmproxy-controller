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
		"  103 /opt/homebrew/bin/mitmdump --no-server -r /tmp/cap.mitm",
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

func TestParseExternalMitmwebConfig(t *testing.T) {
	t.Run("controller-launched mitmweb preferred on port 8898", func(t *testing.T) {
		psSample := strings.Join([]string{
			"  100 ./mitmproxy-controller",
			"  101 /opt/homebrew/bin/mitmdump --set listen_port=8899",
			"  102 /opt/homebrew/bin/mitmproxy --set listen_port=8899",
			"  103 /opt/homebrew/bin/mitmweb --no-server",
			"  201 /opt/homebrew/bin/mitmweb",
			"  202 /opt/homebrew/bin/mitmweb --set web_host=127.0.0.1 --set web_port=8898 --set web_password=tok123",
		}, "\n")

		cfg, ok := parseExternalMitmwebConfig(psSample, 100)
		if !ok {
			t.Fatalf("expected external mitmweb to be detected")
		}
		if cfg.Host != "127.0.0.1" || cfg.Port != "8898" || cfg.Password != "tok123" {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("bare mitmweb defaults to 127.0.0.1:8081 without password", func(t *testing.T) {
		cfg, ok := parseExternalMitmwebConfig("  205 mitmweb\n", 100)
		if !ok {
			t.Fatalf("expected bare mitmweb to be detected")
		}
		if cfg.Host != "127.0.0.1" || cfg.Port != "8081" || cfg.Password != "" {
			t.Fatalf("unexpected bare config: %+v", cfg)
		}
	})

	t.Run("web-host and web-port flags parsed", func(t *testing.T) {
		line := "  210 /usr/bin/python3 -m mitmproxy.tools.web --web-host 0.0.0.0 --web-port=9123 --set=web_password=pw456\n"
		cfg, ok := parseExternalMitmwebConfig(line, 100)
		if !ok {
			t.Fatalf("expected python module mitmweb to be detected")
		}
		if cfg.Host != "0.0.0.0" || cfg.Port != "9123" || cfg.Password != "pw456" {
			t.Fatalf("unexpected parsed config: %+v", cfg)
		}
		if cfg.baseURL() != "http://127.0.0.1:9123" {
			t.Fatalf("expected baseURL to map 0.0.0.0 -> 127.0.0.1, got %q", cfg.baseURL())
		}
	})

	t.Run("non-mitmweb processes ignored", func(t *testing.T) {
		psSample := strings.Join([]string{
			"  100 ./mitmproxy-controller",
			"  101 /opt/homebrew/bin/mitmdump --set listen_port=8899",
			"  102 /opt/homebrew/bin/mitmproxy --set listen_port=8899",
			"  103 /usr/bin/python3 -m mitmproxy.tools.dump",
			"  104 /opt/homebrew/bin/mitmweb --no-server -r /tmp/cap.mitm",
			"  205 mitmweb",
		}, "\n")

		if _, ok := parseExternalMitmwebConfig(psSample, 205); ok {
			t.Fatalf("expected no match when only non-mitmweb or self PID lines exist")
		}
	})
}
