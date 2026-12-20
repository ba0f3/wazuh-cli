package client

import (
	"net/http"
	"testing"

	"github.com/ba0f3/wazuh-cli/internal/config"
)

func TestNewClientUsesEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:8080")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "wazuh-bypass.example")
	t.Setenv("no_proxy", "")

	c, err := NewClient(&config.Config{
		URL:      "https://wazuh.example:55000",
		User:     "admin",
		Password: "secret",
		Timeout:  config.DefaultTimeout,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	transport, ok := c.HTTPClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", c.HTTPClient().Transport)
	}

	req, err := http.NewRequest(http.MethodGet, "https://wazuh.example:55000/manager/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("resolving proxy: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://proxy.example:8080" {
		t.Fatalf("proxy = %v, want http://proxy.example:8080", proxyURL)
	}

	bypassReq, err := http.NewRequest(http.MethodGet, "https://wazuh-bypass.example:55000/manager/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	bypassProxy, err := transport.Proxy(bypassReq)
	if err != nil {
		t.Fatalf("resolving bypass proxy: %v", err)
	}
	if bypassProxy != nil {
		t.Fatalf("expected NO_PROXY bypass, got proxy %q", bypassProxy)
	}
}
