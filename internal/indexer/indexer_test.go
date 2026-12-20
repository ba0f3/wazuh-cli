package indexer

import (
	"net/http"
	"testing"

	"github.com/ba0f3/wazuh-cli/internal/config"
)

func TestNewClientUsesEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:8080")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	c, err := NewClient(&config.Config{
		IndexerURL:      "https://indexer.example:9200",
		IndexerUser:     "admin",
		IndexerPassword: "secret",
		Timeout:         config.DefaultTimeout,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	transport, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", c.httpClient.Transport)
	}
	req, err := http.NewRequest(http.MethodGet, "https://indexer.example:9200/", nil)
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
}
