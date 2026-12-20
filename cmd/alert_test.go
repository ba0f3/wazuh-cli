package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ba0f3/wazuh-cli/internal/config"
	"github.com/ba0f3/wazuh-cli/internal/indexer"
)

func TestBuildSearchQueryV5(t *testing.T) {
	q := buildSearchQuery(
		alertSchemaV5,
		10, 10,
		"001", "agent1", "rule-1", "group1",
		"foo:bar", "now-1h", "now", "timestamp:desc",
	)
	b, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)

	for _, want := range []string{
		`"@timestamp":{"gte":"now-1h","lte":"now"}`,
		`"@timestamp":"desc"`,
		`"wazuh.agent.id":"001"`,
		`"wazuh.agent.name":"agent1"`,
		`"wazuh.rule.id":"rule-1"`,
		`"wazuh.rule.tags":"group1"`,
		`"wazuh.rule.level":["high","critical"]`,
		`"query":"foo:bar"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("v5 query missing %s\nquery: %s", want, s)
		}
	}
	if strings.Contains(s, `"rule.level"`) {
		t.Errorf("v5 query should not use v4 field rule.level: %s", s)
	}
}

func TestBuildSearchQueryV4(t *testing.T) {
	q := buildSearchQuery(
		alertSchemaV4,
		10, 10,
		"001", "agent1", "rule-1", "group1",
		"foo:bar", "now-1h", "now", "timestamp:desc",
	)
	b, _ := json.Marshal(q)
	s := string(b)

	for _, want := range []string{
		`"timestamp":{"gte":"now-1h","lte":"now"}`,
		`"timestamp":"desc"`,
		`"agent.id":"001"`,
		`"agent.name":"agent1"`,
		`"rule.id":"rule-1"`,
		`"rule.groups":"group1"`,
		`"rule.level":{"gte":10}`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("v4 query missing %s\nquery: %s", want, s)
		}
	}
	if strings.Contains(s, `"wazuh.`) {
		t.Errorf("v4 query should not use v5 fields: %s", s)
	}
}

func TestBuildStatsQueryV5(t *testing.T) {
	q := buildStatsQuery(alertSchemaV5, "level", 10, "001", "now-1h", "now")
	b, _ := json.Marshal(q)
	s := string(b)

	for _, want := range []string{
		`"@timestamp":{"gte":"now-1h","lte":"now"}`,
		`"wazuh.agent.id":"001"`,
		`"wazuh.rule.level":["high","critical"]`,
		`"field":"wazuh.rule.level"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("v5 stats query missing %s\nquery: %s", want, s)
		}
	}
}

func TestV5SeveritiesAtOrAbove(t *testing.T) {
	cases := []struct {
		level int
		want  string
	}{
		{1, "informational,low,medium,high,critical"},
		{4, "low,medium,high,critical"},
		{7, "medium,high,critical"},
		{10, "high,critical"},
		{13, "critical"},
		{16, "critical"},
	}
	for _, tc := range cases {
		got := strings.Join(v5SeveritiesAtOrAbove(tc.level), ",")
		if got != tc.want {
			t.Errorf("level %d -> %q, want %q", tc.level, got, tc.want)
		}
	}
}

func TestResolveAlertIndexAutoDetectV5Events(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/wazuh-findings-v5*/_search", "/wazuh-alerts-4.x-*/_search":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"type":"security_exception","reason":"no permissions"}}`))
		case "/wazuh-events-v5*/_search":
			_, _ = w.Write([]byte(`{"_shards":{"total":1,"successful":1,"skipped":0,"failed":0}}`))
		default:
			t.Fatalf("unexpected indexer path: %s", r.URL.Path)
		}
	}))
	defer idx.Close()

	globalCfg = &config.Config{
		IndexerURL:      idx.URL,
		IndexerUser:     "admin",
		IndexerPassword: "secret",
		Timeout:         config.DefaultTimeout,
	}
	client, err := indexer.NewClient(globalCfg)
	if err != nil {
		t.Fatal(err)
	}

	pattern, schema, err := resolveAlertIndex(client, "")
	if err != nil {
		t.Fatalf("resolveAlertIndex returned error: %v", err)
	}
	if pattern != "wazuh-events-v5*" || schema != alertSchemaV5 {
		t.Fatalf("got pattern=%q schema=%v, want events v5", pattern, schema)
	}
}

func TestSchemaFromPattern(t *testing.T) {
	cases := []struct {
		pattern string
		schema  alertSchema
		known   bool
	}{
		{"wazuh-findings-v5*", alertSchemaV5, true},
		{"wazuh-events-v5*", alertSchemaV5, true},
		{"wazuh-alerts-4.x-*", alertSchemaV4, true},
		{"custom-index", alertSchemaV4, false},
	}
	for _, tc := range cases {
		schema, known := schemaFromPattern(tc.pattern)
		if schema != tc.schema || known != tc.known {
			t.Errorf("schemaFromPattern(%q) = (%v, %v), want (%v, %v)", tc.pattern, schema, known, tc.schema, tc.known)
		}
	}
}
