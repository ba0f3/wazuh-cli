package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ba0f3/wazuh-cli/internal/client"
	"github.com/ba0f3/wazuh-cli/internal/config"
)

func setupDoctorTestClient(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	t.Setenv("HOME", t.TempDir())

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cfg := &config.Config{
		URL:      srv.URL,
		User:     "admin",
		Password: "secret",
		Timeout:  config.DefaultTimeout,
		Output:   config.DefaultOutput,
		Pretty:   true,
	}
	c, err := client.NewClient(cfg)
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}
	globalCfg = cfg
	globalClient = c
	return srv
}

func TestRunManagerDoctorChecksHealthy(t *testing.T) {
	setupDoctorTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"test-token"},"error":0}`))
		case "/":
			_, _ = w.Write([]byte(`{"data":{"title":"Wazuh API","api_version":"v4.14.0"},"error":0}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"affected_items":[],"total_affected_items":0},"error":0}`))
		}
	})

	comp, major := runManagerDoctorChecks()
	if major != 4 {
		t.Fatalf("expected major version 4, got %d", major)
	}
	if comp.Status != doctorStatusOK {
		t.Fatalf("expected component status ok, got %q: %+v", comp.Status, comp.Checks)
	}
	if len(comp.Checks) != 6 {
		t.Fatalf("expected 6 manager checks, got %d", len(comp.Checks))
	}
	for _, c := range comp.Checks {
		if c.Status != doctorStatusOK {
			t.Errorf("check %s status = %q, want ok (message: %s)", c.Name, c.Status, c.Message)
		}
	}
}

func TestRunManagerDoctorChecksPermissionDenied(t *testing.T) {
	setupDoctorTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"test-token"},"error":0}`))
		case "/":
			_, _ = w.Write([]byte(`{"data":{"title":"Wazuh API","api_version":"v4.14.0"},"error":0}`))
		case "/agents":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"title":"Unauthorized","detail":"Permission denied: Resource is not allowed","error":4003}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"affected_items":[],"total_affected_items":0},"error":0}`))
		}
	})

	comp, _ := runManagerDoctorChecks()
	if comp.Status != doctorStatusFailed {
		t.Fatalf("expected component status failed, got %q", comp.Status)
	}

	var agentsCheck *doctorCheck
	for i := range comp.Checks {
		if comp.Checks[i].Name == "agents_read" {
			agentsCheck = &comp.Checks[i]
		}
	}
	if agentsCheck == nil {
		t.Fatal("agents_read check not found")
	}
	if agentsCheck.Category != doctorCategoryPermission {
		t.Errorf("agents_read category = %q, want permission", agentsCheck.Category)
	}

	report := &doctorReport{Manager: comp}
	report.Indexer.Status = doctorStatusSkipped
	report.summarize()
	if code := doctorFailureCode(report); code != 4 {
		t.Errorf("doctorFailureCode = %d, want 4", code)
	}
}

func TestRunManagerDoctorChecksWazuhV5(t *testing.T) {
	var called []string
	setupDoctorTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		called = append(called, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"test-token"},"error":0}`))
		case "/":
			_, _ = w.Write([]byte(`{"data":{"title":"Wazuh API","api_version":"v5.0.0"},"error":0}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"affected_items":[],"total_affected_items":0},"error":0}`))
		}
	})

	comp, major := runManagerDoctorChecks()
	if major != 5 || comp.Version != "v5.0.0" {
		t.Fatalf("expected v5 detection, got major=%d version=%q", major, comp.Version)
	}
	if comp.Status != doctorStatusOK {
		t.Fatalf("expected ok, got %q: %+v", comp.Status, comp.Checks)
	}
	for _, path := range called {
		if path == "/manager/info" || path == "/rules" || path == "/decoders" {
			t.Fatalf("v5 check should not call removed endpoint %s", path)
		}
	}
	for _, c := range comp.Checks {
		if c.Name == "rules_read" || c.Name == "decoders_read" {
			t.Fatalf("v5 manager checks should not include %s; content is verified on the indexer", c.Name)
		}
	}
}

func TestRunIndexerDoctorChecksSkippedWhenUnconfigured(t *testing.T) {
	globalCfg = &config.Config{}
	comp := runIndexerDoctorChecks(0)
	if comp.Status != doctorStatusSkipped {
		t.Fatalf("expected skipped, got %q", comp.Status)
	}
	if comp.Configured {
		t.Fatal("expected Configured=false")
	}
}

func TestRunIndexerDoctorChecksHealthyAndForbidden(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	mode := "ok"
	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/" {
			t.Fatalf("doctor must not call GET / (requires cluster:monitor permission)")
		}
		if mode == "forbidden" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"type":"security_exception","reason":"no permissions for [indices:data/read/search]"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"hits":{"total":{"value":42,"relation":"eq"},"hits":[]}}`))
	}))
	defer idx.Close()

	globalCfg = &config.Config{
		IndexerURL:      idx.URL,
		IndexerUser:     "admin",
		IndexerPassword: "secret",
		Timeout:         config.DefaultTimeout,
	}
	if comp := runIndexerDoctorChecks(4); comp.Status != doctorStatusOK || comp.Index != "wazuh-alerts-4.x-*" {
		t.Fatalf("expected ok for v4 index, got status=%q index=%q: %+v", comp.Status, comp.Index, comp.Checks)
	}

	mode = "forbidden"
	comp := runIndexerDoctorChecks(4)
	if comp.Status != doctorStatusFailed {
		t.Fatalf("expected failed, got %q", comp.Status)
	}
	var alerts *doctorCheck
	for i := range comp.Checks {
		if comp.Checks[i].Name == "alerts_read" {
			alerts = &comp.Checks[i]
		}
	}
	if alerts == nil || alerts.Category != doctorCategoryPermission {
		t.Fatalf("expected alerts_read permission failure, got %+v", alerts)
	}
}

func TestRunIndexerDoctorChecksV5FallsBackToEvents(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/wazuh-findings-v5*/_search":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"type":"index_not_found_exception","reason":"no such index"}}`))
		case "/wazuh-events-v5*/_search":
			_, _ = w.Write([]byte(`{"hits":{"total":{"value":7,"relation":"eq"},"hits":[]}}`))
		case "/wazuh-threatintel-rules/_search", "/wazuh-threatintel-decoders/_search":
			_, _ = w.Write([]byte(`{"hits":{"total":{"value":3,"relation":"eq"},"hits":[]}}`))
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
	comp := runIndexerDoctorChecks(5)
	if comp.Status != doctorStatusOK || comp.Index != "wazuh-events-v5*" {
		t.Fatalf("expected fallback to events index, got status=%q index=%q: %+v", comp.Status, comp.Index, comp.Checks)
	}
	if len(comp.Checks) != 3 {
		t.Fatalf("expected alerts_read + rules_read + decoders_read checks, got %d: %+v", len(comp.Checks), comp.Checks)
	}
	for _, name := range []string{"alerts_read", "rules_read", "decoders_read"} {
		found := false
		for _, c := range comp.Checks {
			if c.Name == name && c.Status == doctorStatusOK {
				found = true
			}
		}
		if !found {
			t.Errorf("expected %s check to pass on v5 indexer", name)
		}
	}
}

func TestRunIndexerDoctorChecksV5ContentPermissionDenied(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/wazuh-threatintel-rules/_search" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"type":"security_exception","reason":"no permissions for [indices:data/read/search]"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"hits":{"total":{"value":1,"relation":"eq"},"hits":[]}}`))
	}))
	defer idx.Close()

	globalCfg = &config.Config{
		IndexerURL:      idx.URL,
		IndexerUser:     "admin",
		IndexerPassword: "secret",
		Timeout:         config.DefaultTimeout,
	}
	comp := runIndexerDoctorChecks(5)
	if comp.Status != doctorStatusFailed {
		t.Fatalf("expected failed, got %q", comp.Status)
	}
	var rules *doctorCheck
	for i := range comp.Checks {
		if comp.Checks[i].Name == "rules_read" {
			rules = &comp.Checks[i]
		}
	}
	if rules == nil || rules.Category != doctorCategoryPermission {
		t.Fatalf("expected rules_read permission failure, got %+v", rules)
	}
}
