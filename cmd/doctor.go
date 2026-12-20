package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ba0f3/wazuh-cli/internal/client"
	"github.com/ba0f3/wazuh-cli/internal/indexer"
	"github.com/spf13/cobra"
)

const (
	doctorStatusOK      = "ok"
	doctorStatusFailed  = "failed"
	doctorStatusSkipped = "skipped"

	doctorCategoryAuth       = "auth"
	doctorCategoryPermission = "permission"
	doctorCategoryAPI        = "api"
	doctorCategoryData       = "data"
	doctorCategoryConnection = "connection"
	doctorCategoryClient     = "client"
)

type doctorCheck struct {
	Name       string `json:"name"`
	Component  string `json:"component"`
	Endpoint   string `json:"endpoint,omitempty"`
	Status     string `json:"status"`
	Category   string `json:"category,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	ErrorCode  int    `json:"error_code,omitempty"`
	Message    string `json:"message,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

type doctorComponent struct {
	URL        string        `json:"url,omitempty"`
	Version    string        `json:"version,omitempty"`
	Index      string        `json:"index,omitempty"`
	Configured bool          `json:"configured"`
	Status     string        `json:"status"`
	Checks     []doctorCheck `json:"checks"`
}

type doctorSummary struct {
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
}

type doctorReport struct {
	Status  string          `json:"status"`
	Manager doctorComponent `json:"manager"`
	Indexer doctorComponent `json:"indexer"`
	Summary doctorSummary   `json:"summary"`
}

func (r *doctorReport) summarize() {
	passed, failed, skipped := 0, 0, 0
	overall := doctorStatusOK

	for _, comp := range []*doctorComponent{&r.Manager, &r.Indexer} {
		if comp.Status == doctorStatusFailed {
			overall = doctorStatusFailed
		}
		for _, c := range comp.Checks {
			switch c.Status {
			case doctorStatusOK:
				passed++
			case doctorStatusFailed:
				failed++
				overall = doctorStatusFailed
			case doctorStatusSkipped:
				skipped++
			}
		}
	}

	r.Status = overall
	r.Summary = doctorSummary{Passed: passed, Failed: failed, Skipped: skipped}
}

// doctorFailure lets the doctor command exit with a meaningful code after the
// report has already been written to stdout (so JSON output stays a single document).
type doctorFailure struct {
	code int
}

func (e *doctorFailure) Error() string   { return "doctor checks failed" }
func (e *doctorFailure) SilentCode() int { return e.code }

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Verify connectivity, authentication, and read permissions",
	Long: `Run a health check against the Wazuh Manager API and the Wazuh Indexer.

The doctor verifies that the current authentication can:
  - Authenticate against the Wazuh Manager API (v4.x and v5.x aware)
  - Read server and agent data using endpoints available on that version
  - Authenticate against the Indexer (when indexer_url is configured)
  - Search the configured alert/findings index pattern

The Indexer checks are skipped if indexer_url is not configured. If
indexer_index is not set, Wazuh v4.x uses wazuh-alerts-4.x-* while v5.x
uses wazuh-findings-v5* (falling back to wazuh-events-v5*).

The Indexer permission check only uses _search on the data index, so it does
not require cluster-level monitoring permissions.

Output is a JSON report by default (use --output markdown for a table).
Exit codes: 0 healthy, 1 client/config error, 2 API error, 3 auth error,
4 permission denied.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		report := &doctorReport{}
		managerComp, managerMajor := runManagerDoctorChecks()
		report.Manager = managerComp
		report.Indexer = runIndexerDoctorChecks(managerMajor)
		report.summarize()

		mustWrite(report)

		if report.Status == doctorStatusOK {
			return nil
		}
		return &doctorFailure{code: doctorFailureCode(report)}
	},
}

func init() {
	rootCmd.AddCommand(doctorCmd)
}

type managerProbe struct {
	name     string
	endpoint string
	path     string
	params   *client.QueryParams
}

func runManagerDoctorChecks() (doctorComponent, int) {
	comp := doctorComponent{
		URL:        globalCfg.URL,
		Configured: true,
		Status:     doctorStatusOK,
	}

	// 1. Verify that credentials or the raw token can produce a usable JWT.
	start := time.Now()
	_, err := globalClient.Auth().Token()
	authCheck := doctorCheck{
		Name:       "authentication",
		Component:  "manager",
		Endpoint:   "GET /security/user/authenticate",
		Status:     doctorStatusOK,
		DurationMS: time.Since(start).Milliseconds(),
		Message:    "token obtained (fresh or cached)",
	}
	if err != nil {
		applyManagerError(&authCheck, err)
		authCheck.Status = doctorStatusFailed
		comp.Checks = append(comp.Checks, authCheck)
		comp.Status = doctorStatusFailed
		return comp, 0
	}
	comp.Checks = append(comp.Checks, authCheck)

	// 2. Query GET / to validate the token/work connectivity and detect the
	// API version. This endpoint exists on both Wazuh 4.x and 5.x and requires
	// no RBAC action beyond a valid token.
	apiInfoCheck, apiVersion := runManagerAPIInfoCheck()
	comp.Checks = append(comp.Checks, apiInfoCheck)
	if apiInfoCheck.Status == doctorStatusFailed {
		comp.Status = doctorStatusFailed
	}
	comp.Version = apiVersion
	major := parseMajorVersion(apiVersion)

	// 3. Verify read access to the version-appropriate server/data resources.
	probes := managerProbesForVersion(major)
	for _, p := range probes {
		check := runManagerProbe(p.name, p.endpoint, p.path, p.params)
		comp.Checks = append(comp.Checks, check)
		if check.Status == doctorStatusFailed {
			comp.Status = doctorStatusFailed
		}
	}

	return comp, major
}

func runManagerAPIInfoCheck() (doctorCheck, string) {
	start := time.Now()
	check := doctorCheck{
		Name:      "api_info",
		Component: "manager",
		Endpoint:  "GET /",
		Status:    doctorStatusOK,
	}

	resp, err := globalClient.Get("/", nil)
	check.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		applyManagerError(&check, err)
		check.Status = doctorStatusFailed
		return check, ""
	}
	if resp.HTTPStatus >= 400 {
		applyManagerHTTPFailure(&check, resp.HTTPStatus)
		return check, ""
	}

	version := extractAPIVersion(resp)
	check.HTTPStatus = resp.HTTPStatus
	if version != "" {
		check.Message = "API info retrieved (version " + version + ")"
	} else {
		check.Message = "API info retrieved"
	}
	return check, version
}

func managerProbesForVersion(major int) []managerProbe {
	if major >= 5 {
		// Wazuh 5 removed /manager/*, /rules and /decoders from the Manager API.
		// Detection content is verified against the Indexer threatintel indices.
		return []managerProbe{
			{name: "cluster_info", endpoint: "GET /cluster/local/info", path: "/cluster/local/info"},
			{name: "agents_read", endpoint: "GET /agents?limit=1", path: "/agents", params: &client.QueryParams{Limit: 1}},
		}
	}

	return []managerProbe{
		{name: "manager_info", endpoint: "GET /manager/info", path: "/manager/info"},
		{name: "agents_read", endpoint: "GET /agents?limit=1", path: "/agents", params: &client.QueryParams{Limit: 1}},
		{name: "rules_read", endpoint: "GET /rules?limit=1", path: "/rules", params: &client.QueryParams{Limit: 1}},
		{name: "decoders_read", endpoint: "GET /decoders?limit=1", path: "/decoders", params: &client.QueryParams{Limit: 1}},
	}
}

func applyManagerError(check *doctorCheck, err error) {
	check.Category = classifyManagerError(err)
	check.Message = err.Error()
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		check.HTTPStatus = apiErr.HTTPStatus
		check.ErrorCode = apiErr.Code
	}
	var permErr *client.PermissionError
	if errors.As(err, &permErr) {
		check.HTTPStatus = permErr.HTTPStatus
	}
	var authErr *client.AuthError
	if errors.As(err, &authErr) {
		check.HTTPStatus = http.StatusUnauthorized
	}
}

func applyManagerHTTPFailure(check *doctorCheck, status int) {
	check.Status = doctorStatusFailed
	check.HTTPStatus = status
	check.Category = classifyHTTPStatus(status, "")
	if check.Category == "" {
		check.Category = doctorCategoryAPI
	}
	check.Message = fmt.Sprintf("HTTP %d %s", status, http.StatusText(status))
}

func extractAPIVersion(resp *client.Response) string {
	type apiInfo struct {
		APIVersion string `json:"api_version"`
		Version    string `json:"version"`
		Data       struct {
			APIVersion string `json:"api_version"`
			Version    string `json:"version"`
		} `json:"data"`
	}

	for _, raw := range []json.RawMessage{resp.Data, resp.RawBody} {
		if len(raw) == 0 {
			continue
		}
		var info apiInfo
		if err := json.Unmarshal(raw, &info); err != nil {
			continue
		}
		for _, candidate := range []string{
			info.APIVersion,
			info.Version,
			info.Data.APIVersion,
			info.Data.Version,
		} {
			if candidate != "" {
				return candidate
			}
		}
	}
	return ""
}

func parseMajorVersion(version string) int {
	v := strings.TrimSpace(version)
	start := -1
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			start = i
			break
		}
	}
	if start < 0 {
		return 0
	}
	end := start
	for end < len(v) && v[end] >= '0' && v[end] <= '9' {
		end++
	}
	major, err := strconv.Atoi(v[start:end])
	if err != nil {
		return 0
	}
	return major
}

func runManagerProbe(name, endpoint, path string, params *client.QueryParams) doctorCheck {
	start := time.Now()
	check := doctorCheck{
		Name:      name,
		Component: "manager",
		Endpoint:  endpoint,
		Status:    doctorStatusOK,
	}

	resp, err := globalClient.Get(path, params)
	check.DurationMS = time.Since(start).Milliseconds()

	if err != nil {
		applyManagerError(&check, err)
		check.Status = doctorStatusFailed
		return check
	}

	if resp.HTTPStatus >= 400 {
		applyManagerHTTPFailure(&check, resp.HTTPStatus)
		return check
	}

	check.HTTPStatus = resp.HTTPStatus
	check.Message = "read access confirmed"
	return check
}

func runIndexerDoctorChecks(managerMajor int) doctorComponent {
	configuredIndex := globalCfg.IndexerIndex
	patterns := indexerDoctorPatterns(configuredIndex, managerMajor)

	comp := doctorComponent{
		URL:        globalCfg.IndexerURL,
		Index:      patterns[0],
		Configured: globalCfg.IndexerURL != "",
		Status:     doctorStatusSkipped,
	}

	if !comp.Configured {
		comp.Checks = append(comp.Checks, doctorCheck{
			Name:      "configuration",
			Component: "indexer",
			Status:    doctorStatusSkipped,
			Message:   "indexer_url is not configured; skipping indexer checks",
		})
		return comp
	}

	comp.Status = doctorStatusOK

	idx, err := indexer.NewClient(globalCfg)
	if err != nil {
		comp.Status = doctorStatusFailed
		comp.Checks = append(comp.Checks, doctorCheck{
			Name:      "configuration",
			Component: "indexer",
			Status:    doctorStatusFailed,
			Category:  doctorCategoryClient,
			Message:   err.Error(),
		})
		return comp
	}

	// Search the data index directly. This verifies connectivity,
	// authentication, and read permission without requiring cluster-level
	// monitoring actions such as cluster:monitor/main on GET /.
	alertsCheck, chosenIndex := runIndexerPatternSearch(idx, "alerts_read", patterns, configuredIndex == "")
	comp.Index = chosenIndex
	comp.Checks = append(comp.Checks, alertsCheck)
	if alertsCheck.Status == doctorStatusFailed {
		comp.Status = doctorStatusFailed
	}

	// In Wazuh 5.x detection rules and decoders are stored in the Indexer
	// threatintel indices instead of the removed Manager /rules and /decoders
	// endpoints. Verify read access there as well.
	if managerMajor >= 5 {
		contentChecks := []struct {
			name  string
			index string
		}{
			{name: "rules_read", index: "wazuh-threatintel-rules"},
			{name: "decoders_read", index: "wazuh-threatintel-decoders"},
		}
		for _, cc := range contentChecks {
			check, _ := runIndexerPatternSearch(idx, cc.name, []string{cc.index}, false)
			comp.Checks = append(comp.Checks, check)
			if check.Status == doctorStatusFailed {
				comp.Status = doctorStatusFailed
			}
		}
	}

	return comp
}

func runIndexerPatternSearch(idx *indexer.Client, name string, patterns []string, fallbackOnMissing bool) (doctorCheck, string) {
	query := map[string]interface{}{
		"size":             0,
		"track_total_hits": true,
		"query":            map[string]interface{}{"match_all": map[string]interface{}{}},
	}

	lastPattern := patterns[0]
	for i, pattern := range patterns {
		lastPattern = pattern
		start := time.Now()
		resp, err := idx.Search(pattern, query)
		check := doctorCheck{
			Name:       name,
			Component:  "indexer",
			Endpoint:   fmt.Sprintf("POST /%s/_search", pattern),
			Status:     doctorStatusOK,
			DurationMS: time.Since(start).Milliseconds(),
		}
		if err != nil {
			category := classifyIndexerError(err)
			// When no explicit index was configured, a missing default pattern
			// on Wazuh 5.x can fall back to the next candidate pattern.
			if fallbackOnMissing && category == doctorCategoryData && i < len(patterns)-1 {
				continue
			}
			check.Status = doctorStatusFailed
			check.Category = category
			check.Message = err.Error()
			if apiErr := indexerAPIError(err); apiErr != nil {
				check.HTTPStatus = apiErr.StatusCode
			}
			return check, pattern
		}

		check.Message = fmt.Sprintf("read access confirmed for %s (%d documents)", pattern, resp.Hits.Total.Value)
		return check, pattern
	}

	return doctorCheck{
		Name:      name,
		Component: "indexer",
		Status:    doctorStatusFailed,
		Category:  doctorCategoryData,
		Message:   fmt.Sprintf("unable to search any candidate index pattern (last tried: %s)", lastPattern),
	}, lastPattern
}

func indexerDoctorPatterns(configuredIndex string, managerMajor int) []string {
	if configuredIndex != "" {
		return []string{configuredIndex}
	}
	if managerMajor >= 5 {
		return []string{"wazuh-findings-v5*", "wazuh-events-v5*"}
	}
	return []string{"wazuh-alerts-4.x-*"}
}

func classifyManagerError(err error) string {
	var authErr *client.AuthError
	if errors.As(err, &authErr) {
		return doctorCategoryAuth
	}
	var permErr *client.PermissionError
	if errors.As(err, &permErr) {
		return doctorCategoryPermission
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		if cat := classifyHTTPStatus(apiErr.HTTPStatus, apiErr.Message); cat != "" {
			return cat
		}
		if cat := classifyMessage(apiErr.Message); cat != "" {
			return cat
		}
		return doctorCategoryAPI
	}
	if cat := classifyMessage(err.Error()); cat != "" {
		return cat
	}
	return doctorCategoryConnection
}

func classifyIndexerError(err error) string {
	var apiErr *indexer.APIError
	if errors.As(err, &apiErr) {
		l := strings.ToLower(apiErr.Type + " " + apiErr.Reason)
		if strings.Contains(l, "index_not_found") {
			return doctorCategoryData
		}
		if apiErr.StatusCode == http.StatusUnauthorized {
			return doctorCategoryAuth
		}
		if apiErr.StatusCode == http.StatusForbidden {
			return doctorCategoryPermission
		}
		if strings.Contains(l, "security_exception") {
			if strings.Contains(l, "authentication") || strings.Contains(l, "missing authentication") {
				return doctorCategoryAuth
			}
			return doctorCategoryPermission
		}
		if apiErr.StatusCode >= 400 {
			return doctorCategoryAPI
		}
	}
	if cat := classifyMessage(err.Error()); cat != "" {
		return cat
	}
	return doctorCategoryConnection
}

func indexerAPIError(err error) *indexer.APIError {
	var apiErr *indexer.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	return nil
}

func classifyHTTPStatus(status int, message string) string {
	if status == http.StatusUnauthorized {
		if cat := classifyMessage(message); cat == doctorCategoryPermission {
			return doctorCategoryPermission
		}
		return doctorCategoryAuth
	}
	if status == http.StatusForbidden {
		return doctorCategoryPermission
	}
	if status >= 400 {
		if cat := classifyMessage(message); cat != "" {
			return cat
		}
		return doctorCategoryAPI
	}
	return ""
}

func classifyMessage(message string) string {
	l := strings.ToLower(message)
	for _, marker := range []string{
		"permission denied",
		"not enough permissions",
		"insufficient permissions",
		"not allowed",
		"access denied",
		"forbidden",
	} {
		if strings.Contains(l, marker) {
			return doctorCategoryPermission
		}
	}
	for _, marker := range []string{
		"invalid credentials",
		"authentication failed",
		"invalid authorization token",
		"no authorization token",
		"token expired",
		"invalid token",
		"missing authentication",
	} {
		if strings.Contains(l, marker) {
			return doctorCategoryAuth
		}
	}
	if strings.Contains(l, "connection refused") ||
		strings.Contains(l, "connection reset") ||
		strings.Contains(l, "no such host") ||
		strings.Contains(l, "timeout") ||
		strings.Contains(l, "request failed") ||
		strings.Contains(l, "certificate") {
		return doctorCategoryConnection
	}
	return ""
}

func doctorFailureCode(report *doctorReport) int {
	hasAuth, hasPermission, hasAPI := false, false, false
	for _, comp := range []doctorComponent{report.Manager, report.Indexer} {
		for _, c := range comp.Checks {
			if c.Status != doctorStatusFailed {
				continue
			}
			switch c.Category {
			case doctorCategoryAuth:
				hasAuth = true
			case doctorCategoryPermission:
				hasPermission = true
			case doctorCategoryAPI:
				hasAPI = true
			}
		}
	}
	switch {
	case hasAuth:
		return 3
	case hasPermission:
		return 4
	case hasAPI:
		return 2
	default:
		return 1
	}
}
