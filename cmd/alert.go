package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/ba0f3/wazuh-cli/internal/config"
	"github.com/ba0f3/wazuh-cli/internal/indexer"
	"github.com/ba0f3/wazuh-cli/internal/output"
	"github.com/spf13/cobra"
)

var globalIndexer *indexer.Client

type alertSchema int

const (
	alertSchemaV4 alertSchema = iota
	alertSchemaV5
)

type alertFields struct {
	timestamp string
	agentID   string
	agentName string
	ruleID    string
	ruleGroup string
	ruleLevel string
}

func fieldsForAlertSchema(schema alertSchema) alertFields {
	if schema == alertSchemaV5 {
		return alertFields{
			timestamp: "@timestamp",
			agentID:   "wazuh.agent.id",
			agentName: "wazuh.agent.name",
			ruleID:    "wazuh.rule.id",
			ruleGroup: "wazuh.rule.tags",
			ruleLevel: "wazuh.rule.level",
		}
	}
	return alertFields{
		timestamp: "timestamp",
		agentID:   "agent.id",
		agentName: "agent.name",
		ruleID:    "rule.id",
		ruleGroup: "rule.groups",
		ruleLevel: "rule.level",
	}
}

func resolveAlertIndex(idx *indexer.Client, override string) (string, alertSchema, error) {
	pattern := override
	if pattern == "" {
		pattern = globalCfg.IndexerIndex
	}
	if pattern != "" {
		return pattern, detectAlertSchema(idx, pattern), nil
	}

	candidates := []struct {
		pattern string
		schema  alertSchema
	}{
		{pattern: "wazuh-findings-v5*", schema: alertSchemaV5},
		{pattern: "wazuh-alerts-4.x-*", schema: alertSchemaV4},
		{pattern: "wazuh-events-v5*", schema: alertSchemaV5},
	}

	var firstErr error
	sawOK := false
	for _, candidate := range candidates {
		resp, err := idx.Search(candidate.pattern, map[string]interface{}{
			"size":             0,
			"track_total_hits": false,
		})
		if err != nil {
			var apiErr *indexer.APIError
			if errors.As(err, &apiErr) && (apiErr.Type == "index_not_found_exception" || apiErr.StatusCode == http.StatusNotFound) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sawOK = true
		if resp.Shards.Total > 0 {
			return candidate.pattern, candidate.schema, nil
		}
	}

	if !sawOK && firstErr != nil {
		return "", alertSchemaV4, firstErr
	}
	return "wazuh-alerts-4.x-*", alertSchemaV4, nil
}

func detectAlertSchema(idx *indexer.Client, pattern string) alertSchema {
	if schema, ok := schemaFromPattern(pattern); ok {
		return schema
	}

	resp, err := idx.Search(pattern, map[string]interface{}{
		"size":  1,
		"query": map[string]interface{}{"match_all": map[string]interface{}{}},
	})
	if err == nil && len(resp.Hits.Hits) > 0 {
		var doc map[string]interface{}
		if json.Unmarshal(resp.Hits.Hits[0].Source, &doc) == nil {
			if _, ok := doc["wazuh"]; ok {
				return alertSchemaV5
			}
			if _, ok := doc["rule"]; ok {
				return alertSchemaV4
			}
			if _, ok := doc["@timestamp"]; ok {
				return alertSchemaV5
			}
		}
	}
	return alertSchemaV4
}

func schemaFromPattern(pattern string) (alertSchema, bool) {
	lower := strings.ToLower(pattern)
	if strings.Contains(lower, "v5") || strings.Contains(lower, "findings") || strings.Contains(lower, "wazuh-events") {
		return alertSchemaV5, true
	}
	if strings.Contains(lower, "4.x") || strings.Contains(lower, "wazuh-alerts") || strings.Contains(lower, "alerts-4") {
		return alertSchemaV4, true
	}
	return alertSchemaV4, false
}

func v5SeveritiesAtOrAbove(level int) []string {
	levels := []string{"informational", "low", "medium", "high", "critical"}
	thresholds := []int{0, 4, 7, 10, 13}
	idx := 0
	for i, threshold := range thresholds {
		if level >= threshold {
			idx = i
		}
	}
	return levels[idx:]
}

var alertCmd = &cobra.Command{
	Use:   "alert",
	Short: "Query Wazuh alerts from the Indexer (OpenSearch)",
	Long: `Query Wazuh alerts directly from the Wazuh Indexer (OpenSearch).
	
Alerts are not stored in the Wazuh Manager API, so this command uses a separate
connection to the Indexer (typically port 9200). You must configure the indexer
URL before using this command:

  wazuh-cli config set indexer_url https://indexer-node:9200
  wazuh-cli config set indexer_user admin
  wazuh-cli config set indexer_password secret

The index pattern is auto-detected when indexer_index/--index is not set:
  - Wazuh 4.x: wazuh-alerts-4.x-*
  - Wazuh 5.x: wazuh-findings-v5* (falling back to wazuh-events-v5*)

Alerts are returned as findings on Wazuh 5.x. Numeric --level filters are
mapped to v5 severities (informational, low, medium, high, critical).
`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Resolve configuration
		cfg, err := config.Load(configPath, &flagOverrides)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}

		globalCfg = cfg
		globalFmt = output.New(cfg.Output, cfg.Pretty)

		if cfg.IndexerURL == "" {
			return fmt.Errorf("indexer_url is not configured. Hint: run 'wazuh-cli config set indexer_url https://...'")
		}

		c, err := indexer.NewClient(cfg)
		if err != nil {
			return fmt.Errorf("creating indexer client: %w", err)
		}
		globalIndexer = c

		return nil
	},
}

var alertListCmd = &cobra.Command{
	Use:   "list",
	Short: "List recent alerts",
	RunE: func(cmd *cobra.Command, args []string) error {
		limit, _ := cmd.Flags().GetInt("limit")
		level, _ := cmd.Flags().GetInt("level")
		agentID, _ := cmd.Flags().GetString("agent-id")
		agentName, _ := cmd.Flags().GetString("agent-name")
		ruleID, _ := cmd.Flags().GetString("rule-id")
		ruleGroup, _ := cmd.Flags().GetString("rule-group")
		queryStr, _ := cmd.Flags().GetString("query")
		from, _ := cmd.Flags().GetString("from")
		to, _ := cmd.Flags().GetString("to")
		sortField, _ := cmd.Flags().GetString("sort")
		indexOverride, _ := cmd.Flags().GetString("index")

		indexPattern, schema, err := resolveAlertIndex(globalIndexer, indexOverride)
		if err != nil {
			return err
		}
		if !cmd.Flags().Changed("sort") {
			if schema == alertSchemaV5 {
				sortField = "@timestamp:desc"
			} else {
				sortField = "timestamp:desc"
			}
		}

		queryDSL := buildSearchQuery(schema, limit, level, agentID, agentName, ruleID, ruleGroup, queryStr, from, to, sortField)

		resp, err := globalIndexer.Search(indexPattern, queryDSL)
		if err != nil {
			return err
		}

		// Extract hits to return just the source documents for output
		var docs []interface{}
		for _, hit := range resp.Hits.Hits {
			docs = append(docs, hit.Source)
		}

		if len(docs) == 0 {
			mustWrite([]interface{}{})
			return nil
		}

		mustWrite(docs)
		return nil
	},
}

var alertGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get a specific alert by ID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id := args[0]
		indexOverride, _ := cmd.Flags().GetString("index")

		indexPattern, _, err := resolveAlertIndex(globalIndexer, indexOverride)
		if err != nil {
			return err
		}

		hit, err := globalIndexer.Get(indexPattern, id)
		if err != nil {
			return err
		}

		mustWrite(hit.Source)
		return nil
	},
}

var alertStatsCmd = &cobra.Command{
	Use:   "stats",
	Short: "Get aggregated alert statistics",
	RunE: func(cmd *cobra.Command, args []string) error {
		groupBy, _ := cmd.Flags().GetString("group-by")
		level, _ := cmd.Flags().GetInt("level")
		agentID, _ := cmd.Flags().GetString("agent-id")
		from, _ := cmd.Flags().GetString("from")
		to, _ := cmd.Flags().GetString("to")
		indexOverride, _ := cmd.Flags().GetString("index")

		indexPattern, schema, err := resolveAlertIndex(globalIndexer, indexOverride)
		if err != nil {
			return err
		}

		queryDSL := buildStatsQuery(schema, groupBy, level, agentID, from, to)

		resp, err := globalIndexer.Search(indexPattern, queryDSL)
		if err != nil {
			return err
		}

		if agg, ok := resp.Aggregations["stats"]; ok {
			mustWrite(agg.Buckets)
		} else {
			mustWrite([]interface{}{})
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(alertCmd)
	alertCmd.AddCommand(alertListCmd, alertGetCmd, alertStatsCmd)

	// List flags
	alertListCmd.Flags().Int("limit", 50, "maximum number of alerts to return")
	alertListCmd.Flags().Int("level", 0, "minimum rule level")
	alertListCmd.Flags().String("agent-id", "", "filter by agent ID")
	alertListCmd.Flags().String("agent-name", "", "filter by agent name")
	alertListCmd.Flags().String("rule-id", "", "filter by rule ID")
	alertListCmd.Flags().String("rule-group", "", "filter by rule group")
	alertListCmd.Flags().String("query", "", "raw Lucene query string")
	alertListCmd.Flags().String("from", "now-24h", "start time (e.g. now-1h, 2024-01-01T00:00:00Z)")
	alertListCmd.Flags().String("to", "now", "end time")
	alertListCmd.Flags().String("sort", "timestamp:desc", "sort field and direction")
	alertListCmd.Flags().String("index", "", "override index pattern (auto: v4 wazuh-alerts-4.x-*, v5 wazuh-findings-v5*)")

	// Get flags
	alertGetCmd.Flags().String("index", "", "override index pattern (auto: v4 wazuh-alerts-4.x-*, v5 wazuh-findings-v5*)")

	// Stats flags
	alertStatsCmd.Flags().String("group-by", "level", "field to group by: level, agent, rule")
	alertStatsCmd.Flags().Int("level", 0, "minimum rule level (v4 0-16; v5 mapped to severity)")
	alertStatsCmd.Flags().String("agent-id", "", "filter by agent ID")
	alertStatsCmd.Flags().String("from", "now-24h", "start time")
	alertStatsCmd.Flags().String("to", "now", "end time")
	alertStatsCmd.Flags().String("index", "", "override index pattern (auto: v4 wazuh-alerts-4.x-*, v5 wazuh-findings-v5*)")
}

// buildSearchQuery constructs an OpenSearch DSL query for alert list.
func buildSearchQuery(schema alertSchema, limit, level int, agentID, agentName, ruleID, ruleGroup, queryStr, from, to, sortField string) map[string]interface{} {
	fields := fieldsForAlertSchema(schema)
	must := []map[string]interface{}{}

	if level > 0 {
		if schema == alertSchemaV5 {
			must = append(must, map[string]interface{}{
				"terms": map[string]interface{}{
					fields.ruleLevel: v5SeveritiesAtOrAbove(level),
				},
			})
		} else {
			must = append(must, map[string]interface{}{
				"range": map[string]interface{}{
					fields.ruleLevel: map[string]interface{}{"gte": level},
				},
			})
		}
	}
	if agentID != "" {
		must = append(must, map[string]interface{}{
			"term": map[string]interface{}{fields.agentID: agentID},
		})
	}
	if agentName != "" {
		must = append(must, map[string]interface{}{
			"match": map[string]interface{}{fields.agentName: agentName},
		})
	}
	if ruleID != "" {
		must = append(must, map[string]interface{}{
			"term": map[string]interface{}{fields.ruleID: ruleID},
		})
	}
	if ruleGroup != "" {
		if schema == alertSchemaV5 {
			must = append(must, map[string]interface{}{
				"term": map[string]interface{}{fields.ruleGroup: ruleGroup},
			})
		} else {
			must = append(must, map[string]interface{}{
				"match": map[string]interface{}{fields.ruleGroup: ruleGroup},
			})
		}
	}
	if queryStr != "" {
		must = append(must, map[string]interface{}{
			"query_string": map[string]interface{}{"query": queryStr},
		})
	}

	// Time range
	must = append(must, map[string]interface{}{
		"range": map[string]interface{}{
			fields.timestamp: map[string]interface{}{
				"gte": from,
				"lte": to,
			},
		},
	})

	sortMap := map[string]interface{}{}
	parts := strings.Split(sortField, ":")
	if len(parts) == 2 {
		sortMap[normalizeAlertField(schema, parts[0])] = parts[1]
	} else {
		sortMap[normalizeAlertField(schema, sortField)] = "asc"
	}

	query := map[string]interface{}{
		"size": limit,
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": must,
			},
		},
		"sort": []map[string]interface{}{
			sortMap,
		},
	}

	return query
}

func normalizeAlertField(schema alertSchema, field string) string {
	if schema != alertSchemaV5 {
		return field
	}
	switch field {
	case "timestamp":
		return "@timestamp"
	case "agent.id":
		return "wazuh.agent.id"
	case "agent.name":
		return "wazuh.agent.name"
	case "rule.id":
		return "wazuh.rule.id"
	case "rule.level":
		return "wazuh.rule.level"
	case "rule.groups":
		return "wazuh.rule.tags"
	default:
		return field
	}
}

// buildStatsQuery constructs an OpenSearch DSL query for alert aggregations.
func buildStatsQuery(schema alertSchema, groupBy string, level int, agentID, from, to string) map[string]interface{} {
	fields := fieldsForAlertSchema(schema)
	must := []map[string]interface{}{}

	if level > 0 {
		if schema == alertSchemaV5 {
			must = append(must, map[string]interface{}{
				"terms": map[string]interface{}{
					fields.ruleLevel: v5SeveritiesAtOrAbove(level),
				},
			})
		} else {
			must = append(must, map[string]interface{}{
				"range": map[string]interface{}{
					fields.ruleLevel: map[string]interface{}{"gte": level},
				},
			})
		}
	}
	if agentID != "" {
		must = append(must, map[string]interface{}{
			"term": map[string]interface{}{fields.agentID: agentID},
		})
	}

	must = append(must, map[string]interface{}{
		"range": map[string]interface{}{
			fields.timestamp: map[string]interface{}{
				"gte": from,
				"lte": to,
			},
		},
	})

	fieldMap := map[string]string{
		"level": fields.ruleLevel,
		"agent": fields.agentName,
		"rule":  fields.ruleID,
	}

	aggField := fields.ruleLevel
	if f, ok := fieldMap[groupBy]; ok {
		aggField = f
	} else {
		aggField = normalizeAlertField(schema, groupBy)
	}

	query := map[string]interface{}{
		"size": 0,
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": must,
			},
		},
		"aggs": map[string]interface{}{
			"stats": map[string]interface{}{
				"terms": map[string]interface{}{
					"field": aggField,
					"size":  50,
				},
			},
		},
	}

	return query
}
