// Package extract: Docker AI Governance audit log parser for tail mode.
// Accepts the JSONL schema documented at:
//   https://docs.docker.com/ai/sandboxes/governance/audit/record-reference
//
// Maps Docker governance audit records (sandbox policy decisions, MCP tool
// evaluations, session lifecycle events) into CanonicalEvent for the standard
// witness pipeline. Raw prompts/completions are never present in Docker audit
// records (metadata only by design).
//
// Zero external dependencies: encoding/json + fmt only.
package extract

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DockerGovernanceRecord represents a single Docker AI Governance audit record.
// Fields are drawn from the documented schema at docs.docker.com.
type DockerGovernanceRecord struct {
	AuditEventID   string `json:"audit_event_id"`
	Timestamp      string `json:"timestamp"`
	SchemaVersion  string `json:"schema_version"`
	Category       string `json:"category"`
	Decision       string `json:"decision"`
	DenyReason     string `json:"deny_reason"`
	ActionType     string `json:"action_type"`
	ResourceID     string `json:"resource_id"`
	Username       string `json:"username"`
	UserEmail      string `json:"user_email"`
	OrgID          string `json:"org_id"`
	OrgName        string `json:"org_name"`
	AuditSessionID string `json:"audit_session_id"`
	Hostname       string `json:"hostname"`
	OS             string `json:"os"`
	AppVersion     string `json:"app_version"`
	ClientName     string `json:"client_name"`
	Agent          string `json:"agent"`
}

// ParseDockerGovernance parses one or more Docker AI Governance audit records.
// Accepts a single JSON object or a JSON array.
func ParseDockerGovernance(data []byte) ([]CanonicalEvent, error) {
	data = trimBOM(data)

	var records []DockerGovernanceRecord
	if err := json.Unmarshal(data, &records); err != nil {
		var single DockerGovernanceRecord
		if err2 := json.Unmarshal(data, &single); err2 != nil {
			return nil, fmt.Errorf("docker governance: not a valid JSON object or array: %w", err2)
		}
		records = []DockerGovernanceRecord{single}
	}

	var events []CanonicalEvent
	for _, r := range records {
		if r.AuditEventID == "" {
			continue
		}
		e := CanonicalEvent{
			Operation:    dockerOperation(r.Category, r.ActionType),
			Actor:        dockerActor(r.Username, r.Agent),
			Resource:     r.ResourceID,
			Time:         normalizeTimestamp(r.Timestamp),
			Status:       dockerStatus(r.Decision, r.DenyReason),
			Region:       "",
			ActivityType: dockerActivityType(r.Category),
			EventID:      r.AuditEventID,
		}
		events = append(events, e)
	}

	if len(events) == 0 {
		return nil, fmt.Errorf("docker governance: no valid records with audit_event_id")
	}
	return events, nil
}

// IsDockerGovernance checks if JSON data looks like a Docker governance audit record.
func IsDockerGovernance(data []byte) bool {
	return containsKeys(data, "audit_event_id", "category")
}

// dockerOperation maps the audit category and action_type to an operation string.
func dockerOperation(category, actionType string) string {
	cat := strings.TrimPrefix(category, "AUDIT_CATEGORY_")
	cat = strings.ToLower(cat)
	if actionType != "" {
		return fmt.Sprintf("docker.%s:%s", cat, actionType)
	}
	return fmt.Sprintf("docker.%s", cat)
}

// dockerActor prefers the username; falls back to agent identifier.
func dockerActor(username, agent string) string {
	if username != "" {
		return username
	}
	if agent != "" {
		return agent
	}
	return "unknown"
}

// dockerStatus normalizes the decision field.
// For governance, a "deny" decision means the boundary held -- the policy worked.
// Status is preserved as-is for the witness pipeline to record.
func dockerStatus(decision, denyReason string) string {
	switch strings.ToLower(decision) {
	case "allow":
		return "Success"
	case "deny":
		if denyReason != "" {
			return fmt.Sprintf("Deny:%s", denyReason)
		}
		return "Deny"
	default:
		return "Success"
	}
}

// dockerActivityType maps Docker audit categories to OCSF activity types.
func dockerActivityType(category string) int {
	switch category {
	case "AUDIT_CATEGORY_EVALUATION":
		return ActivityRead
	case "AUDIT_CATEGORY_MANAGEMENT":
		return ActivityUpdate
	case "AUDIT_CATEGORY_EXECUTION":
		return ActivityCreate
	default:
		return ActivityOther
	}
}
