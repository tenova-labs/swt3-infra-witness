package extract

import (
	"testing"
)

func TestParseDockerGovernance_EvaluationDeny(t *testing.T) {
	data := []byte(`{"audit_event_id":"a1b2c3","timestamp":"2026-11-21T14:32:01Z","schema_version":"1.0","category":"AUDIT_CATEGORY_EVALUATION","decision":"deny","deny_reason":"workspace_boundary_violation","action_type":"filesystem_access","resource_id":"/etc/passwd","username":"dev-agent-1","org_name":"acme-corp","audit_session_id":"sess-1"}`)
	events, err := ParseDockerGovernance(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	e := events[0]
	if e.Operation != "docker.evaluation:filesystem_access" {
		t.Errorf("operation = %q, want docker.evaluation:filesystem_access", e.Operation)
	}
	if e.Actor != "dev-agent-1" {
		t.Errorf("actor = %q, want dev-agent-1", e.Actor)
	}
	if e.Resource != "/etc/passwd" {
		t.Errorf("resource = %q, want /etc/passwd", e.Resource)
	}
	if e.Status != "Deny:workspace_boundary_violation" {
		t.Errorf("status = %q, want Deny:workspace_boundary_violation", e.Status)
	}
	if e.Time != "2026-11-21T14:32:01Z" {
		t.Errorf("time = %q, want 2026-11-21T14:32:01Z", e.Time)
	}
	if e.ActivityType != ActivityRead {
		t.Errorf("activityType = %d, want %d (ActivityRead)", e.ActivityType, ActivityRead)
	}
	if e.EventID != "a1b2c3" {
		t.Errorf("eventID = %q, want a1b2c3", e.EventID)
	}
}

func TestParseDockerGovernance_EvaluationAllow(t *testing.T) {
	data := []byte(`{"audit_event_id":"d4e5f6","timestamp":"2026-11-21T14:33:00Z","category":"AUDIT_CATEGORY_EVALUATION","decision":"allow","action_type":"network_access","resource_id":"api.github.com:443","username":"dev-agent-2","org_name":"acme-corp"}`)
	events, err := ParseDockerGovernance(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	e := events[0]
	if e.Operation != "docker.evaluation:network_access" {
		t.Errorf("operation = %q, want docker.evaluation:network_access", e.Operation)
	}
	if e.Status != "Success" {
		t.Errorf("status = %q, want Success", e.Status)
	}
}

func TestParseDockerGovernance_ManagementSession(t *testing.T) {
	data := []byte(`{"audit_event_id":"g7h8i9","timestamp":"2026-11-21T14:30:00Z","category":"AUDIT_CATEGORY_MANAGEMENT","action_type":"session_start","resource_id":"","username":"dev-agent-1","org_name":"acme-corp","audit_session_id":"sess-1"}`)
	events, err := ParseDockerGovernance(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	e := events[0]
	if e.Operation != "docker.management:session_start" {
		t.Errorf("operation = %q, want docker.management:session_start", e.Operation)
	}
	if e.ActivityType != ActivityUpdate {
		t.Errorf("activityType = %d, want %d (ActivityUpdate)", e.ActivityType, ActivityUpdate)
	}
	if e.Status != "Success" {
		t.Errorf("status = %q, want Success (management events default to Success)", e.Status)
	}
}

func TestParseDockerGovernance_Array(t *testing.T) {
	data := []byte(`[
		{"audit_event_id":"ev1","timestamp":"2026-11-21T14:32:01Z","category":"AUDIT_CATEGORY_EVALUATION","decision":"deny","action_type":"filesystem_access","resource_id":"/etc/shadow","username":"agent-a"},
		{"audit_event_id":"ev2","timestamp":"2026-11-21T14:32:02Z","category":"AUDIT_CATEGORY_EVALUATION","decision":"allow","action_type":"filesystem_access","resource_id":"/workspace/src/main.py","username":"agent-a"}
	]`)
	events, err := ParseDockerGovernance(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	if events[0].Status != "Deny" {
		t.Errorf("events[0].status = %q, want Deny", events[0].Status)
	}
	if events[1].Status != "Success" {
		t.Errorf("events[1].status = %q, want Success", events[1].Status)
	}
}

func TestParseDockerGovernance_MissingEventID(t *testing.T) {
	data := []byte(`{"category":"AUDIT_CATEGORY_EVALUATION","decision":"allow"}`)
	_, err := ParseDockerGovernance(data)
	if err == nil {
		t.Error("expected error for record without audit_event_id")
	}
}

func TestParseDockerGovernance_InvalidJSON(t *testing.T) {
	data := []byte(`not json`)
	_, err := ParseDockerGovernance(data)
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestParseDockerGovernance_AgentFallback(t *testing.T) {
	data := []byte(`{"audit_event_id":"ev3","timestamp":"2026-11-21T14:35:00Z","category":"AUDIT_CATEGORY_EXECUTION","action_type":"tool_call","resource_id":"github.create_issue","agent":"claude-code-v4"}`)
	events, err := ParseDockerGovernance(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	e := events[0]
	if e.Actor != "claude-code-v4" {
		t.Errorf("actor = %q, want claude-code-v4 (agent fallback when username empty)", e.Actor)
	}
	if e.ActivityType != ActivityCreate {
		t.Errorf("activityType = %d, want %d (ActivityCreate for EXECUTION)", e.ActivityType, ActivityCreate)
	}
}

func TestIsDockerGovernance(t *testing.T) {
	tests := []struct {
		name string
		data string
		want bool
	}{
		{"valid", `{"audit_event_id":"a1","category":"AUDIT_CATEGORY_EVALUATION"}`, true},
		{"swt3 telemetry", `{"model":"gpt-4","tokens_in":500}`, false},
		{"otel span", `{"traceId":"abc","spanId":"def"}`, false},
		{"empty", `{}`, false},
		{"partial", `{"audit_event_id":"a1"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsDockerGovernance([]byte(tt.data))
			if got != tt.want {
				t.Errorf("IsDockerGovernance(%s) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}
