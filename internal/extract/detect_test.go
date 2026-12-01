package extract

import (
	"testing"
)

func TestDetectCloudTrail(t *testing.T) {
	got := DetectFormat([]byte(singleEvent))
	if got != "cloudtrail" {
		t.Errorf("DetectFormat(cloudtrail single) = %q, want cloudtrail", got)
	}
}

func TestDetectCloudTrailRecords(t *testing.T) {
	got := DetectFormat([]byte(recordsEnvelope))
	if got != "cloudtrail" {
		t.Errorf("DetectFormat(cloudtrail records) = %q, want cloudtrail", got)
	}
}

func TestDetectAzure(t *testing.T) {
	got := DetectFormat([]byte(azureSingleEvent))
	if got != "azure" {
		t.Errorf("DetectFormat(azure) = %q, want azure", got)
	}
}

func TestDetectGCP(t *testing.T) {
	got := DetectFormat([]byte(gcpSingleEntry))
	if got != "gcp" {
		t.Errorf("DetectFormat(gcp) = %q, want gcp", got)
	}
}

func TestDetectOCSF(t *testing.T) {
	got := DetectFormat([]byte(ocsfSingleEvent))
	if got != "ocsf" {
		t.Errorf("DetectFormat(ocsf) = %q, want ocsf", got)
	}
}

func TestDetectAzureRecordsEnvelope(t *testing.T) {
	got := DetectFormat([]byte(azureRecordsEnvelope))
	if got != "azure" {
		t.Errorf("DetectFormat(azure records) = %q, want azure", got)
	}
}

func TestDetectDockerGovernance(t *testing.T) {
	got := DetectFormat([]byte(`{"audit_event_id":"a1b2c3","category":"AUDIT_CATEGORY_EVALUATION","decision":"deny","action_type":"filesystem_access"}`))
	if got != "docker" {
		t.Errorf("DetectFormat(docker governance) = %q, want docker", got)
	}
}

func TestAutoDetectDockerGovernance(t *testing.T) {
	events, err := AutoDetect([]byte(`{"audit_event_id":"a1b2c3","timestamp":"2026-11-21T14:32:01Z","category":"AUDIT_CATEGORY_EVALUATION","decision":"deny","action_type":"filesystem_access","resource_id":"/etc/passwd","username":"dev-agent-1"}`))
	if err != nil {
		t.Fatalf("AutoDetect(docker) error: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Operation != "docker.evaluation:filesystem_access" {
		t.Errorf("Operation = %q, want docker.evaluation:filesystem_access", events[0].Operation)
	}
}

func TestDetectUnknown(t *testing.T) {
	got := DetectFormat([]byte(`{"random": "json"}`))
	if got != "unknown" {
		t.Errorf("DetectFormat(unknown) = %q, want unknown", got)
	}
}

func TestAutoDetectCloudTrail(t *testing.T) {
	events, err := AutoDetect([]byte(singleEvent))
	if err != nil {
		t.Fatalf("AutoDetect() error: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	assertEqual(t, "Operation", events[0].Operation, "RunInstances")
}

func TestAutoDetectUnknown(t *testing.T) {
	_, err := AutoDetect([]byte(`{"random": "json"}`))
	if err == nil {
		t.Error("expected error for unknown format")
	}
}
