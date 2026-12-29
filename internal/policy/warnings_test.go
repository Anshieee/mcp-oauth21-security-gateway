package policy

import (
	"strings"
	"testing"
)

func TestWarningsDenyRuleArgumentLimits(t *testing.T) {
	rawWarn := []byte(`{
  "version": "1.0",
  "agents": [
    {
      "id": "bot-1",
      "subject": "agent:bot-1",
      "scopes": ["billing:write"],
      "roles": ["operator"]
    }
  ],
  "tools": {
    "billing.refund": {
      "requiredScopes": ["billing:write"],
      "rules": [
        {
          "id": "allow-all",
          "effect": "allow"
        },
        {
          "id": "deny-large",
          "effect": "deny",
          "when": {
            "all": [
              { "attribute": "arguments.currency", "operator": "equals", "value": "USD" },
              { "attribute": "arguments.amount", "operator": "greaterThan", "value": 500 }
            ]
          }
        },
        {
          "id": "deny-small",
          "effect": "deny",
          "when": {
            "any": [
              { "attribute": "arguments.amount", "operator": "lessThan", "value": 1 }
            ]
          }
        }
      ]
    }
  }
}`)

	p, err := Load(rawWarn)
	if err != nil {
		t.Fatalf("Load warning policy: %v", err)
	}
	warnings := p.Warnings()
	if len(warnings) != 2 {
		t.Fatalf("got %d warnings %v, want 2", len(warnings), warnings)
	}
	wantLarge := `warning: tool "billing.refund", rule "deny-large": a limit in a deny rule does not apply to text or a missing value, put it into the allow rule`
	if warnings[0] != wantLarge {
		t.Errorf("warning[0] = %q, want %q", warnings[0], wantLarge)
	}
	if !strings.Contains(warnings[1], `rule "deny-small"`) {
		t.Errorf("warning[1] = %q, want deny-small warning", warnings[1])
	}

	rawClean := []byte(`{
  "version": "1.0",
  "agents": [
    {
      "id": "bot-1",
      "subject": "agent:bot-1",
      "scopes": ["billing:write"],
      "roles": ["operator"]
    }
  ],
  "tools": {
    "billing.refund": {
      "requiredScopes": ["billing:write"],
      "rules": [
        {
          "id": "allow-bounded",
          "effect": "allow",
          "when": {
            "all": [
              { "attribute": "arguments.amount", "operator": "lessThan", "value": 500 }
            ]
          }
        },
        {
          "id": "deny-usd",
          "effect": "deny",
          "when": {
            "attribute": "arguments.currency", "operator": "equals", "value": "USD"
          }
        }
      ]
    }
  }
}`)

	cleanPolicy, err := Load(rawClean)
	if err != nil {
		t.Fatalf("Load clean policy: %v", err)
	}
	if got := cleanPolicy.Warnings(); len(got) != 0 {
		t.Fatalf("expected no warnings for clean policy, got %v", got)
	}
}
