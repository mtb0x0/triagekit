package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// fixtureCase models only the normalized fields consumed by the example rule.
// These are synthetic strings, not commands to execute or real SIEM records.
type fixtureCase struct {
	Name        string            `yaml:"name"`
	Event       map[string]string `yaml:"event"`
	ExpectMatch *bool             `yaml:"expect_match"`
}

func TestSyntheticEncodedPowerShellDetection(t *testing.T) {
	ruleData, err := os.ReadFile("rules/windows/process_creation/suspicious_encoded_powershell.yml")
	if err != nil {
		t.Fatal(err)
	}
	var rule SigmaRule
	if err := yaml.Unmarshal(ruleData, &rule); err != nil {
		t.Fatal(err)
	}

	fixtureData, err := os.ReadFile("testdata/encoded-powershell.yml")
	if err != nil {
		t.Fatal(err)
	}
	var cases []fixtureCase
	if err := yaml.Unmarshal(fixtureData, &cases); err != nil {
		t.Fatal(err)
	}
	var matches, nonMatches int
	seen := make(map[string]bool, len(cases))
	for _, tc := range cases {
		if tc.Name == "" || tc.ExpectMatch == nil || tc.Event == nil || seen[tc.Name] {
			t.Fatalf("invalid or duplicate fixture: %#v", tc)
		}
		seen[tc.Name] = true
		if *tc.ExpectMatch {
			matches++
		} else {
			nonMatches++
		}
		t.Run(tc.Name, func(t *testing.T) {
			actual, err := matchesFixture(rule.Detection, tc.Event)
			if err != nil {
				t.Fatal(err)
			}
			if actual != *tc.ExpectMatch {
				t.Errorf("match = %t, want %t", actual, *tc.ExpectMatch)
			}
		})
	}
	if matches == 0 || nonMatches == 0 {
		t.Fatal("fixture suite must contain both expected matches and non-matches")
	}
	t.Logf("evaluated %d synthetic fixtures (%d expected matches, %d expected non-matches)", len(cases), matches, nonMatches)
}

// matchesFixture is a deliberately small test oracle for the included rule.
// It evaluates all-of-selection_* with AND across selections/fields and OR
// across each field's alternatives, using case-insensitive, literal string
// matching. It reads the actual rule so an accidental logic change can fail a
// fixture. This is not a general Sigma interpreter; anything outside this
// explicitly supported subset fails the test instead of silently passing.
func matchesFixture(detection map[string]any, event map[string]string) (bool, error) {
	if detection["condition"] != "all of selection_*" {
		return false, fmt.Errorf("unsupported fixture condition: %v", detection["condition"])
	}
	matched := true
	selections := 0
	for name, value := range detection {
		if name == "condition" {
			continue
		}
		if !strings.HasPrefix(name, "selection_") {
			return false, fmt.Errorf("unsupported fixture selector: %s", name)
		}
		selection, ok := value.(map[string]any)
		if !ok || len(selection) == 0 {
			return false, fmt.Errorf("fixture selector must be a nonempty mapping: %s", name)
		}
		selections++
		for key, raw := range selection {
			field, modifier, ok := strings.Cut(key, "|")
			if !ok || field == "" || (modifier != "contains" && modifier != "endswith") {
				return false, fmt.Errorf("unsupported fixture field or modifier: %s", key)
			}
			alternatives, ok := raw.([]any)
			if !ok || len(alternatives) == 0 {
				return false, fmt.Errorf("fixture field must have a nonempty list: %s", key)
			}
			actual, present := event[field]
			actual = strings.ToLower(actual)
			fieldMatched := false
			for _, alternative := range alternatives {
				literal, ok := alternative.(string)
				if !ok || literal == "" || strings.ContainsAny(literal, "*?") {
					return false, fmt.Errorf("only nonempty literal fixture patterns supported: %s", key)
				}
				literal = strings.ToLower(literal)
				if !present {
					continue
				}
				switch modifier {
				case "contains":
					fieldMatched = fieldMatched || strings.Contains(actual, literal)
				case "endswith":
					fieldMatched = fieldMatched || strings.HasSuffix(actual, literal)
				}
			}
			matched = matched && fieldMatched
		}
	}
	if selections == 0 {
		return false, fmt.Errorf("no fixture selectors")
	}
	return matched, nil
}

func TestFixtureOracleRejectsUnsupportedSyntax(t *testing.T) {
	cases := []map[string]any{
		{"condition": "selection"},
		{"condition": "all of selection_*"},
		{"condition": "all of selection_*", "selection_a": map[string]any{"Image|re": []any{"foo"}}},
		{"condition": "all of selection_*", "selection_a": map[string]any{"Image|endswith": []any{"*foo"}}},
	}
	for _, detection := range cases {
		if _, err := matchesFixture(detection, nil); err == nil {
			t.Errorf("unsupported syntax did not fail: %#v", detection)
		}
	}
}
