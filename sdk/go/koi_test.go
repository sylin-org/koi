package koi

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPublishedGrammar(t *testing.T) {
	data, err := os.ReadFile("../../docs/spec/conformance/member.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Valid   []struct{ Line string }
		Invalid []string
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Valid) == 0 || len(cases.Invalid) == 0 {
		t.Fatal("empty conformance corpus")
	}
	for _, c := range cases.Valid {
		parts := strings.Fields(c.Line)
		got, ok := ParseKOI2Preface(c.Line)
		if !ok || got.Kind != parts[1] || got.Name != parts[2] ||
			(len(parts) > 3 && got.TargetKeyID != parts[len(parts)-1]) ||
			(len(parts) == 5 && got.CallerKeyID != parts[3]) {
			t.Errorf("unexpected parse for %q", c.Line)
		}
	}
	for _, line := range cases.Invalid {
		if _, ok := ParseKOI2Preface(line); ok {
			t.Errorf("accepted invalid input %q", line)
		}
	}
}
