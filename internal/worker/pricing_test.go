package worker

import (
	"math"
	"testing"

	"scrutineer/internal/db"

	"github.com/alpha-omega-security/harness"
)

func TestCostFromUsage_gpt6Family(t *testing.T) {
	usage := Usage{
		InputTokens:      1_000_000,
		OutputTokens:     1_000_000,
		CacheReadTokens:  100_000,
		CacheWriteTokens: 200_000,
	}
	for _, tt := range []struct {
		models []string
		want   float64
	}{
		{[]string{modelGPT6AstraID, "openai/gpt-6-astra[1m]"}, 59.60},
		{[]string{modelGPT6SolID, "openai/gpt-6-sol[1m]"}, 11.92},
		{[]string{modelGPT6LunaID, "openai/gpt-6-luna[1m]"}, 0.596},
	} {
		for _, model := range tt.models {
			if got := CostFromUsage(model, usage); math.Abs(got-tt.want) > 1e-9 {
				t.Errorf("CostFromUsage(%q) = %v, want %v", model, got, tt.want)
			}
		}
	}
}

func TestCostFromUsage_gpt56SolAndDaybreakBasePricing(t *testing.T) {
	tests := []struct {
		name  string
		usage Usage
		want  float64
	}{
		{"uncached input", Usage{InputTokens: 100_000}, 0.40},
		{"output", Usage{OutputTokens: 10_000}, 0.20},
		{"cache reads", Usage{InputTokens: 100_000, CacheReadTokens: 100_000}, 0.04},
		{"cache writes", Usage{InputTokens: 100_000, CacheWriteTokens: 100_000}, 0.50},
		{"standard scan", Usage{InputTokens: 100_000, OutputTokens: 10_000}, 0.60},
		{"mixed", Usage{InputTokens: 100_000, OutputTokens: 10_000, CacheReadTokens: 10_000, CacheWriteTokens: 20_000}, 0.584},
	}
	for _, model := range []struct{ name, id string }{
		{"sol", modelGPT56SolID},
		{"sol_normalized", "openai/gpt-5.6-sol[1m]"},
		{"daybreak", modelDaybreakBlueID},
		{"daybreak_normalized", "openai/gpt-daybreak-blue-latest[1m]"},
	} {
		t.Run(model.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					if got := CostFromUsage(model.id, tt.usage); math.Abs(got-tt.want) > 1e-9 {
						t.Errorf("CostFromUsage(%q, %+v) = %v, want %v", model.id, tt.usage, got, tt.want)
					}
				})
			}
		})
	}
}

func TestCostFromUsage_delegatesOtherModels(t *testing.T) {
	usage := Usage{InputTokens: 100_000, OutputTokens: 10_000, CacheReadTokens: 10_000, CacheWriteTokens: 20_000}
	if got := CostFromUsage("unknown", usage); got != 0 {
		t.Errorf("unknown model cost = %v, want 0", got)
	}
	const model = "anthropic/claude-sonnet-4-6[1m]"
	if got, want := CostFromUsage(model, usage), harness.CostFromUsage(model, usage); got != want {
		t.Errorf("CostFromUsage(%q) = %v, want Harness cost %v", model, got, want)
	}
}

// TestCostFromUsage_gpt52KeepsItsRate covers the price harness v0.1.22 dropped:
// a configured gpt-5.2 scan must not fall back to $0.
func TestCostFromUsage_gpt52KeepsItsRate(t *testing.T) {
	cases := []struct {
		name  string
		usage Usage
		want  float64
	}{
		{"input and output", Usage{InputTokens: 1000, OutputTokens: 100}, 0.00315},
		// Cache writes bill at the input rate, as harness v0.1.21 did.
		{"cache read and write", Usage{InputTokens: 1000, CacheReadTokens: 200, CacheWriteTokens: 100, OutputTokens: 100}, 0.002835},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CostFromUsage("gpt-5.2", tc.usage); math.Abs(got-tc.want) > 1e-12 {
				t.Errorf("CostFromUsage = %.7f, want %.7f", got, tc.want)
			}
		})
	}
}

func TestRecordScanResult_pricesGPT52WhenBackendOmitsCost(t *testing.T) {
	scan := &db.Scan{Model: "gpt-5.2"}
	e := (&Worker{}).recordScanResult(scan, Event{Kind: KindResult, Usage: Usage{InputTokens: 1000, OutputTokens: 100}})
	if math.Abs(e.CostUSD-0.00315) > 1e-12 || math.Abs(scan.CostUSD-0.00315) > 1e-12 {
		t.Errorf("event cost %.7f, scan cost %.7f, want 0.0031500", e.CostUSD, scan.CostUSD)
	}
}
