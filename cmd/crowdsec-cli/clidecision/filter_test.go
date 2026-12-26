package clidecision

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func TestFilterDecisions(t *testing.T) {
	newAlert := func(scopeValues ...string) *models.Alert {
		alert := &models.Alert{}
		for i := 0; i < len(scopeValues); i += 2 {
			alert.Decisions = append(alert.Decisions, &models.Decision{Scope: &scopeValues[i], Value: &scopeValues[i+1]})
		}

		return alert
	}

	tests := []struct {
		name      string
		values    []string
		contained bool
		expected  [][]string
	}{
		{
			name:   "no filter",
			values: []string{"", ""},
			expected: [][]string{
				{"1.2.3.4", "1.2.3.0/24", "9.9.9.9", "1.2.3.4"},
				{"2001:db8::1", "2001:db8::/64", "2001:db8:0:1::1", "0:0:102:304::"},
				{"1.2.3.4"},
			},
		},
		{
			name:     "ipv4, with the range that covers it",
			values:   []string{"1.2.3.4"},
			expected: [][]string{{"1.2.3.4", "1.2.3.0/24"}, {"1.2.3.4"}},
		},
		{
			name:     "ipv4, last address of a range",
			values:   []string{"1.2.3.255"},
			expected: [][]string{{"1.2.3.0/24"}},
		},
		{
			name:     "ipv4, just after a range",
			values:   []string{"1.2.4.0"},
			expected: [][]string{},
		},
		{
			name:     "ipv4 range",
			values:   []string{"1.2.3.0/25"},
			expected: [][]string{{"1.2.3.0/24"}},
		},
		{
			name:      "ipv4 range, contained",
			values:    []string{"1.2.0.0/16"},
			contained: true,
			expected:  [][]string{{"1.2.3.4", "1.2.3.0/24"}, {"1.2.3.4"}},
		},
		{
			name:     "ipv6, not the next /64",
			values:   []string{"2001:db8::1"},
			expected: [][]string{{"2001:db8::1", "2001:db8::/64"}},
		},
		{
			name:     "ipv6, with a suffix above all the others",
			values:   []string{"2001:db8::ffff:ffff:ffff:ffff"},
			expected: [][]string{{"2001:db8::/64"}},
		},
		{
			name:      "ipv6 range, contained",
			values:    []string{"2001:db8::/48"},
			contained: true,
			expected:  [][]string{{"2001:db8::1", "2001:db8::/64", "2001:db8:0:1::1"}},
		},
		{
			name:     "ip and range must both match",
			values:   []string{"1.2.3.4", "1.2.3.0/24"},
			expected: [][]string{{"1.2.3.0/24"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			alerts := models.GetAlertsResponse{
				newAlert("Ip", "1.2.3.4", "Range", "1.2.3.0/24", "Ip", "9.9.9.9", "username", "1.2.3.4"),
				newAlert("Ip", "2001:db8::1", "Range", "2001:db8::/64", "Ip", "2001:db8:0:1::1", "Ip", "0:0:102:304::"),
				newAlert("ip", "1.2.3.4"),
			}

			filtered, err := filterDecisions(alerts, tc.contained, tc.values...)
			require.NoError(t, err)

			got := make([][]string, 0, len(filtered))

			for _, alert := range filtered {
				values := make([]string, 0, len(alert.Decisions))
				for _, d := range alert.Decisions {
					values = append(values, *d.Value)
				}

				got = append(got, values)
			}

			require.Equal(t, tc.expected, got)
		})
	}
}
