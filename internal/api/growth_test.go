package api

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.lucor.dev/lancert/internal/registration"
)

func TestRegistrationGrowthKeepsTotalsAcrossRanges(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	daily := []registration.DailyUsage{
		{Date: "2020-01-01", Hostnames: 2},
		{Date: "2026-11-30", Hostnames: 3},
		{Date: "2026-12-31", Hostnames: 4},
		{Date: "2027-01-01", Hostnames: 10},
	}
	for _, tc := range []struct {
		window string
		start  string
		total  uint64
	}{
		{"", "2020-01-01", 2},
		{"90", "2026-10-03", 2},
		{"30", "2026-12-02", 5},
	} {
		t.Run(tc.start, func(t *testing.T) {
			chart := registrationGrowth(daily, now, tc.window)
			require.Equal(t, "2020-01-01", chart.Since)
			require.LessOrEqual(t, len(chart.Points), 60)
			require.Equal(t, tc.start, chart.Points[0].Date)
			require.Equal(t, tc.total, chart.Points[0].Total)
			last := chart.Points[len(chart.Points)-1]
			require.Equal(t, "2026-12-31", last.Date)
			require.Equal(t, uint64(9), last.Total)
			for i := 1; i < len(chart.Points); i++ {
				require.GreaterOrEqual(t, chart.Points[i].Total, chart.Points[i-1].Total)
			}
		})
	}
	require.Empty(t, registrationGrowth(nil, now, "all").Points)
	chart := registrationGrowth(daily[2:], now, "90")
	require.Len(t, chart.Points, 1)
	require.Equal(t, uint64(4), chart.Points[0].Total)
}
