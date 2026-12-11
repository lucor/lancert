package api

import (
	"fmt"
	"strings"
	"time"

	"go.lucor.dev/lancert/internal/registration"
)

type growthPoint struct {
	Date  string
	Total uint64
	X     int
	Y     int
}

type growthChart struct {
	Range      string
	Since      string
	End        string
	Points     []growthPoint
	Line       string
	FirstTotal uint64
	MaxTotal   uint64
}

// registrationGrowth samples cumulative totals at the end of each chart bucket.
func registrationGrowth(daily []registration.DailyUsage, now time.Time, window string) growthChart {
	days := 0
	switch window {
	case "30":
		days = 30
	case "90":
		days = 90
	default:
		window = "all"
	}
	chart := growthChart{Range: window}
	if len(daily) == 0 {
		return chart
	}
	const dateFormat = "2006-01-02"
	first, err := time.Parse(dateFormat, daily[0].Date)
	if err != nil {
		return chart
	}
	end := now.UTC().Truncate(24 * time.Hour)
	if end.Before(first) {
		return chart
	}
	start := first
	if days > 0 {
		start = end.AddDate(0, 0, 1-days)
		if start.Before(first) {
			start = first
		}
	}
	chart.Since = first.Format(dateFormat)
	chart.End = end.Format(dateFormat)
	span := int(end.Sub(start).Hours() / 24)
	step := max(1, (span+58)/59)
	var total uint64
	index := 0
	for offset := 0; ; offset = min(offset+step, span) {
		date := start.AddDate(0, 0, offset).Format(dateFormat)
		for index < len(daily) && daily[index].Date <= date {
			total += daily[index].Hostnames
			index++
		}
		chart.Points = append(chart.Points, growthPoint{
			Date:  date,
			Total: total,
			X:     600 * offset / max(span, 1),
		})
		if offset == span {
			break
		}
	}
	var line strings.Builder
	chart.FirstTotal = chart.Points[0].Total
	chart.MaxTotal = total
	for i := range chart.Points {
		point := &chart.Points[i]
		point.Y = 150 - int(140*float64(point.Total)/float64(max(total, 1)))
		fmt.Fprintf(&line, "%d,%d ", point.X, point.Y)
	}
	chart.Line = line.String()
	return chart
}
