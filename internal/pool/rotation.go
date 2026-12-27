package pool

import (
	"slices"
	"time"
)

const usageBucketWidth = 5 * time.Minute
const usageBucketCount = int64(5 * time.Hour / usageBucketWidth)

type RecentUsage struct {
	Tokens    int64 `json:"tokens"`
	Completed int64 `json:"completed"`
}

type usageBucket struct {
	Slot int64 `json:"slot"`
	RecentUsage
}

func usageSlot(now time.Time) int64 {
	return now.Unix() / int64(usageBucketWidth/time.Second)
}

func (account *Account) recordRecentUsage(now time.Time, inputTokens, outputTokens int64) {
	slot := usageSlot(now)
	last := len(account.UsageBuckets) - 1
	if last < 0 || account.UsageBuckets[last].Slot != slot {
		account.UsageBuckets = slices.DeleteFunc(account.UsageBuckets, func(bucket usageBucket) bool {
			return bucket.Slot <= slot-usageBucketCount || bucket.Slot >= slot
		})
		account.UsageBuckets = append(account.UsageBuckets, usageBucket{Slot: slot})
		last = len(account.UsageBuckets) - 1
	}
	bucket := &account.UsageBuckets[last]
	bucket.Completed++
	bucket.Tokens += max(inputTokens, 0) + max(outputTokens, 0)
}

func (account *Account) recentUsage(slot int64) RecentUsage {
	var usage RecentUsage
	for _, bucket := range account.UsageBuckets {
		if bucket.Slot > slot-usageBucketCount && bucket.Slot <= slot {
			usage.Tokens += bucket.Tokens
			usage.Completed += bucket.Completed
		}
	}
	return usage
}

type RotationCounts struct {
	Rounds       int64     `json:"rounds"`
	Switches     int64     `json:"switches"`
	Completed    int64     `json:"completed"`
	InputTokens  int64     `json:"inputTokens"`
	OutputTokens int64     `json:"outputTokens"`
	LastLimitAt  time.Time `json:"lastLimitAt,omitzero"`
}

type RotationDay struct {
	Date string `json:"date"`
	RotationCounts
}

type RotationSummary struct {
	RotationCounts
	Days     [7]RotationDay `json:"days"`
	Recent5h RecentUsage    `json:"recent5h"`
}

func (account *Account) rotationToday(now time.Time) *RotationCounts {
	date := now.Format(time.DateOnly)
	for index := range account.RotationDays {
		if account.RotationDays[index].Date == date {
			return &account.RotationDays[index].RotationCounts
		}
	}
	first := now.AddDate(0, 0, -6).Format(time.DateOnly)
	account.RotationDays = slices.DeleteFunc(account.RotationDays, func(day RotationDay) bool {
		return day.Date < first || day.Date > date
	})
	account.RotationDays = append(account.RotationDays, RotationDay{Date: date})
	return &account.RotationDays[len(account.RotationDays)-1].RotationCounts
}

func (account AccountSnapshot) RotationSummary(now time.Time) RotationSummary {
	var summary RotationSummary
	summary.Recent5h = account.recentUsage(usageSlot(now))
	for index := range summary.Days {
		date := now.AddDate(0, 0, index-6).Format(time.DateOnly)
		summary.Days[index].Date = date
		for _, day := range account.RotationDays {
			if day.Date != date {
				continue
			}
			summary.Days[index] = day
			summary.Rounds += day.Rounds
			summary.Switches += day.Switches
			summary.Completed += day.Completed
			summary.InputTokens += day.InputTokens
			summary.OutputTokens += day.OutputTokens
			if day.LastLimitAt.After(summary.LastLimitAt) {
				summary.LastLimitAt = day.LastLimitAt
			}
			break
		}
	}
	return summary
}

func (p *Pool) RecordSwitch(from, to string) {
	if from == "" || from == to {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if account := p.accounts[from]; account != nil {
		account.rotationToday(p.now()).Switches++
	}
}
