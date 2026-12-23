package pool

import (
	"slices"
	"time"
)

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
	Days [7]RotationDay `json:"days"`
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
