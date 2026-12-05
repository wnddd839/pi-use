package pool

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const tokenFileFormat = "pi-codex-tokens"

// ErrInvalidTokenFile means the input is not a supported login-state export.
var ErrInvalidTokenFile = errors.New("expected a pi-codex-tokens JSON file (version 1)")

// ErrUseTokenImport tells the admin handler to apply the migration rules.
var ErrUseTokenImport = errors.New("login-state file requires token import")

// ErrIncompleteAccount indicates a specifically requested account lacks
// required OAuth credentials for portable login-state export.
var ErrIncompleteAccount = errors.New("account credentials are incomplete for login-state export")

type tokenFile struct {
	Format   string        `json:"format"`
	Version  int           `json:"version"`
	Accounts []tokenRecord `json:"accounts"`
}

// Only portable account identity and credentials belong in this file.
type tokenRecord struct {
	ID               string    `json:"id"`
	Label            string    `json:"label"`
	Email            string    `json:"email,omitempty"`
	Subject          string    `json:"sub,omitempty"`
	Name             string    `json:"name,omitempty"`
	ChatGPTAccountID string    `json:"chatgptAccountId,omitempty"`
	ClientID         string    `json:"clientId"`
	AccessToken      string    `json:"accessToken"`
	RefreshToken     string    `json:"refreshToken"`
	IDToken          string    `json:"idToken,omitempty"`
	Scope            string    `json:"scope,omitempty"`
	TokenExpiresAt   time.Time `json:"tokenExpiresAt"`
	WebSessionToken  string    `json:"webSessionToken,omitempty"`
	WebAccountID     string    `json:"webAccountId,omitempty"`
}

func (r tokenRecord) complete() bool {
	return strings.TrimSpace(r.ClientID) != "" && strings.TrimSpace(r.AccessToken) != "" &&
		strings.TrimSpace(r.RefreshToken) != "" && !r.TokenExpiresAt.IsZero()
}

// ExportTokens creates a login-state backup for all complete accounts without
// per-instance settings.
func (p *Pool) ExportTokens() ([]byte, error) {
	return p.ExportTokensFor()
}

// ExportTokensFor creates a login-state backup for either all complete accounts
// (when ids is empty) or the requested account IDs.
func (p *Pool) ExportTokensFor(ids ...string) ([]byte, error) {
	accounts, err := p.selectAccountsForExport(ids)
	if err != nil {
		return nil, err
	}
	filtered := len(ids) > 0
	file := tokenFile{Format: tokenFileFormat, Version: 1, Accounts: []tokenRecord{}}
	for _, a := range accounts {
		record := tokenRecord{
			ID: a.ID, Label: a.Label, Email: a.Email, Subject: a.Subject, Name: a.Name,
			ChatGPTAccountID: a.ChatGPTAccountID, ClientID: a.ClientID, AccessToken: a.AccessToken,
			RefreshToken: a.RefreshToken, IDToken: a.IDToken, Scope: a.Scope, TokenExpiresAt: a.TokenExpiresAt,
			WebSessionToken: a.WebSessionToken, WebAccountID: a.WebAccountID,
		}
		if record.complete() {
			file.Accounts = append(file.Accounts, record)
		} else if filtered {
			return nil, ErrIncompleteAccount
		}
	}
	return json.MarshalIndent(file, "", "  ")
}

// ImportTokens adds new accounts disabled and never overwrites destination
// accounts, which may already have rotated the refresh token.
func (p *Pool) ImportTokens(raw []byte) (ImportResult, error) {
	var file tokenFile
	if err := json.Unmarshal(raw, &file); err != nil || file.Format != tokenFileFormat || file.Version != 1 || file.Accounts == nil {
		return ImportResult{}, ErrInvalidTokenFile
	}
	var result ImportResult
	for _, r := range file.Accounts {
		if !r.complete() {
			result.Skipped++
			continue
		}
		exists, err := p.mergeImported(Account{
			ID: r.ID, Label: r.Label, Email: r.Email, Subject: r.Subject, Name: r.Name,
			ChatGPTAccountID: r.ChatGPTAccountID, ClientID: r.ClientID, AccessToken: r.AccessToken,
			RefreshToken: r.RefreshToken, IDToken: r.IDToken, Scope: r.Scope, TokenExpiresAt: r.TokenExpiresAt,
			WebSessionToken: r.WebSessionToken, WebAccountID: r.WebAccountID,
		}, map[string]any{"enabled": false}, true)
		if err != nil {
			return result, err
		}
		if exists {
			result.Skipped++
		} else {
			result.Added++
		}
	}
	return result, nil
}
