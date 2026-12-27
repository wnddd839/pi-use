// Package apikeys stores admin-created sub API keys, each limited to an
// ordered subset of pool accounts with its own account-selection strategy.
package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"pi-codex/internal/atomicwrite"
	"pi-codex/internal/config"
	"pi-codex/internal/pool"
)

// ErrNotFound means no sub key has the requested id.
var ErrNotFound = errors.New("apikeys: key not found")

// ErrInvalid marks a user-correctable key configuration error.
var ErrInvalid = errors.New("apikeys: invalid configuration")

// Key is one sub API key.
type Key struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Secret    string    `json:"secret"`
	Accounts  []string  `json:"accounts"`
	Strategy  string    `json:"strategy"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
}

// Selection converts the key's account scope into a pool selection.
func (k Key) Selection() pool.Selection {
	return pool.Selection{Accounts: append([]string{}, k.Accounts...), Strategy: k.Strategy}
}

// Patch updates the non-nil fields of a key.
type Patch struct {
	Name     *string
	Accounts *[]string
	Strategy *string
	Enabled  *bool
}

// Store is safe for concurrent use.
type Store struct {
	path string
	mu   sync.RWMutex
	keys []Key
}

// Open loads path if it exists. An empty path keeps keys in memory only.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var state struct {
		Keys []Key `json:"keys"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("apikeys: parse %s: %w", path, err)
	}
	s.keys = state.Keys
	return s, nil
}

func NormalizeStrategy(strategy string) (string, error) {
	switch strings.TrimSpace(strategy) {
	case "", pool.StrategyLeastUsage:
		return pool.StrategyLeastUsage, nil
	case pool.StrategyFillFirst:
		return pool.StrategyFillFirst, nil
	case pool.StrategyRoundRobin:
		return pool.StrategyRoundRobin, nil
	default:
		return "", fmt.Errorf("%w: strategy must be %s, %s or %s", ErrInvalid, pool.StrategyLeastUsage, pool.StrategyFillFirst, pool.StrategyRoundRobin)
	}
}

func normalizeAccounts(accounts []string) []string {
	out := make([]string, 0, len(accounts))
	for _, id := range accounts {
		id = strings.TrimSpace(id)
		if id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if len([]rune(name)) > 64 {
		return "", fmt.Errorf("%w: name must be at most 64 characters", ErrInvalid)
	}
	return name, nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(struct {
		Keys []Key `json:"keys"`
	}{s.keys}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return atomicwrite.Write(s.path, data, 0o600)
}

// List returns copies of every key in creation order.
func (s *Store) List() []Key {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Key, 0, len(s.keys))
	for _, key := range s.keys {
		key.Accounts = append([]string(nil), key.Accounts...)
		out = append(out, key)
	}
	return out
}

// Match finds the enabled key whose secret equals candidate. Every key is
// compared in constant time so timing does not reveal which keys exist.
func (s *Store) Match(candidate string) (Key, bool) {
	if s == nil || candidate == "" {
		return Key{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	candidateHash := sha256.Sum256([]byte(candidate))
	var found Key
	matched := false
	for _, key := range s.keys {
		secretHash := sha256.Sum256([]byte(key.Secret))
		if subtle.ConstantTimeCompare(secretHash[:], candidateHash[:]) == 1 && key.Enabled {
			found, matched = key, true
		}
	}
	found.Accounts = append([]string(nil), found.Accounts...)
	return found, matched
}

// Create adds a new enabled key with a fresh secret.
func (s *Store) Create(name string, accounts []string, strategy string) (Key, error) {
	accounts = normalizeAccounts(accounts)
	if len(accounts) == 0 {
		return Key{}, fmt.Errorf("%w: at least one account is required", ErrInvalid)
	}
	name, err := normalizeName(name)
	if err != nil {
		return Key{}, err
	}
	strategy, err = NormalizeStrategy(strategy)
	if err != nil {
		return Key{}, err
	}
	secret, err := config.GenerateAPIKey()
	if err != nil {
		return Key{}, err
	}
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Key{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if name == "" {
		name = fmt.Sprintf("子 Key %d", len(s.keys)+1)
	}
	key := Key{
		ID:        "key_" + hex.EncodeToString(raw[:]),
		Name:      name,
		Secret:    secret,
		Accounts:  accounts,
		Strategy:  strategy,
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}
	s.keys = append(s.keys, key)
	if err := s.saveLocked(); err != nil {
		s.keys = s.keys[:len(s.keys)-1]
		return Key{}, err
	}
	return key, nil
}

// Update applies patch to the key with id.
func (s *Store) Update(id string, patch Patch) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.keys {
		if s.keys[i].ID != id {
			continue
		}
		updated := s.keys[i]
		if patch.Name != nil {
			name, err := normalizeName(*patch.Name)
			if err != nil {
				return Key{}, err
			}
			if name != "" {
				updated.Name = name
			}
		}
		if patch.Accounts != nil {
			updated.Accounts = normalizeAccounts(*patch.Accounts)
			if len(updated.Accounts) == 0 {
				return Key{}, fmt.Errorf("%w: at least one account is required", ErrInvalid)
			}
		}
		if patch.Strategy != nil {
			strategy, err := NormalizeStrategy(*patch.Strategy)
			if err != nil {
				return Key{}, err
			}
			updated.Strategy = strategy
		}
		if patch.Enabled != nil {
			updated.Enabled = *patch.Enabled
		}
		previous := s.keys[i]
		s.keys[i] = updated
		if err := s.saveLocked(); err != nil {
			s.keys[i] = previous
			return Key{}, err
		}
		return updated, nil
	}
	return Key{}, ErrNotFound
}

// Delete removes the key with id.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.keys {
		if s.keys[i].ID != id {
			continue
		}
		previous := append([]Key(nil), s.keys...)
		s.keys = append(s.keys[:i], s.keys[i+1:]...)
		if err := s.saveLocked(); err != nil {
			s.keys = previous
			return err
		}
		return nil
	}
	return ErrNotFound
}
