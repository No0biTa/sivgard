package store

import (
	"context"
	"sync"

	"github.com/google/uuid"
)

// MockStore is an in-memory Store implementation for unit tests.
type MockStore struct {
	mu            sync.Mutex
	PingErr       error
	KeysByHash    map[string]*APIKeyRecord
	Models        []AuthorizedModel
	RoutesByAlias map[string]*ModelRoute
	Binding       *PolicyBinding
	BindingErr    error
	Settings         *TenantSettings
	Scanners         []ScannerConfig
	CustomRules       []CustomGuardrailRule
	DailyTokensByKey  map[uuid.UUID]int64
	MonthlySpendByApp map[uuid.UUID]float64
	AuditErr          error
	Recorded          []InferenceAuditRecord
	OutboxEvents      []map[string]any
}

func NewMockStore() *MockStore {
	return &MockStore{
		KeysByHash:        make(map[string]*APIKeyRecord),
		RoutesByAlias:     make(map[string]*ModelRoute),
		DailyTokensByKey:  make(map[uuid.UUID]int64),
		MonthlySpendByApp: make(map[uuid.UUID]float64),
	}
}

func (m *MockStore) Ping(_ context.Context) error {
	return m.PingErr
}

func (m *MockStore) ResolveAPIKey(_ context.Context, keyHash string) (*APIKeyRecord, error) {
	rec, ok := m.KeysByHash[keyHash]
	if !ok {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (m *MockStore) ListAuthorizedModels(_ context.Context, _, _ uuid.UUID) ([]AuthorizedModel, error) {
	out := make([]AuthorizedModel, len(m.Models))
	copy(out, m.Models)
	return out, nil
}

func (m *MockStore) ResolveModelRoute(_ context.Context, _, _ uuid.UUID, modelAlias string) (*ModelRoute, error) {
	route, ok := m.RoutesByAlias[modelAlias]
	if !ok {
		return nil, ErrNotFound
	}
	return route, nil
}

func (m *MockStore) GetActivePolicyBinding(_ context.Context, _, _ uuid.UUID) (*PolicyBinding, error) {
	if m.BindingErr != nil {
		return nil, m.BindingErr
	}
	if m.Binding == nil {
		return nil, ErrNotFound
	}
	return m.Binding, nil
}

func (m *MockStore) GetTenantSettings(_ context.Context, _ uuid.UUID) (*TenantSettings, error) {
	if m.Settings != nil {
		return m.Settings, nil
	}
	return &TenantSettings{
		CaptureSanitizedPayloads: true,
		MaxBodyBytes:             262144,
		RequestTimeoutMS:         30000,
		GuardrailsTimeoutMS:      2500,
		OPATimeoutMS:             2000,
		AllowBufferedStreaming:   false,
		CBFailureThreshold:       3,
		CBCooldownSeconds:        30,
	}, nil
}

func (m *MockStore) GetProfileScanners(_ context.Context, _ uuid.UUID, _ string) ([]ScannerConfig, error) {
	out := make([]ScannerConfig, len(m.Scanners))
	copy(out, m.Scanners)
	return out, nil
}

func (m *MockStore) GetActiveCustomRules(_ context.Context, _ uuid.UUID, _ string) ([]CustomGuardrailRule, error) {
	out := make([]CustomGuardrailRule, len(m.CustomRules))
	copy(out, m.CustomRules)
	return out, nil
}

func (m *MockStore) GetKeyDailyTokens(_ context.Context, _, keyID uuid.UUID) (int64, error) {
	if m.DailyTokensByKey == nil {
		return 0, nil
	}
	return m.DailyTokensByKey[keyID], nil
}

func (m *MockStore) GetAppMonthlySpendUSD(_ context.Context, _, appID uuid.UUID) (float64, error) {
	if m.MonthlySpendByApp == nil {
		return 0, nil
	}
	return m.MonthlySpendByApp[appID], nil
}

func (m *MockStore) EnqueueOutboxEvent(_ context.Context, _ uuid.UUID, topic string, payload map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := map[string]any{"topic": topic}
	for k, v := range payload {
		cp[k] = v
	}
	m.OutboxEvents = append(m.OutboxEvents, cp)
	return nil
}

func (m *MockStore) RecordInferenceAudit(_ context.Context, rec InferenceAuditRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.AuditErr != nil {
		return m.AuditErr
	}
	m.Recorded = append(m.Recorded, rec)
	return nil
}
