package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
)

type MockStore struct {
	PingErr    error
	Overview   *OverviewStats
	Apps       []Application
	Keys       []APIKeyItem
	AdminTokens []AdminTokenItem
	AdminHashes map[string]AdminTokenAuthRecord
	Analytics  *AnalyticsResponse
	Models     []ModelRouteItem
	Providers       []ProviderItem
	ProviderSecrets map[uuid.UUID]string
	Routes          []AppRouteItem
	Guardrails      *GuardrailsCatalog
	CustomRules     []CustomGuardrailRuleItem
	Policies   []PolicyVersionItem
	Events     []SecurityEventItem
	AuditLogs  []AuditLogItem
	Requests   []RequestSummaryItem
	TraceByID  map[string]*RequestTraceDetail
	Settings   *TenantSettingsItem
	Webhooks   []WebhookEndpointItem
	WebhookSec map[uuid.UUID]string
	Outbox     []OutboxEvent
	Users      []PortalUserAuthRecord
	Sessions   map[string]UserSessionAuthRecord
	LDAP       *LDAPConfigSecretRecord
	Convs      []ChatConversationItem
	Msgs       map[uuid.UUID][]ChatMessageItem
	FileBlocks int
}

func NewMockStore() *MockStore {
	return &MockStore{
		Overview:        &OverviewStats{RecentRequests: []RecentRequest{}},
		Guardrails:      &GuardrailsCatalog{Profiles: []SecurityProfileItem{}, Scanners: []ScannerItem{}},
		TraceByID:       make(map[string]*RequestTraceDetail),
		ProviderSecrets: make(map[uuid.UUID]string),
		Sessions:        make(map[string]UserSessionAuthRecord),
		Msgs:            make(map[uuid.UUID][]ChatMessageItem),
		LDAP: &LDAPConfigSecretRecord{
			Config: LDAPConfigItem{
				Enabled:       true,
				Host:          "ldap.example.local",
				Port:          389,
				BaseDN:        "dc=example,dc=local",
				UserFilter:    "(|(uid=%s)(sAMAccountName=%s)(mail=%s))",
				AutoProvision: true,
			},
		},
		Settings: &TenantSettingsItem{
			TenantName:               "Default Enterprise Tenant",
			TenantSlug:               "default-enterprise",
			TenantStatus:             "active",
			Environment:              "production",
			DefaultProfile:           "standard",
			AllowedResidencies:       []string{"id-local", "global", "ap-southeast-1"},
			AuditRetentionDays:       90,
			DefaultKeyExpiryDays:     90,
			RequireKeyExpiry:         false,
			EnforceHMACAllKeys:       false,
			TenantAllowedCIDRs:       []string{},
			TenantRateLimitRPM:       0,
			CaptureSanitizedPayloads: true,
			MaxBodyBytes:             262144,
			RequestTimeoutMS:         30000,
			GuardrailsTimeoutMS:      2500,
			OPATimeoutMS:             2000,
			AllowBufferedStreaming:   false,
			CBFailureThreshold:       3,
			CBCooldownSeconds:        30,
			UpdatedAt:                time.Now().UTC(),
		},
	}
}

func (m *MockStore) Ping(_ context.Context) error { return m.PingErr }

func (m *MockStore) GetOverview(_ context.Context, _ uuid.UUID) (*OverviewStats, error) {
	return m.Overview, nil
}

func (m *MockStore) ListApplications(_ context.Context, _ uuid.UUID) ([]Application, error) {
	return m.Apps, nil
}

func (m *MockStore) CreateApplication(_ context.Context, tenantID uuid.UUID, slug, name, _ string) (*Application, error) {
	app := Application{
		ID:          uuid.New(),
		TenantID:    tenantID,
		Slug:        slug,
		Name:        name,
		Status:      "active",
		ProfileName: "standard",
		CreatedAt:   time.Now().UTC(),
	}
	m.Apps = append(m.Apps, app)
	return &app, nil
}

func (m *MockStore) UpdateApplication(_ context.Context, _, appID uuid.UUID, name, status, profileName string, monthlyBudgetUSD float64, budgetAction, _ string) (*Application, error) {
	if budgetAction != "block" {
		budgetAction = "warn"
	}
	for i := range m.Apps {
		if m.Apps[i].ID == appID {
			m.Apps[i].Name = name
			m.Apps[i].Status = status
			m.Apps[i].MonthlyBudgetUSD = monthlyBudgetUSD
			m.Apps[i].BudgetAction = budgetAction
			if profileName != "" {
				m.Apps[i].ProfileName = profileName
			}
			return &m.Apps[i], nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) ListAPIKeys(_ context.Context, _ uuid.UUID) ([]APIKeyItem, error) {
	return m.Keys, nil
}

func (m *MockStore) CreateAPIKey(_ context.Context, _ uuid.UUID, in APIKeyCreateInput, _ string) (*APIKeyItem, error) {
	item := APIKeyItem{
		ID:                   uuid.New(),
		AppID:                in.AppID,
		AppSlug:              "internal-chatbot",
		Name:                 in.Name,
		KeyPrefix:            in.KeyPrefix,
		Roles:                in.Roles,
		ExpiresAt:            in.ExpiresAt,
		RateLimitRPM:         in.RateLimitRPM,
		RateLimitTPM:         in.RateLimitTPM,
		DailyTokenQuota:      in.DailyTokenQuota,
		AllowedCIDRs:         nonNilSlice(in.AllowedCIDRs),
		AllowedModels:        nonNilSlice(in.AllowedModels),
		RequireHMACSignature: in.RequireHMACSignature,
		HasHMACSecret:        in.HMACSecretCiphertext != "",
		HMACSecretLast4:      in.HMACSecretLast4,
		CreatedAt:            time.Now().UTC(),
	}
	m.Keys = append(m.Keys, item)
	return &item, nil
}

func (m *MockStore) UpdateAPIKey(_ context.Context, _, keyID uuid.UUID, in APIKeyUpdateInput, _ string) (*APIKeyItem, bool, error) {
	for i := range m.Keys {
		if m.Keys[i].ID == keyID {
			hadSecret := m.Keys[i].HasHMACSecret
			m.Keys[i].Name = in.Name
			if in.ClearExpiry {
				m.Keys[i].ExpiresAt = nil
			} else if in.ExpiresAt != nil {
				m.Keys[i].ExpiresAt = in.ExpiresAt
			}
			m.Keys[i].RateLimitRPM = in.RateLimitRPM
			m.Keys[i].RateLimitTPM = in.RateLimitTPM
			m.Keys[i].DailyTokenQuota = in.DailyTokenQuota
			m.Keys[i].AllowedCIDRs = nonNilSlice(in.AllowedCIDRs)
			m.Keys[i].AllowedModels = nonNilSlice(in.AllowedModels)
			m.Keys[i].RequireHMACSignature = in.RequireHMACSignature
			if in.HMACSecretCiphertext != "" {
				m.Keys[i].HasHMACSecret = true
				m.Keys[i].HMACSecretLast4 = in.HMACSecretLast4
			}
			return &m.Keys[i], !hadSecret, nil
		}
	}
	return nil, false, ErrNotFound
}

func (m *MockStore) RevokeAPIKey(_ context.Context, _, keyID uuid.UUID, _ string) error {
	now := time.Now().UTC()
	for i := range m.Keys {
		if m.Keys[i].ID == keyID {
			m.Keys[i].RevokedAt = &now
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ListModelsAndRoutes(_ context.Context, _ uuid.UUID) ([]ModelRouteItem, error) {
	return m.Models, nil
}

func (m *MockStore) CreateModel(_ context.Context, _, _ uuid.UUID, modelAlias, upstreamModel, residency, fallbackModelAlias string, inputCostPer1M, outputCostPer1M float64, _ string) (*ModelRouteItem, error) {
	item := ModelRouteItem{
		ModelID:            uuid.New(),
		ModelAlias:         modelAlias,
		UpstreamModel:      upstreamModel,
		Residency:          residency,
		ModelStatus:        "active",
		FallbackModelAlias: fallbackModelAlias,
		InputCostPer1M:     inputCostPer1M,
		OutputCostPer1M:    outputCostPer1M,
		ProviderSlug:       "mock-provider",
		ProviderType:       "openai-compatible",
		SecretRef:          "env://MOCK",
	}
	m.Models = append(m.Models, item)
	return &item, nil
}

func (m *MockStore) UpdateModel(_ context.Context, _, modelID uuid.UUID, upstreamModel, residency, status, fallbackModelAlias string, inputCostPer1M, outputCostPer1M float64, _ string) error {
	for i := range m.Models {
		if m.Models[i].ModelID == modelID {
			m.Models[i].UpstreamModel = upstreamModel
			m.Models[i].Residency = residency
			m.Models[i].ModelStatus = status
			m.Models[i].FallbackModelAlias = fallbackModelAlias
			m.Models[i].InputCostPer1M = inputCostPer1M
			m.Models[i].OutputCostPer1M = outputCostPer1M
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ListProviders(_ context.Context, _ uuid.UUID) ([]ProviderItem, error) {
	return m.Providers, nil
}

func (m *MockStore) CreateProvider(_ context.Context, _ uuid.UUID, in ProviderUpsertInput, _ string) (*ProviderItem, error) {
	id := uuid.New()
	extra := map[string]string{}
	for k, v := range in.ExtraHeaders {
		extra[k] = v
	}
	if in.SecretCiphertext != "" {
		if m.ProviderSecrets == nil {
			m.ProviderSecrets = make(map[uuid.UUID]string)
		}
		m.ProviderSecrets[id] = in.SecretCiphertext
	}
	p := ProviderItem{
		ID:              id,
		Slug:            in.Slug,
		ProviderType:    in.ProviderType,
		BaseURL:         in.BaseURL,
		SecretRef:       in.SecretRef,
		AuthType:        in.AuthType,
		AuthHeader:      in.AuthHeader,
		APIVersion:      in.APIVersion,
		ExtraHeaders:    extra,
		HasStoredSecret: in.SecretCiphertext != "",
		SecretLast4:     in.SecretLast4,
		Residency:       in.Residency,
		Status:          "active",
		CreatedAt:       time.Now().UTC(),
	}
	m.Providers = append(m.Providers, p)
	return &p, nil
}

func (m *MockStore) UpdateProvider(_ context.Context, _, providerID uuid.UUID, in ProviderUpsertInput, _ string) error {
	for i := range m.Providers {
		if m.Providers[i].ID == providerID {
			if in.ProviderType != "" {
				m.Providers[i].ProviderType = in.ProviderType
			}
			m.Providers[i].BaseURL = in.BaseURL
			m.Providers[i].SecretRef = in.SecretRef
			if in.AuthType != "" {
				m.Providers[i].AuthType = in.AuthType
			}
			m.Providers[i].AuthHeader = in.AuthHeader
			m.Providers[i].APIVersion = in.APIVersion
			if in.ExtraHeaders != nil {
				m.Providers[i].ExtraHeaders = in.ExtraHeaders
			}
			if in.ClearSecret {
				delete(m.ProviderSecrets, providerID)
				m.Providers[i].HasStoredSecret = false
				m.Providers[i].SecretLast4 = ""
			} else if in.SecretCiphertext != "" {
				if m.ProviderSecrets == nil {
					m.ProviderSecrets = make(map[uuid.UUID]string)
				}
				m.ProviderSecrets[providerID] = in.SecretCiphertext
				m.Providers[i].HasStoredSecret = true
				m.Providers[i].SecretLast4 = in.SecretLast4
			}
			m.Providers[i].Residency = in.Residency
			m.Providers[i].Status = in.Status
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) GetProviderForTest(_ context.Context, _, providerID uuid.UUID) (*ProviderSecretRecord, error) {
	for _, p := range m.Providers {
		if p.ID == providerID {
			return &ProviderSecretRecord{
				Provider:         p,
				SecretCiphertext: m.ProviderSecrets[providerID],
			}, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) ListModelRoutes(_ context.Context, _ uuid.UUID) ([]AppRouteItem, error) {
	return m.Routes, nil
}

func (m *MockStore) UpsertModelRoute(_ context.Context, _, appID, modelID uuid.UUID, routePolicy string, priority int, status, _ string) (*AppRouteItem, error) {
	r := AppRouteItem{
		ID:          uuid.New(),
		AppID:       appID,
		AppSlug:     "internal-chatbot",
		ModelID:     modelID,
		ModelAlias:  "internal-chat",
		RoutePolicy: routePolicy,
		Priority:    priority,
		Residency:   "local",
		Status:      status,
	}
	m.Routes = append(m.Routes, r)
	return &r, nil
}

func (m *MockStore) UpdateModelRoute(_ context.Context, _, routeID uuid.UUID, routePolicy string, priority int, status, _ string) error {
	for i := range m.Routes {
		if m.Routes[i].ID == routeID {
			m.Routes[i].RoutePolicy = routePolicy
			m.Routes[i].Priority = priority
			m.Routes[i].Status = status
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ListGuardrails(_ context.Context, _ uuid.UUID) (*GuardrailsCatalog, error) {
	return m.Guardrails, nil
}

func (m *MockStore) UpdateSecurityProfile(_ context.Context, _, profileID uuid.UUID, strictBuffer bool, _ string) error {
	for i := range m.Guardrails.Profiles {
		if m.Guardrails.Profiles[i].ID == profileID {
			m.Guardrails.Profiles[i].StrictBuffer = strictBuffer
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) UpdateScanner(_ context.Context, _, scannerRowID uuid.UUID, threshold float64, required bool, timeoutMS int, enabled bool, _ string) error {
	for i := range m.Guardrails.Scanners {
		if m.Guardrails.Scanners[i].ID == scannerRowID {
			m.Guardrails.Scanners[i].Threshold = threshold
			m.Guardrails.Scanners[i].Required = required
			m.Guardrails.Scanners[i].TimeoutMS = timeoutMS
			m.Guardrails.Scanners[i].Enabled = enabled
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ListCustomRules(_ context.Context, _ uuid.UUID) ([]CustomGuardrailRuleItem, error) {
	return m.CustomRules, nil
}

func (m *MockStore) CreateCustomRule(_ context.Context, _ uuid.UUID, rule CustomGuardrailRuleItem, _ string) (*CustomGuardrailRuleItem, error) {
	rule.ID = uuid.New()
	rule.CreatedAt = time.Now().UTC()
	m.CustomRules = append([]CustomGuardrailRuleItem{rule}, m.CustomRules...)
	return &rule, nil
}

func (m *MockStore) UpdateCustomRule(_ context.Context, _, ruleID uuid.UUID, rule CustomGuardrailRuleItem, _ string) (*CustomGuardrailRuleItem, error) {
	for i := range m.CustomRules {
		if m.CustomRules[i].ID == ruleID {
			rule.ID = ruleID
			rule.CreatedAt = m.CustomRules[i].CreatedAt
			m.CustomRules[i] = rule
			return &m.CustomRules[i], nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) DeleteCustomRule(_ context.Context, _, ruleID uuid.UUID, _ string) error {
	for i := range m.CustomRules {
		if m.CustomRules[i].ID == ruleID {
			m.CustomRules = append(m.CustomRules[:i], m.CustomRules[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ListPolicies(_ context.Context, _ uuid.UUID) ([]PolicyVersionItem, error) {
	return m.Policies, nil
}

func (m *MockStore) PublishPolicyVersion(_ context.Context, _, policyID uuid.UUID, version, _, actorID string) (*PolicyVersionItem, error) {
	pv := PolicyVersionItem{
		ID:          uuid.New(),
		PolicyID:    policyID,
		PolicySlug:  "baseline-guardrails",
		PolicyName:  "Baseline Guardrails Policy",
		Version:     version,
		Digest:      "sha256:mock",
		Status:      "active",
		AuthorSub:   actorID,
		ApproverSub: &actorID,
		EffectiveAt: time.Now().UTC(),
		CreatedAt:   time.Now().UTC(),
	}
	m.Policies = append([]PolicyVersionItem{pv}, m.Policies...)
	return &pv, nil
}

func (m *MockStore) ActivatePolicyVersion(_ context.Context, _, versionID uuid.UUID, _ string) (*PolicyVersionItem, error) {
	for i := range m.Policies {
		if m.Policies[i].ID == versionID {
			m.Policies[i].Status = "active"
			return &m.Policies[i], nil
		}
		if m.Policies[i].Status == "active" {
			m.Policies[i].Status = "rolled_back"
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) ListSecurityEvents(_ context.Context, _ uuid.UUID, _ SecurityEventFilter) ([]SecurityEventItem, error) {
	return m.Events, nil
}

func (m *MockStore) ListAuditLogs(_ context.Context, _ uuid.UUID, _ int) ([]AuditLogItem, error) {
	return m.AuditLogs, nil
}

func (m *MockStore) ListRequests(_ context.Context, _ uuid.UUID, _ RequestFilter) ([]RequestSummaryItem, error) {
	return m.Requests, nil
}

func (m *MockStore) GetRequestTraceDetail(_ context.Context, _ uuid.UUID, requestID string) (*RequestTraceDetail, error) {
	d, ok := m.TraceByID[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	return d, nil
}

func (m *MockStore) GetTenantSettings(_ context.Context, tenantID uuid.UUID) (*TenantSettingsItem, error) {
	m.Settings.TenantID = tenantID
	m.Settings.AllowedResidencies = nonNilSlice(m.Settings.AllowedResidencies)
	m.Settings.TenantAllowedCIDRs = nonNilSlice(m.Settings.TenantAllowedCIDRs)
	return m.Settings, nil
}

func (m *MockStore) UpdateTenantSettings(_ context.Context, tenantID uuid.UUID, settings TenantSettingsItem, _ string) (*TenantSettingsItem, error) {
	prev := m.Settings
	if strings.TrimSpace(settings.TenantName) == "" && prev != nil {
		settings.TenantName = prev.TenantName
	}
	if prev != nil {
		settings.TenantSlug = prev.TenantSlug
		settings.TenantStatus = prev.TenantStatus
	}
	if settings.TenantSlug == "" {
		settings.TenantSlug = "default-enterprise"
	}
	if settings.TenantStatus == "" {
		settings.TenantStatus = "active"
	}
	settings.AllowedResidencies = nonNilSlice(settings.AllowedResidencies)
	settings.TenantAllowedCIDRs = nonNilSlice(settings.TenantAllowedCIDRs)
	settings.TenantID = tenantID
	settings.UpdatedAt = time.Now().UTC()
	m.Settings = &settings
	return &settings, nil
}

func (m *MockStore) RotateAPIKey(_ context.Context, _, keyID uuid.UUID, _, newPrefix, _ string) (*APIKeyItem, error) {
	for i := range m.Keys {
		if m.Keys[i].ID == keyID && m.Keys[i].RevokedAt == nil {
			m.Keys[i].KeyPrefix = newPrefix
			return &m.Keys[i], nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) ListAdminTokens(_ context.Context, _ uuid.UUID) ([]AdminTokenItem, error) {
	return m.AdminTokens, nil
}

func (m *MockStore) CreateAdminToken(_ context.Context, tenantID uuid.UUID, name, tokenHash, tokenPrefix string, roles []string, expiresAt *time.Time, _ string) (*AdminTokenItem, error) {
	id := uuid.New()
	if len(roles) == 0 {
		roles = []string{"tenant-admin"}
	}
	item := AdminTokenItem{
		ID:          id,
		Name:        name,
		TokenPrefix: tokenPrefix,
		Roles:       roles,
		ExpiresAt:   expiresAt,
		CreatedAt:   time.Now().UTC(),
	}
	m.AdminTokens = append(m.AdminTokens, item)
	if m.AdminHashes == nil {
		m.AdminHashes = make(map[string]AdminTokenAuthRecord)
	}
	m.AdminHashes[tokenHash] = AdminTokenAuthRecord{
		ID:           id,
		TenantID:     tenantID,
		Name:         name,
		Roles:        roles,
		ExpiresAt:    expiresAt,
		TenantStatus: "active",
	}
	return &item, nil
}

func (m *MockStore) RevokeAdminToken(_ context.Context, _, tokenID uuid.UUID, _ string) error {
	now := time.Now().UTC()
	for i := range m.AdminTokens {
		if m.AdminTokens[i].ID == tokenID {
			m.AdminTokens[i].RevokedAt = &now
			for h, rec := range m.AdminHashes {
				if rec.ID == tokenID {
					rec.RevokedAt = &now
					m.AdminHashes[h] = rec
				}
			}
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ResolveAdminToken(_ context.Context, tokenHash string) (*AdminTokenAuthRecord, error) {
	if m.AdminHashes == nil {
		return nil, ErrNotFound
	}
	rec, ok := m.AdminHashes[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	return &rec, nil
}

func (m *MockStore) GetAnalytics(_ context.Context, _ uuid.UUID) (*AnalyticsResponse, error) {
	if m.Analytics != nil {
		return m.Analytics, nil
	}
	return &AnalyticsResponse{
		ByModel: []AnalyticsByModel{},
		ByApp:   []AnalyticsByApp{},
		Daily:   []AnalyticsDailyPoint{},
	}, nil
}

func (m *MockStore) ListWebhooks(_ context.Context, _ uuid.UUID) ([]WebhookEndpointItem, error) {
	return m.Webhooks, nil
}

func (m *MockStore) CreateWebhook(_ context.Context, _ uuid.UUID, in WebhookUpsertInput, _ string) (*WebhookEndpointItem, error) {
	id := uuid.New()
	events := nonNilSlice(in.EventTypes)
	if len(events) == 0 {
		events = []string{"security.block", "security.mask", "budget.exceeded", "circuit.open"}
	}
	item := WebhookEndpointItem{
		ID:          id,
		Name:        in.Name,
		URL:         in.URL,
		HasSecret:   in.SecretCiphertext != "",
		SecretLast4: in.SecretLast4,
		EventTypes:  events,
		Enabled:     in.Enabled,
		CreatedAt:   time.Now().UTC(),
	}
	if m.WebhookSec == nil {
		m.WebhookSec = make(map[uuid.UUID]string)
	}
	m.WebhookSec[id] = in.SecretCiphertext
	m.Webhooks = append(m.Webhooks, item)
	return &item, nil
}

func (m *MockStore) UpdateWebhook(_ context.Context, _, webhookID uuid.UUID, in WebhookUpsertInput, _ string) (*WebhookEndpointItem, error) {
	for i := range m.Webhooks {
		if m.Webhooks[i].ID == webhookID {
			m.Webhooks[i].Name = in.Name
			m.Webhooks[i].URL = in.URL
			m.Webhooks[i].EventTypes = nonNilSlice(in.EventTypes)
			m.Webhooks[i].Enabled = in.Enabled
			if in.SecretCiphertext != "" {
				m.Webhooks[i].HasSecret = true
				m.Webhooks[i].SecretLast4 = in.SecretLast4
				if m.WebhookSec == nil {
					m.WebhookSec = make(map[uuid.UUID]string)
				}
				m.WebhookSec[webhookID] = in.SecretCiphertext
			}
			return &m.Webhooks[i], nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) DeleteWebhook(_ context.Context, _, webhookID uuid.UUID, _ string) error {
	for i := range m.Webhooks {
		if m.Webhooks[i].ID == webhookID {
			m.Webhooks = append(m.Webhooks[:i], m.Webhooks[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) GetWebhookWithSecret(_ context.Context, _, webhookID uuid.UUID) (*WebhookSecretRecord, error) {
	for _, w := range m.Webhooks {
		if w.ID == webhookID {
			return &WebhookSecretRecord{
				Endpoint:         w,
				SecretCiphertext: m.WebhookSec[webhookID],
			}, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) RecordWebhookDelivery(_ context.Context, _, webhookID uuid.UUID, status int, errMsg string) error {
	now := time.Now().UTC()
	for i := range m.Webhooks {
		if m.Webhooks[i].ID == webhookID {
			m.Webhooks[i].LastStatus = status
			m.Webhooks[i].LastError = errMsg
			m.Webhooks[i].LastTriggeredAt = &now
			return nil
		}
	}
	return nil
}

func (m *MockStore) ListActiveTenantIDs(_ context.Context) ([]uuid.UUID, error) {
	return nil, nil
}

func (m *MockStore) ClaimPendingOutbox(_ context.Context, _ uuid.UUID, _ int) ([]OutboxEvent, error) {
	return m.Outbox, nil
}

func (m *MockStore) MarkOutboxStatus(_ context.Context, _, _ uuid.UUID, _ string, _ int) error {
	return nil
}

func (m *MockStore) ListPortalUsers(_ context.Context, _ uuid.UUID) ([]PortalUserItem, error) {
	out := make([]PortalUserItem, 0, len(m.Users))
	for _, u := range m.Users {
		out = append(out, u.User)
	}
	return out, nil
}

func (m *MockStore) CreatePortalUser(_ context.Context, tenantID uuid.UUID, username, email, displayName, passwordHash, role, _ string) (*PortalUserItem, error) {
	u := PortalUserItem{
		ID:          uuid.New(),
		TenantID:    tenantID,
		Username:    username,
		Email:       email,
		DisplayName: displayName,
		AuthSource:  "local",
		Role:        role,
		Status:      "active",
		CreatedAt:   time.Now().UTC(),
	}
	m.Users = append(m.Users, PortalUserAuthRecord{User: u, PasswordHash: passwordHash, TenantStatus: "active"})
	return &u, nil
}

func (m *MockStore) UpdatePortalUser(_ context.Context, _, userID uuid.UUID, displayName, email, passwordHash, role, status, _ string) (*PortalUserItem, error) {
	for i := range m.Users {
		if m.Users[i].User.ID == userID {
			m.Users[i].User.DisplayName = displayName
			m.Users[i].User.Email = email
			m.Users[i].User.Role = role
			m.Users[i].User.Status = status
			if passwordHash != "" {
				m.Users[i].PasswordHash = passwordHash
			}
			return &m.Users[i].User, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) DeletePortalUser(_ context.Context, _, userID uuid.UUID, _ string) error {
	for i := range m.Users {
		if m.Users[i].User.ID == userID {
			m.Users = append(m.Users[:i], m.Users[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) GetPortalUserForLogin(_ context.Context, _ uuid.UUID, username string) (*PortalUserAuthRecord, error) {
	for i := range m.Users {
		if strings.EqualFold(m.Users[i].User.Username, username) {
			rec := m.Users[i]
			return &rec, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) UpsertLDAPUser(_ context.Context, tenantID uuid.UUID, username, email, displayName, ldapDN string) (*PortalUserItem, error) {
	for i := range m.Users {
		if strings.EqualFold(m.Users[i].User.Username, username) {
			m.Users[i].User.Email = email
			m.Users[i].User.DisplayName = displayName
			m.Users[i].User.LDAPDN = ldapDN
			m.Users[i].User.AuthSource = "ldap"
			return &m.Users[i].User, nil
		}
	}
	u := PortalUserItem{
		ID:          uuid.New(),
		TenantID:    tenantID,
		Username:    username,
		Email:       email,
		DisplayName: displayName,
		AuthSource:  "ldap",
		LDAPDN:      ldapDN,
		Role:        "user",
		Status:      "active",
		CreatedAt:   time.Now().UTC(),
	}
	m.Users = append(m.Users, PortalUserAuthRecord{User: u, TenantStatus: "active"})
	return &u, nil
}

func (m *MockStore) CreateUserSession(_ context.Context, tenantID, userID uuid.UUID, tokenHash string, expiresAt time.Time) error {
	if m.Sessions == nil {
		m.Sessions = make(map[string]UserSessionAuthRecord)
	}
	for _, u := range m.Users {
		if u.User.ID == userID {
			m.Sessions[tokenHash] = UserSessionAuthRecord{
				SessionID:    uuid.New(),
				TenantID:     tenantID,
				UserID:       userID,
				Username:     u.User.Username,
				Email:        u.User.Email,
				DisplayName:  u.User.DisplayName,
				AuthSource:   u.User.AuthSource,
				Role:         u.User.Role,
				UserStatus:   u.User.Status,
				TenantStatus: "active",
				ExpiresAt:    expiresAt,
			}
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ResolveUserSession(_ context.Context, tokenHash string) (*UserSessionAuthRecord, error) {
	rec, ok := m.Sessions[tokenHash]
	if !ok || time.Now().UTC().After(rec.ExpiresAt) || rec.UserStatus != "active" {
		return nil, ErrNotFound
	}
	return &rec, nil
}

func (m *MockStore) RevokeUserSession(_ context.Context, _, sessionID uuid.UUID) error {
	for h, rec := range m.Sessions {
		if rec.SessionID == sessionID {
			delete(m.Sessions, h)
		}
	}
	return nil
}

func (m *MockStore) GetLDAPConfig(_ context.Context, tenantID uuid.UUID) (*LDAPConfigItem, error) {
	rec, err := m.GetLDAPConfigWithSecret(ctxPlaceholder(), tenantID)
	if err != nil {
		return nil, err
	}
	return &rec.Config, nil
}

func ctxPlaceholder() context.Context { return context.Background() }

func (m *MockStore) GetLDAPConfigWithSecret(_ context.Context, tenantID uuid.UUID) (*LDAPConfigSecretRecord, error) {
	if m.LDAP == nil {
		m.LDAP = &LDAPConfigSecretRecord{
			Config: LDAPConfigItem{
				TenantID:          tenantID,
				Enabled:           true,
				Host:              "ldap.example.local",
				Port:              389,
				UserType:          "ad",
				SearchSubcontexts: true,
				UserAttribute:     "samaccountname",
				AttrFirstName:     "givenName",
				AttrLastName:      "sn",
				AttrEmail:         "userPrincipalName,mail",
			},
		}
	}
	m.LDAP.Config.TenantID = tenantID
	return m.LDAP, nil
}

func (m *MockStore) UpdateLDAPConfig(_ context.Context, tenantID uuid.UUID, in LDAPConfigUpdateInput, _ string) (*LDAPConfigItem, error) {
	cipher := ""
	last4 := ""
	if m.LDAP != nil && !in.ClearBindPassword {
		cipher = m.LDAP.BindPasswordCiphertext
		last4 = m.LDAP.Config.BindPasswordLast4
	}
	if in.BindPasswordCiphertext != "" {
		cipher = in.BindPasswordCiphertext
		last4 = in.BindPasswordLast4
	}
	m.LDAP = &LDAPConfigSecretRecord{
		Config: LDAPConfigItem{
			TenantID:           tenantID,
			Enabled:            in.Enabled,
			Host:               in.Host,
			Port:               in.Port,
			UseTLS:             in.UseTLS,
			StartTLS:           in.StartTLS,
			InsecureSkipVerify: in.InsecureSkipVerify,
			BaseDN:             in.BaseDN,
			BindDN:             in.BindDN,
			HasBindPassword:    cipher != "",
			BindPasswordLast4:  last4,
			UserFilter:         in.UserFilter,
			UserDNTemplate:     in.UserDNTemplate,
			DefaultDomain:      in.DefaultDomain,
			AutoProvision:      in.AutoProvision,
			UserType:           in.UserType,
			SearchSubcontexts:  in.SearchSubcontexts,
			DerefAliases:       in.DerefAliases,
			UserAttribute:      in.UserAttribute,
			AttrFirstName:      in.AttrFirstName,
			AttrLastName:       in.AttrLastName,
			AttrEmail:          in.AttrEmail,
			UpdatedAt:          time.Now().UTC(),
		},
		BindPasswordCiphertext: cipher,
	}
	return &m.LDAP.Config, nil
}

func (m *MockStore) ListConversations(_ context.Context, _, userID uuid.UUID) ([]ChatConversationItem, error) {
	var out []ChatConversationItem
	for _, c := range m.Convs {
		if c.UserID == userID {
			out = append(out, c)
		}
	}
	if out == nil {
		out = []ChatConversationItem{}
	}
	return out, nil
}

func (m *MockStore) CreateConversation(_ context.Context, tenantID, userID uuid.UUID, title, modelAlias string) (*ChatConversationItem, error) {
	now := time.Now().UTC()
	c := ChatConversationItem{
		ID:         uuid.New(),
		TenantID:   tenantID,
		UserID:     userID,
		Title:      title,
		ModelAlias: modelAlias,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	m.Convs = append(m.Convs, c)
	return &c, nil
}

func (m *MockStore) GetConversation(_ context.Context, _, userID, convID uuid.UUID) (*ChatConversationItem, error) {
	for i := range m.Convs {
		if m.Convs[i].ID == convID && m.Convs[i].UserID == userID {
			return &m.Convs[i], nil
		}
	}
	return nil, ErrNotFound
}

func (m *MockStore) DeleteConversation(_ context.Context, _, userID, convID uuid.UUID) error {
	for i := range m.Convs {
		if m.Convs[i].ID == convID && m.Convs[i].UserID == userID {
			m.Convs = append(m.Convs[:i], m.Convs[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (m *MockStore) ListChatMessages(_ context.Context, _, userID, convID uuid.UUID) ([]ChatMessageItem, error) {
	if _, err := m.GetConversation(context.Background(), uuid.Nil, userID, convID); err != nil {
		return nil, err
	}
	out := m.Msgs[convID]
	if out == nil {
		out = []ChatMessageItem{}
	}
	return out, nil
}

func (m *MockStore) AppendChatMessage(_ context.Context, _, _, convID uuid.UUID, msg ChatMessageItem) (*ChatMessageItem, error) {
	if m.Msgs == nil {
		m.Msgs = make(map[uuid.UUID][]ChatMessageItem)
	}
	msg.ID = uuid.New()
	msg.ConversationID = convID
	msg.CreatedAt = time.Now().UTC()
	m.Msgs[convID] = append(m.Msgs[convID], msg)
	return &msg, nil
}

func (m *MockStore) RecordFileGuardrailsBlock(_ context.Context, _ uuid.UUID, _, _, _, _ string, _ []string, _ int) error {
	m.FileBlocks++
	return nil
}
