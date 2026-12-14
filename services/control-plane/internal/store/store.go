package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

type RecentRequest struct {
	RequestID     string    `json:"request_id"`
	ModelAlias    string    `json:"model_alias"`
	PolicyVersion string    `json:"policy_version"`
	Status        string    `json:"status"`
	HTTPStatus    int       `json:"http_status"`
	DurationMS    int       `json:"duration_ms"`
	CreatedAt     time.Time `json:"created_at"`
}

type OverviewStats struct {
	TotalRequests     int             `json:"total_requests"`
	CompletedRequests int             `json:"completed_requests"`
	BlockedRequests   int             `json:"blocked_requests"`
	MaskedDecisions   int             `json:"masked_decisions"`
	ErrorRequests     int             `json:"error_requests"`
	AvgLatencyMS      float64         `json:"avg_latency_ms"`
	TotalPromptTokens int             `json:"total_prompt_tokens"`
	TotalOutputTokens int             `json:"total_output_tokens"`
	TotalTokens       int             `json:"total_tokens"`
	RecentRequests    []RecentRequest `json:"recent_requests"`
}

type Application struct {
	ID               uuid.UUID `json:"id"`
	TenantID         uuid.UUID `json:"tenant_id"`
	Slug             string    `json:"slug"`
	Name             string    `json:"name"`
	Status           string    `json:"status"`
	ProfileName      string    `json:"profile_name"`
	MonthlyBudgetUSD float64   `json:"monthly_budget_usd"`
	BudgetAction     string    `json:"budget_action"`
	CreatedAt        time.Time `json:"created_at"`
}

type APIKeyItem struct {
	ID                   uuid.UUID  `json:"id"`
	AppID                uuid.UUID  `json:"app_id"`
	AppSlug              string     `json:"app_slug"`
	Name                 string     `json:"name"`
	KeyPrefix            string     `json:"key_prefix"`
	Roles                []string   `json:"roles"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	RevokedAt            *time.Time `json:"revoked_at,omitempty"`
	RateLimitRPM         int        `json:"rate_limit_rpm"`
	RateLimitTPM         int        `json:"rate_limit_tpm"`
	DailyTokenQuota      int64      `json:"daily_token_quota"`
	DailyTokensUsed      int64      `json:"daily_tokens_used"`
	AllowedCIDRs         []string   `json:"allowed_cidrs"`
	AllowedModels        []string   `json:"allowed_models"`
	RequireHMACSignature bool       `json:"require_hmac_signature"`
	HasHMACSecret        bool       `json:"has_hmac_secret"`
	HMACSecretLast4      string     `json:"hmac_secret_last4"`
	CreatedAt            time.Time  `json:"created_at"`
}

type APIKeyCreateInput struct {
	AppID                uuid.UUID
	Name                 string
	KeyHash              string
	KeyPrefix            string
	Roles                []string
	ExpiresAt            *time.Time
	RateLimitRPM         int
	RateLimitTPM         int
	DailyTokenQuota      int64
	AllowedCIDRs         []string
	AllowedModels        []string
	RequireHMACSignature bool
	HMACSecretCiphertext string
	HMACSecretLast4      string
}

type APIKeyUpdateInput struct {
	Name                 string
	ExpiresAt            *time.Time
	ClearExpiry          bool
	RateLimitRPM         int
	RateLimitTPM         int
	DailyTokenQuota      int64
	AllowedCIDRs         []string
	AllowedModels        []string
	RequireHMACSignature bool
	HMACSecretCiphertext string
	HMACSecretLast4      string
}

type ModelRouteItem struct {
	ModelID            uuid.UUID `json:"model_id"`
	ModelAlias         string    `json:"model_alias"`
	UpstreamModel      string    `json:"upstream_model"`
	Residency          string    `json:"residency"`
	ModelStatus        string    `json:"model_status"`
	FallbackModelAlias string    `json:"fallback_model_alias"`
	InputCostPer1M     float64   `json:"input_cost_per_1m"`
	OutputCostPer1M    float64   `json:"output_cost_per_1m"`
	ProviderSlug       string    `json:"provider_slug"`
	ProviderType       string    `json:"provider_type"`
	SecretRef          string    `json:"secret_ref"`
	RouteCount         int       `json:"route_count"`
}

type SecurityProfileItem struct {
	ID           uuid.UUID `json:"id"`
	Name         string    `json:"name"`
	StrictBuffer bool      `json:"strict_buffer"`
	CreatedAt    time.Time `json:"created_at"`
}

type ScannerItem struct {
	ID          uuid.UUID `json:"id"`
	ProfileName string    `json:"profile_name"`
	ScannerID   string    `json:"scanner_id"`
	Version     string    `json:"version"`
	Threshold   float64   `json:"threshold"`
	Required    bool      `json:"required"`
	TimeoutMS   int       `json:"timeout_ms"`
	Enabled     bool      `json:"enabled"`
}

type GuardrailsCatalog struct {
	Profiles []SecurityProfileItem `json:"profiles"`
	Scanners []ScannerItem         `json:"scanners"`
}

type PolicyVersionItem struct {
	ID          uuid.UUID  `json:"id"`
	PolicyID    uuid.UUID  `json:"policy_id"`
	PolicySlug  string     `json:"policy_slug"`
	PolicyName  string     `json:"policy_name"`
	Version     string     `json:"version"`
	Digest      string     `json:"digest"`
	Status      string     `json:"status"`
	AuthorSub   string     `json:"author_sub"`
	ApproverSub *string    `json:"approver_sub,omitempty"`
	EffectiveAt time.Time  `json:"effective_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type SecurityEventFilter struct {
	Direction string
	Action    string
	Category  string
	Limit     int
}

type SecurityEventItem struct {
	ID             uuid.UUID `json:"id"`
	TenantID       uuid.UUID `json:"tenant_id"`
	RequestID      string    `json:"request_id"`
	Direction      string    `json:"direction"`
	Category       string    `json:"category"`
	Severity       string    `json:"severity"`
	Action         string    `json:"action"`
	ScannerID      string    `json:"scanner_id"`
	ScannerVersion string    `json:"scanner_version"`
	DecisionID     string    `json:"decision_id"`
	CreatedAt      time.Time `json:"created_at"`
}

type AuditLogItem struct {
	ID             uuid.UUID `json:"id"`
	EventID        string    `json:"event_id"`
	ActorID        string    `json:"actor_id"`
	Action         string    `json:"action"`
	Target         string    `json:"target"`
	DeliveryStatus string    `json:"delivery_status"`
	CreatedAt      time.Time `json:"created_at"`
}

type RequestFilter struct {
	Status     string
	ModelAlias string
	HTTPStatus int
	Limit      int
}

type RequestSummaryItem struct {
	RequestID      string    `json:"request_id"`
	AppSlug        string    `json:"app_slug"`
	ModelAlias     string    `json:"model_alias"`
	PolicyVersion  string    `json:"policy_version"`
	Status         string    `json:"status"`
	HTTPStatus     int       `json:"http_status"`
	DurationMS     int       `json:"duration_ms"`
	InputDecision  string    `json:"input_decision"`
	OutputDecision string    `json:"output_decision"`
	ProviderSlug   string    `json:"provider_slug"`
	ProviderMS     int       `json:"provider_ms"`
	TotalTokens    int       `json:"total_tokens"`
	HasTrace       bool      `json:"has_trace"`
	CreatedAt      time.Time `json:"created_at"`
}

type TraceStep struct {
	Step       string `json:"step"`
	Status     string `json:"status"`
	DurationMS int    `json:"duration_ms"`
	Detail     string `json:"detail"`
}

type RequestTraceDetail struct {
	Request            RequestSummaryItem  `json:"request"`
	PromptTokens       int                 `json:"prompt_tokens"`
	CompletionTokens   int                 `json:"completion_tokens"`
	TotalTokens        int                 `json:"total_tokens"`
	InputGuardrailsMS  int                 `json:"input_guardrails_ms"`
	OPAInputMS         int                 `json:"opa_input_ms"`
	ProviderMS         int                 `json:"provider_ms"`
	OutputGuardrailsMS int                 `json:"output_guardrails_ms"`
	OPAOutputMS        int                 `json:"opa_output_ms"`
	InputDecision      string              `json:"input_decision"`
	OutputDecision     string              `json:"output_decision"`
	ProviderSlug       string              `json:"provider_slug"`
	UpstreamModel      string              `json:"upstream_model"`
	ProviderHTTPStatus int                 `json:"provider_http_status"`
	ProviderRequest    any                 `json:"provider_request_json"`
	ProviderResponse   any                 `json:"provider_response_json"`
	ErrorCode          string              `json:"error_code"`
	ErrorMessage       string              `json:"error_message"`
	Timeline           []TraceStep         `json:"timeline"`
	SecurityEvents     []SecurityEventItem `json:"security_events"`
}

type TenantSettingsItem struct {
	TenantID                 uuid.UUID `json:"tenant_id"`
	TenantName               string    `json:"tenant_name"`
	TenantSlug               string    `json:"tenant_slug"`
	TenantStatus             string    `json:"tenant_status"`
	Environment              string    `json:"environment"`
	DefaultProfile           string    `json:"default_profile"`
	AllowedResidencies       []string  `json:"allowed_residencies"`
	AuditRetentionDays       int       `json:"audit_retention_days"`
	DefaultKeyExpiryDays     int       `json:"default_key_expiry_days"`
	RequireKeyExpiry         bool      `json:"require_key_expiry"`
	EnforceHMACAllKeys       bool      `json:"enforce_hmac_all_keys"`
	TenantAllowedCIDRs       []string  `json:"tenant_allowed_cidrs"`
	TenantRateLimitRPM       int       `json:"tenant_rate_limit_rpm"`
	CaptureSanitizedPayloads bool      `json:"capture_sanitized_payloads"`
	MaxBodyBytes             int       `json:"max_body_bytes"`
	RequestTimeoutMS         int       `json:"request_timeout_ms"`
	GuardrailsTimeoutMS      int       `json:"guardrails_timeout_ms"`
	OPATimeoutMS             int       `json:"opa_timeout_ms"`
	AllowBufferedStreaming   bool      `json:"allow_buffered_streaming"`
	CBFailureThreshold       int       `json:"cb_failure_threshold"`
	CBCooldownSeconds        int       `json:"cb_cooldown_seconds"`
	UpdatedAt                time.Time `json:"updated_at"`
}

type ProviderItem struct {
	ID              uuid.UUID         `json:"id"`
	Slug            string            `json:"slug"`
	ProviderType    string            `json:"provider_type"`
	BaseURL         string            `json:"base_url"`
	SecretRef       string            `json:"secret_ref"`
	AuthType        string            `json:"auth_type"`
	AuthHeader      string            `json:"auth_header"`
	APIVersion      string            `json:"api_version"`
	ExtraHeaders    map[string]string `json:"extra_headers"`
	HasStoredSecret bool              `json:"has_stored_secret"`
	SecretLast4     string            `json:"secret_last4"`
	Residency       string            `json:"residency"`
	Status          string            `json:"status"`
	CreatedAt       time.Time         `json:"created_at"`
}

type ProviderUpsertInput struct {
	Slug             string
	ProviderType     string
	BaseURL          string
	SecretRef        string
	SecretCiphertext string
	SecretLast4      string
	ClearSecret      bool
	AuthType         string
	AuthHeader       string
	APIVersion       string
	ExtraHeaders     map[string]string
	Residency        string
	Status           string
}

type ProviderSecretRecord struct {
	Provider         ProviderItem
	SecretCiphertext string
}

type AppRouteItem struct {
	ID          uuid.UUID `json:"id"`
	AppID       uuid.UUID `json:"app_id"`
	AppSlug     string    `json:"app_slug"`
	ModelID     uuid.UUID `json:"model_id"`
	ModelAlias  string    `json:"model_alias"`
	RoutePolicy string    `json:"route_policy"`
	Priority    int       `json:"priority"`
	Residency   string    `json:"residency"`
	Status      string    `json:"status"`
}

type CustomGuardrailRuleItem struct {
	ID          uuid.UUID `json:"id"`
	ProfileName string    `json:"profile_name"`
	Name        string    `json:"name"`
	Direction   string    `json:"direction"`
	MatchType   string    `json:"match_type"`
	Pattern     string    `json:"pattern"`
	Category    string    `json:"category"`
	Action      string    `json:"action"`
	Severity    string    `json:"severity"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type AdminTokenItem struct {
	ID          uuid.UUID  `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Roles       []string   `json:"roles"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type AdminTokenAuthRecord struct {
	ID           uuid.UUID
	TenantID     uuid.UUID
	Name         string
	Roles        []string
	ExpiresAt    *time.Time
	RevokedAt    *time.Time
	TenantStatus string
}

type AnalyticsByModel struct {
	ModelAlias       string  `json:"model_alias"`
	Requests         int64   `json:"requests"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	SpendUSD         float64 `json:"spend_usd"`
}

type AnalyticsByApp struct {
	AppID            uuid.UUID `json:"app_id"`
	AppSlug          string    `json:"app_slug"`
	AppName          string    `json:"app_name"`
	MonthlyBudgetUSD float64   `json:"monthly_budget_usd"`
	BudgetAction     string    `json:"budget_action"`
	MonthSpendUSD    float64   `json:"month_spend_usd"`
	Requests         int64     `json:"requests"`
	TotalTokens      int64     `json:"total_tokens"`
}

type AnalyticsDailyPoint struct {
	Day         string  `json:"day"`
	Requests    int64   `json:"requests"`
	TotalTokens int64   `json:"total_tokens"`
	SpendUSD    float64 `json:"spend_usd"`
}

type AnalyticsResponse struct {
	TotalSpendUSD   float64               `json:"total_spend_usd"`
	MonthSpendUSD   float64               `json:"month_spend_usd"`
	TotalTokens     int64                 `json:"total_tokens"`
	TotalRequests   int64                 `json:"total_requests"`
	BlockedRequests int64                 `json:"blocked_requests"`
	MaskedRequests  int64                 `json:"masked_requests"`
	ByModel         []AnalyticsByModel    `json:"by_model"`
	ByApp           []AnalyticsByApp      `json:"by_app"`
	Daily           []AnalyticsDailyPoint `json:"daily"`
}

type WebhookEndpointItem struct {
	ID              uuid.UUID  `json:"id"`
	Name            string     `json:"name"`
	URL             string     `json:"url"`
	HasSecret       bool       `json:"has_secret"`
	SecretLast4     string     `json:"secret_last4"`
	EventTypes      []string   `json:"event_types"`
	Enabled         bool       `json:"enabled"`
	LastStatus      int        `json:"last_status"`
	LastError       string     `json:"last_error"`
	LastTriggeredAt *time.Time `json:"last_triggered_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

type WebhookUpsertInput struct {
	Name             string
	URL              string
	SecretCiphertext string
	SecretLast4      string
	EventTypes       []string
	Enabled          bool
}

type WebhookSecretRecord struct {
	Endpoint         WebhookEndpointItem
	SecretCiphertext string
}

type OutboxEvent struct {
	ID          uuid.UUID
	TenantID    uuid.UUID
	Topic       string
	PayloadJSON []byte
	Attempts    int
}

type PortalUserItem struct {
	ID          uuid.UUID  `json:"id"`
	TenantID    uuid.UUID  `json:"tenant_id"`
	Username    string     `json:"username"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	AuthSource  string     `json:"auth_source"`
	LDAPDN      string     `json:"ldap_dn,omitempty"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type PortalUserAuthRecord struct {
	User         PortalUserItem
	PasswordHash string
	TenantStatus string
}

type UserSessionAuthRecord struct {
	SessionID    uuid.UUID `json:"session_id"`
	TenantID     uuid.UUID `json:"tenant_id"`
	UserID       uuid.UUID `json:"user_id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	DisplayName  string    `json:"display_name"`
	AuthSource   string    `json:"auth_source"`
	Role         string    `json:"role"`
	UserStatus   string    `json:"user_status"`
	TenantStatus string    `json:"tenant_status"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type LDAPConfigItem struct {
	TenantID           uuid.UUID `json:"tenant_id"`
	Enabled            bool      `json:"enabled"`
	Host               string    `json:"host"`
	Port               int       `json:"port"`
	UseTLS             bool      `json:"use_tls"`
	StartTLS           bool      `json:"start_tls"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify"`
	BaseDN             string    `json:"base_dn"`
	BindDN             string    `json:"bind_dn"`
	HasBindPassword    bool      `json:"has_bind_password"`
	BindPasswordLast4  string    `json:"bind_password_last4"`
	UserFilter         string    `json:"user_filter"`
	UserDNTemplate     string    `json:"user_dn_template"`
	DefaultDomain      string    `json:"default_domain"`
	AutoProvision      bool      `json:"auto_provision"`
	UserType           string    `json:"user_type"`
	SearchSubcontexts  bool      `json:"search_subcontexts"`
	DerefAliases       bool      `json:"deref_aliases"`
	UserAttribute      string    `json:"user_attribute"`
	AttrFirstName      string    `json:"attr_first_name"`
	AttrLastName       string    `json:"attr_last_name"`
	AttrEmail          string    `json:"attr_email"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type LDAPConfigUpdateInput struct {
	Enabled                bool
	Host                   string
	Port                   int
	UseTLS                 bool
	StartTLS               bool
	InsecureSkipVerify     bool
	BaseDN                 string
	BindDN                 string
	BindPasswordCiphertext string
	BindPasswordLast4      string
	ClearBindPassword      bool
	UserFilter             string
	UserDNTemplate         string
	DefaultDomain          string
	AutoProvision          bool
	UserType               string
	SearchSubcontexts      bool
	DerefAliases           bool
	UserAttribute          string
	AttrFirstName          string
	AttrLastName           string
	AttrEmail              string
}

type LDAPConfigSecretRecord struct {
	Config                 LDAPConfigItem
	BindPasswordCiphertext string
}

type ChatConversationItem struct {
	ID         uuid.UUID `json:"id"`
	TenantID   uuid.UUID `json:"tenant_id"`
	UserID     uuid.UUID `json:"user_id"`
	Title      string    `json:"title"`
	ModelAlias string    `json:"model_alias"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type ChatMessageItem struct {
	ID              uuid.UUID `json:"id"`
	ConversationID  uuid.UUID `json:"conversation_id"`
	Role            string    `json:"role"`
	Content         string    `json:"content"`
	AttachmentsJSON any       `json:"attachments"`
	GuardrailsState string    `json:"guardrails_status"`
	GuardrailsJSON  any       `json:"guardrails_detail"`
	RequestID       string    `json:"request_id,omitempty"`
	LatencyMS       int       `json:"latency_ms"`
	TotalTokens     int       `json:"total_tokens"`
	CreatedAt       time.Time `json:"created_at"`
}

type Store interface {
	Ping(ctx context.Context) error
	GetOverview(ctx context.Context, tenantID uuid.UUID) (*OverviewStats, error)
	ListApplications(ctx context.Context, tenantID uuid.UUID) ([]Application, error)
	CreateApplication(ctx context.Context, tenantID uuid.UUID, slug, name, actorID string) (*Application, error)
	UpdateApplication(ctx context.Context, tenantID, appID uuid.UUID, name, status, profileName string, monthlyBudgetUSD float64, budgetAction, actorID string) (*Application, error)
	ListAPIKeys(ctx context.Context, tenantID uuid.UUID) ([]APIKeyItem, error)
	CreateAPIKey(ctx context.Context, tenantID uuid.UUID, in APIKeyCreateInput, actorID string) (*APIKeyItem, error)
	UpdateAPIKey(ctx context.Context, tenantID, keyID uuid.UUID, in APIKeyUpdateInput, actorID string) (*APIKeyItem, bool, error)
	RotateAPIKey(ctx context.Context, tenantID, keyID uuid.UUID, newHash, newPrefix, actorID string) (*APIKeyItem, error)
	RevokeAPIKey(ctx context.Context, tenantID, keyID uuid.UUID, actorID string) error
	ListAdminTokens(ctx context.Context, tenantID uuid.UUID) ([]AdminTokenItem, error)
	CreateAdminToken(ctx context.Context, tenantID uuid.UUID, name, tokenHash, tokenPrefix string, roles []string, expiresAt *time.Time, actorID string) (*AdminTokenItem, error)
	RevokeAdminToken(ctx context.Context, tenantID, tokenID uuid.UUID, actorID string) error
	ResolveAdminToken(ctx context.Context, tokenHash string) (*AdminTokenAuthRecord, error)
	GetAnalytics(ctx context.Context, tenantID uuid.UUID) (*AnalyticsResponse, error)
	ListWebhooks(ctx context.Context, tenantID uuid.UUID) ([]WebhookEndpointItem, error)
	CreateWebhook(ctx context.Context, tenantID uuid.UUID, in WebhookUpsertInput, actorID string) (*WebhookEndpointItem, error)
	UpdateWebhook(ctx context.Context, tenantID, webhookID uuid.UUID, in WebhookUpsertInput, actorID string) (*WebhookEndpointItem, error)
	DeleteWebhook(ctx context.Context, tenantID, webhookID uuid.UUID, actorID string) error
	GetWebhookWithSecret(ctx context.Context, tenantID, webhookID uuid.UUID) (*WebhookSecretRecord, error)
	RecordWebhookDelivery(ctx context.Context, tenantID, webhookID uuid.UUID, status int, errMsg string) error
	ListActiveTenantIDs(ctx context.Context) ([]uuid.UUID, error)
	ClaimPendingOutbox(ctx context.Context, tenantID uuid.UUID, limit int) ([]OutboxEvent, error)
	MarkOutboxStatus(ctx context.Context, tenantID, eventID uuid.UUID, status string, attempts int) error
	ListModelsAndRoutes(ctx context.Context, tenantID uuid.UUID) ([]ModelRouteItem, error)
	CreateModel(ctx context.Context, tenantID, providerID uuid.UUID, modelAlias, upstreamModel, residency, fallbackModelAlias string, inputCostPer1M, outputCostPer1M float64, actorID string) (*ModelRouteItem, error)
	UpdateModel(ctx context.Context, tenantID, modelID uuid.UUID, upstreamModel, residency, status, fallbackModelAlias string, inputCostPer1M, outputCostPer1M float64, actorID string) error
	ListProviders(ctx context.Context, tenantID uuid.UUID) ([]ProviderItem, error)
	CreateProvider(ctx context.Context, tenantID uuid.UUID, in ProviderUpsertInput, actorID string) (*ProviderItem, error)
	UpdateProvider(ctx context.Context, tenantID, providerID uuid.UUID, in ProviderUpsertInput, actorID string) error
	GetProviderForTest(ctx context.Context, tenantID, providerID uuid.UUID) (*ProviderSecretRecord, error)
	ListModelRoutes(ctx context.Context, tenantID uuid.UUID) ([]AppRouteItem, error)
	UpsertModelRoute(ctx context.Context, tenantID, appID, modelID uuid.UUID, routePolicy string, priority int, status, actorID string) (*AppRouteItem, error)
	UpdateModelRoute(ctx context.Context, tenantID, routeID uuid.UUID, routePolicy string, priority int, status, actorID string) error
	ListGuardrails(ctx context.Context, tenantID uuid.UUID) (*GuardrailsCatalog, error)
	UpdateSecurityProfile(ctx context.Context, tenantID, profileID uuid.UUID, strictBuffer bool, actorID string) error
	UpdateScanner(ctx context.Context, tenantID, scannerRowID uuid.UUID, threshold float64, required bool, timeoutMS int, enabled bool, actorID string) error
	ListCustomRules(ctx context.Context, tenantID uuid.UUID) ([]CustomGuardrailRuleItem, error)
	CreateCustomRule(ctx context.Context, tenantID uuid.UUID, rule CustomGuardrailRuleItem, actorID string) (*CustomGuardrailRuleItem, error)
	UpdateCustomRule(ctx context.Context, tenantID, ruleID uuid.UUID, rule CustomGuardrailRuleItem, actorID string) (*CustomGuardrailRuleItem, error)
	DeleteCustomRule(ctx context.Context, tenantID, ruleID uuid.UUID, actorID string) error
	ListPolicies(ctx context.Context, tenantID uuid.UUID) ([]PolicyVersionItem, error)
	PublishPolicyVersion(ctx context.Context, tenantID, policyID uuid.UUID, version, bundleRego, actorID string) (*PolicyVersionItem, error)
	ActivatePolicyVersion(ctx context.Context, tenantID, versionID uuid.UUID, actorID string) (*PolicyVersionItem, error)
	ListSecurityEvents(ctx context.Context, tenantID uuid.UUID, filter SecurityEventFilter) ([]SecurityEventItem, error)
	ListAuditLogs(ctx context.Context, tenantID uuid.UUID, limit int) ([]AuditLogItem, error)
	ListRequests(ctx context.Context, tenantID uuid.UUID, filter RequestFilter) ([]RequestSummaryItem, error)
	GetRequestTraceDetail(ctx context.Context, tenantID uuid.UUID, requestID string) (*RequestTraceDetail, error)
	GetTenantSettings(ctx context.Context, tenantID uuid.UUID) (*TenantSettingsItem, error)
	UpdateTenantSettings(ctx context.Context, tenantID uuid.UUID, settings TenantSettingsItem, actorID string) (*TenantSettingsItem, error)
	ListPortalUsers(ctx context.Context, tenantID uuid.UUID) ([]PortalUserItem, error)
	CreatePortalUser(ctx context.Context, tenantID uuid.UUID, username, email, displayName, passwordHash, role, actorID string) (*PortalUserItem, error)
	UpdatePortalUser(ctx context.Context, tenantID, userID uuid.UUID, displayName, email, passwordHash, role, status, actorID string) (*PortalUserItem, error)
	DeletePortalUser(ctx context.Context, tenantID, userID uuid.UUID, actorID string) error
	GetPortalUserForLogin(ctx context.Context, tenantID uuid.UUID, username string) (*PortalUserAuthRecord, error)
	UpsertLDAPUser(ctx context.Context, tenantID uuid.UUID, username, email, displayName, ldapDN string) (*PortalUserItem, error)
	CreateUserSession(ctx context.Context, tenantID, userID uuid.UUID, tokenHash string, expiresAt time.Time) error
	ResolveUserSession(ctx context.Context, tokenHash string) (*UserSessionAuthRecord, error)
	RevokeUserSession(ctx context.Context, tenantID, sessionID uuid.UUID) error
	GetLDAPConfig(ctx context.Context, tenantID uuid.UUID) (*LDAPConfigItem, error)
	GetLDAPConfigWithSecret(ctx context.Context, tenantID uuid.UUID) (*LDAPConfigSecretRecord, error)
	UpdateLDAPConfig(ctx context.Context, tenantID uuid.UUID, in LDAPConfigUpdateInput, actorID string) (*LDAPConfigItem, error)
	ListConversations(ctx context.Context, tenantID, userID uuid.UUID) ([]ChatConversationItem, error)
	CreateConversation(ctx context.Context, tenantID, userID uuid.UUID, title, modelAlias string) (*ChatConversationItem, error)
	GetConversation(ctx context.Context, tenantID, userID, convID uuid.UUID) (*ChatConversationItem, error)
	DeleteConversation(ctx context.Context, tenantID, userID, convID uuid.UUID) error
	ListChatMessages(ctx context.Context, tenantID, userID, convID uuid.UUID) ([]ChatMessageItem, error)
	AppendChatMessage(ctx context.Context, tenantID, userID, convID uuid.UUID, msg ChatMessageItem) (*ChatMessageItem, error)
	RecordFileGuardrailsBlock(ctx context.Context, tenantID uuid.UUID, requestID, actorID, filename, detectedType string, categories []string, durationMS int) error
}

type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PostgresStore) withTenantTx(ctx context.Context, tenantID uuid.UUID, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant_id', $1, true)`, tenantID.String()); err != nil {
		return fmt.Errorf("set rls tenant: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) GetOverview(ctx context.Context, tenantID uuid.UUID) (*OverviewStats, error) {
	stats := &OverviewStats{RecentRequests: []RecentRequest{}}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT
				COUNT(*)::int,
				COUNT(*) FILTER (WHERE http_status = 200)::int,
				COUNT(*) FILTER (WHERE http_status = 422)::int,
				COUNT(*) FILTER (WHERE http_status >= 400 AND http_status <> 422)::int,
				COALESCE(AVG(duration_ms), 0)::float8
			FROM ai_requests
			WHERE tenant_id = $1
		`, tenantID).Scan(
			&stats.TotalRequests,
			&stats.CompletedRequests,
			&stats.BlockedRequests,
			&stats.ErrorRequests,
			&stats.AvgLatencyMS,
		); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*)::int
			FROM policy_decisions
			WHERE tenant_id = $1 AND decision = 'MASK'
		`, tenantID).Scan(&stats.MaskedDecisions); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			SELECT
				COALESCE(SUM(prompt_tokens), 0)::int,
				COALESCE(SUM(completion_tokens), 0)::int,
				COALESCE(SUM(total_tokens), 0)::int
			FROM usage_records
			WHERE tenant_id = $1
		`, tenantID).Scan(
			&stats.TotalPromptTokens,
			&stats.TotalOutputTokens,
			&stats.TotalTokens,
		); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `
			SELECT request_id, model_alias, policy_version, status, http_status, duration_ms, created_at
			FROM ai_requests
			WHERE tenant_id = $1
			ORDER BY created_at DESC
			LIMIT 20
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var r RecentRequest
			if err := rows.Scan(&r.RequestID, &r.ModelAlias, &r.PolicyVersion, &r.Status, &r.HTTPStatus, &r.DurationMS, &r.CreatedAt); err != nil {
				return err
			}
			stats.RecentRequests = append(stats.RecentRequests, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return stats, nil
}

func (s *PostgresStore) ListApplications(ctx context.Context, tenantID uuid.UUID) ([]Application, error) {
	items := []Application{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				a.id, a.tenant_id, a.slug, a.name, a.status,
				COALESCE((
					SELECT sp.name
					FROM policy_bindings pb
					JOIN security_profiles sp ON sp.tenant_id = pb.tenant_id AND sp.id = pb.profile_id
					WHERE pb.tenant_id = a.tenant_id AND pb.app_id = a.id AND pb.status = 'active'
					ORDER BY pb.created_at DESC
					LIMIT 1
				), 'standard') AS profile_name,
				a.monthly_budget_usd::float8, a.budget_action,
				a.created_at
			FROM applications a
			WHERE a.tenant_id = $1
			ORDER BY a.created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Application
			if err := rows.Scan(&a.ID, &a.TenantID, &a.Slug, &a.Name, &a.Status, &a.ProfileName, &a.MonthlyBudgetUSD, &a.BudgetAction, &a.CreatedAt); err != nil {
				return err
			}
			items = append(items, a)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateApplication(ctx context.Context, tenantID uuid.UUID, slug, name, actorID string) (*Application, error) {
	var app Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO applications (tenant_id, slug, name, status)
			VALUES ($1, $2, $3, 'active')
			RETURNING id, tenant_id, slug, name, status, monthly_budget_usd::float8, budget_action, created_at
		`, tenantID, slug, name).Scan(&app.ID, &app.TenantID, &app.Slug, &app.Name, &app.Status, &app.MonthlyBudgetUSD, &app.BudgetAction, &app.CreatedAt)
		if err != nil {
			return fmt.Errorf("insert application: %w", err)
		}

		// Bind default active policy and standard profile so new apps can immediately authenticate & route
		_, _ = tx.Exec(ctx, `
			INSERT INTO policy_bindings (tenant_id, app_id, policy_version_id, profile_id, status)
			SELECT $1, $2, pv.id, sp.id, 'active'
			FROM policy_versions pv
			CROSS JOIN security_profiles sp
			WHERE pv.tenant_id = $1 AND pv.status = 'active'
			  AND sp.tenant_id = $1 AND sp.name = 'standard'
			ORDER BY pv.effective_at DESC
			LIMIT 1
			ON CONFLICT DO NOTHING
		`, tenantID, app.ID)

		_, _ = tx.Exec(ctx, `
			INSERT INTO model_routes (tenant_id, app_id, model_id, route_policy, priority, residency, price_version, status)
			SELECT $1, $2, m.id, 'primary', 10, m.residency, 'v1', 'active'
			FROM models m
			WHERE m.tenant_id = $1 AND m.status = 'active'
			ON CONFLICT DO NOTHING
		`, tenantID, app.ID)

		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'application.created', $4, 'recorded')
		`, tenantID, "evt_app_"+uuid.NewString(), actorID, "app:"+slug); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &app, nil
}

func (s *PostgresStore) ListAPIKeys(ctx context.Context, tenantID uuid.UUID) ([]APIKeyItem, error) {
	items := []APIKeyItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				k.id, k.app_id, a.slug, k.name, k.key_prefix, k.roles,
				k.expires_at, k.revoked_at,
				k.rate_limit_rpm, k.rate_limit_tpm, k.daily_token_quota,
				COALESCE((
					SELECT SUM(ur.total_tokens)::bigint
					FROM usage_records ur
					JOIN request_attempts ra ON ra.tenant_id = ur.tenant_id AND ra.id = ur.attempt_id
					JOIN ai_requests ar ON ar.tenant_id = ra.tenant_id AND ar.id = ra.ai_request_id
					WHERE ar.tenant_id = k.tenant_id
					  AND ar.api_key_id = k.id
					  AND ar.created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC')
				), 0)::bigint,
				k.allowed_cidrs, k.allowed_models,
				k.require_hmac_signature, (k.hmac_secret_ciphertext <> ''), k.hmac_secret_last4,
				k.created_at
			FROM api_keys k
			JOIN applications a ON a.tenant_id = k.tenant_id AND a.id = k.app_id
			WHERE k.tenant_id = $1
			ORDER BY k.created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k APIKeyItem
			if err := rows.Scan(
				&k.ID, &k.AppID, &k.AppSlug, &k.Name, &k.KeyPrefix, &k.Roles,
				&k.ExpiresAt, &k.RevokedAt,
				&k.RateLimitRPM, &k.RateLimitTPM, &k.DailyTokenQuota, &k.DailyTokensUsed,
				&k.AllowedCIDRs, &k.AllowedModels,
				&k.RequireHMACSignature, &k.HasHMACSecret, &k.HMACSecretLast4,
				&k.CreatedAt,
			); err != nil {
				return err
			}
			if k.AllowedCIDRs == nil {
				k.AllowedCIDRs = []string{}
			}
			if k.AllowedModels == nil {
				k.AllowedModels = []string{}
			}
			items = append(items, k)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) CreateAPIKey(ctx context.Context, tenantID uuid.UUID, in APIKeyCreateInput, actorID string) (*APIKeyItem, error) {
	var item APIKeyItem
	cidrs := nonNilSlice(in.AllowedCIDRs)
	models := nonNilSlice(in.AllowedModels)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var appSlug string
		if err := tx.QueryRow(ctx, `SELECT slug FROM applications WHERE tenant_id = $1 AND id = $2`, tenantID, in.AppID).Scan(&appSlug); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if err := tx.QueryRow(ctx, `
			INSERT INTO api_keys (
				tenant_id, app_id, name, key_hash, key_prefix, roles, expires_at,
				rate_limit_rpm, rate_limit_tpm, daily_token_quota,
				allowed_cidrs, allowed_models,
				require_hmac_signature, hmac_secret_ciphertext, hmac_secret_last4
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
			RETURNING
				id, app_id, name, key_prefix, roles, expires_at, revoked_at,
				rate_limit_rpm, rate_limit_tpm, daily_token_quota,
				allowed_cidrs, allowed_models,
				require_hmac_signature, (hmac_secret_ciphertext <> ''), hmac_secret_last4,
				created_at
		`,
			tenantID, in.AppID, in.Name, in.KeyHash, in.KeyPrefix, in.Roles, in.ExpiresAt,
			in.RateLimitRPM, in.RateLimitTPM, in.DailyTokenQuota,
			cidrs, models,
			in.RequireHMACSignature, in.HMACSecretCiphertext, in.HMACSecretLast4,
		).Scan(
			&item.ID, &item.AppID, &item.Name, &item.KeyPrefix, &item.Roles, &item.ExpiresAt, &item.RevokedAt,
			&item.RateLimitRPM, &item.RateLimitTPM, &item.DailyTokenQuota,
			&item.AllowedCIDRs, &item.AllowedModels,
			&item.RequireHMACSignature, &item.HasHMACSecret, &item.HMACSecretLast4,
			&item.CreatedAt,
		); err != nil {
			return err
		}
		item.AppSlug = appSlug
		item.AllowedCIDRs = nonNilSlice(item.AllowedCIDRs)
		item.AllowedModels = nonNilSlice(item.AllowedModels)

		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'api_key.created', $4, 'recorded')
		`, tenantID, "evt_key_"+uuid.NewString(), actorID, "key_prefix:"+in.KeyPrefix); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *PostgresStore) UpdateAPIKey(ctx context.Context, tenantID, keyID uuid.UUID, in APIKeyUpdateInput, actorID string) (*APIKeyItem, bool, error) {
	var item APIKeyItem
	var hasSecretBefore bool
	cidrs := nonNilSlice(in.AllowedCIDRs)
	models := nonNilSlice(in.AllowedModels)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT (hmac_secret_ciphertext <> '')
			FROM api_keys
			WHERE tenant_id = $1 AND id = $2
		`, tenantID, keyID).Scan(&hasSecretBefore); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if err := tx.QueryRow(ctx, `
			UPDATE api_keys k
			SET
				name = $3,
				expires_at = CASE WHEN $4 THEN NULL WHEN $5::timestamptz IS NOT NULL THEN $5 ELSE k.expires_at END,
				rate_limit_rpm = $6,
				rate_limit_tpm = $7,
				daily_token_quota = $8,
				allowed_cidrs = $9,
				allowed_models = $10,
				require_hmac_signature = $11,
				hmac_secret_ciphertext = CASE WHEN $12 <> '' THEN $12 ELSE k.hmac_secret_ciphertext END,
				hmac_secret_last4 = CASE WHEN $12 <> '' THEN $13 ELSE k.hmac_secret_last4 END
			FROM applications a
			WHERE k.tenant_id = $1 AND k.id = $2
			  AND a.tenant_id = k.tenant_id AND a.id = k.app_id
			RETURNING
				k.id, k.app_id, a.slug, k.name, k.key_prefix, k.roles,
				k.expires_at, k.revoked_at,
				k.rate_limit_rpm, k.rate_limit_tpm, k.daily_token_quota,
				k.allowed_cidrs, k.allowed_models,
				k.require_hmac_signature, (k.hmac_secret_ciphertext <> ''), k.hmac_secret_last4,
				k.created_at
		`,
			tenantID, keyID, in.Name, in.ClearExpiry, in.ExpiresAt,
			in.RateLimitRPM, in.RateLimitTPM, in.DailyTokenQuota,
			cidrs, models,
			in.RequireHMACSignature, in.HMACSecretCiphertext, in.HMACSecretLast4,
		).Scan(
			&item.ID, &item.AppID, &item.AppSlug, &item.Name, &item.KeyPrefix, &item.Roles,
			&item.ExpiresAt, &item.RevokedAt,
			&item.RateLimitRPM, &item.RateLimitTPM, &item.DailyTokenQuota,
			&item.AllowedCIDRs, &item.AllowedModels,
			&item.RequireHMACSignature, &item.HasHMACSecret, &item.HMACSecretLast4,
			&item.CreatedAt,
		); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		item.AllowedCIDRs = nonNilSlice(item.AllowedCIDRs)
		item.AllowedModels = nonNilSlice(item.AllowedModels)

		_, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'api_key.updated', $4, 'recorded')
		`, tenantID, "evt_keyu_"+uuid.NewString(), actorID, fmt.Sprintf("key_prefix:%s(rpm=%d,hmac=%t)", item.KeyPrefix, item.RateLimitRPM, item.RequireHMACSignature))
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return &item, !hasSecretBefore, nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *PostgresStore) RevokeAPIKey(ctx context.Context, tenantID, keyID uuid.UUID, actorID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var keyPrefix string
		err := tx.QueryRow(ctx, `
			UPDATE api_keys
			SET revoked_at = COALESCE(revoked_at, NOW())
			WHERE tenant_id = $1 AND id = $2
			RETURNING key_prefix
		`, tenantID, keyID).Scan(&keyPrefix)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'api_key.revoked', $4, 'recorded')
		`, tenantID, "evt_rev_"+uuid.NewString(), actorID, "key_prefix:"+keyPrefix)
		return err
	})
}

func (s *PostgresStore) ListModelsAndRoutes(ctx context.Context, tenantID uuid.UUID) ([]ModelRouteItem, error) {
	items := []ModelRouteItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				m.id, m.model_alias, m.upstream_model, m.residency, m.status, COALESCE(m.fallback_model_alias, ''),
				m.input_cost_per_1m::float8, m.output_cost_per_1m::float8,
				p.slug, p.provider_type, p.secret_ref,
				COUNT(mr.id) FILTER (WHERE mr.status = 'active')::int AS route_count
			FROM models m
			JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
			LEFT JOIN model_routes mr ON mr.tenant_id = m.tenant_id AND mr.model_id = m.id
			WHERE m.tenant_id = $1
			GROUP BY m.id, m.model_alias, m.upstream_model, m.residency, m.status, m.fallback_model_alias, m.input_cost_per_1m, m.output_cost_per_1m, p.slug, p.provider_type, p.secret_ref
			ORDER BY m.model_alias ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ModelRouteItem
			if err := rows.Scan(
				&r.ModelID, &r.ModelAlias, &r.UpstreamModel, &r.Residency, &r.ModelStatus, &r.FallbackModelAlias,
				&r.InputCostPer1M, &r.OutputCostPer1M,
				&r.ProviderSlug, &r.ProviderType, &r.SecretRef, &r.RouteCount,
			); err != nil {
				return err
			}
			items = append(items, r)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) ListGuardrails(ctx context.Context, tenantID uuid.UUID) (*GuardrailsCatalog, error) {
	cat := &GuardrailsCatalog{Profiles: []SecurityProfileItem{}, Scanners: []ScannerItem{}}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		pRows, err := tx.Query(ctx, `
			SELECT id, name, strict_buffer, created_at
			FROM security_profiles
			WHERE tenant_id = $1
			ORDER BY name ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer pRows.Close()
		for pRows.Next() {
			var p SecurityProfileItem
			if err := pRows.Scan(&p.ID, &p.Name, &p.StrictBuffer, &p.CreatedAt); err != nil {
				return err
			}
			cat.Profiles = append(cat.Profiles, p)
		}
		if err := pRows.Err(); err != nil {
			return err
		}

		sRows, err := tx.Query(ctx, `
			SELECT sc.id, sp.name, sc.scanner_id, sc.version, sc.threshold::float8, sc.required, sc.timeout_ms, sc.enabled
			FROM scanners sc
			JOIN security_profiles sp ON sp.tenant_id = sc.tenant_id AND sp.id = sc.profile_id
			WHERE sc.tenant_id = $1
			ORDER BY sp.name ASC, sc.scanner_id ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer sRows.Close()
		for sRows.Next() {
			var sc ScannerItem
			if err := sRows.Scan(&sc.ID, &sc.ProfileName, &sc.ScannerID, &sc.Version, &sc.Threshold, &sc.Required, &sc.TimeoutMS, &sc.Enabled); err != nil {
				return err
			}
			cat.Scanners = append(cat.Scanners, sc)
		}
		return sRows.Err()
	})
	if err != nil {
		return nil, err
	}
	return cat, nil
}

func (s *PostgresStore) ListPolicies(ctx context.Context, tenantID uuid.UUID) ([]PolicyVersionItem, error) {
	items := []PolicyVersionItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				pv.id, pv.policy_id, p.slug, p.name, pv.version, pv.digest, pv.status,
				pv.author_sub, pv.approver_sub, pv.effective_at, pv.expires_at, pv.created_at
			FROM policy_versions pv
			JOIN policies p ON p.tenant_id = pv.tenant_id AND p.id = pv.policy_id
			WHERE pv.tenant_id = $1
			ORDER BY pv.created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pv PolicyVersionItem
			if err := rows.Scan(
				&pv.ID, &pv.PolicyID, &pv.PolicySlug, &pv.PolicyName, &pv.Version, &pv.Digest, &pv.Status,
				&pv.AuthorSub, &pv.ApproverSub, &pv.EffectiveAt, &pv.ExpiresAt, &pv.CreatedAt,
			); err != nil {
				return err
			}
			items = append(items, pv)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) PublishPolicyVersion(ctx context.Context, tenantID, policyID uuid.UUID, version, bundleRego, actorID string) (*PolicyVersionItem, error) {
	var out PolicyVersionItem
	if bundleRego == "" {
		bundleRego = "package ai.guardrails"
	}
	sum := sha256.Sum256([]byte(bundleRego + ":" + version))
	digest := "sha256:" + hex.EncodeToString(sum[:])

	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var policySlug, policyName string
		if err := tx.QueryRow(ctx, `
			SELECT slug, name FROM policies WHERE tenant_id = $1 AND id = $2
		`, tenantID, policyID).Scan(&policySlug, &policyName); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Supersede previous active versions for this policy
		if _, err := tx.Exec(ctx, `
			UPDATE policy_versions
			SET status = 'rolled_back'
			WHERE tenant_id = $1 AND policy_id = $2 AND status = 'active'
		`, tenantID, policyID); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx, `
			INSERT INTO policy_versions (
				tenant_id, policy_id, version, digest, bundle_rego, status, author_sub, approver_sub, effective_at
			) VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, NOW())
			RETURNING id, policy_id, version, digest, status, author_sub, approver_sub, effective_at, expires_at, created_at
		`, tenantID, policyID, version, digest, bundleRego, actorID, actorID).Scan(
			&out.ID, &out.PolicyID, &out.Version, &out.Digest, &out.Status,
			&out.AuthorSub, &out.ApproverSub, &out.EffectiveAt, &out.ExpiresAt, &out.CreatedAt,
		); err != nil {
			return err
		}
		out.PolicySlug = policySlug
		out.PolicyName = policyName

		// Update active bindings for tenant apps to point to the newly published immutable version
		if _, err := tx.Exec(ctx, `
			INSERT INTO policy_bindings (tenant_id, app_id, policy_version_id, profile_id, status)
			SELECT $1, a.id, $2, sp.id, 'active'
			FROM applications a
			CROSS JOIN LATERAL (
				SELECT id FROM security_profiles WHERE tenant_id = $1 AND name = 'standard' LIMIT 1
			) sp
			WHERE a.tenant_id = $1
			ON CONFLICT (tenant_id, app_id, policy_version_id) DO NOTHING
		`, tenantID, out.ID); err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_logs (tenant_id, event_id, actor_id, action, target, delivery_status)
			VALUES ($1, $2, $3, 'policy.published', $4, 'recorded')
		`, tenantID, "evt_pol_"+uuid.NewString(), actorID, fmt.Sprintf("%s@%s", policySlug, version)); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *PostgresStore) ListSecurityEvents(ctx context.Context, tenantID uuid.UUID, filter SecurityEventFilter) ([]SecurityEventItem, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	items := []SecurityEventItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT
				se.id, se.tenant_id, ar.request_id, se.direction, se.category,
				se.severity, se.action, se.scanner_id, se.scanner_version, se.decision_id, se.created_at
			FROM security_events se
			JOIN ai_requests ar ON ar.tenant_id = se.tenant_id AND ar.id = se.ai_request_id
			WHERE se.tenant_id = $1
			  AND ($2 = '' OR se.direction = $2)
			  AND ($3 = '' OR se.action = $3)
			  AND ($4 = '' OR se.category = $4)
			ORDER BY se.created_at DESC
			LIMIT $5
		`, tenantID, filter.Direction, filter.Action, filter.Category, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e SecurityEventItem
			if err := rows.Scan(
				&e.ID, &e.TenantID, &e.RequestID, &e.Direction, &e.Category,
				&e.Severity, &e.Action, &e.ScannerID, &e.ScannerVersion, &e.DecisionID, &e.CreatedAt,
			); err != nil {
				return err
			}
			items = append(items, e)
		}
		return rows.Err()
	})
	return items, err
}

func (s *PostgresStore) ListAuditLogs(ctx context.Context, tenantID uuid.UUID, limit int) ([]AuditLogItem, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	items := []AuditLogItem{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, event_id, actor_id, action, target, delivery_status, created_at
			FROM audit_logs
			WHERE tenant_id = $1
			ORDER BY created_at DESC
			LIMIT $2
		`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a AuditLogItem
			if err := rows.Scan(&a.ID, &a.EventID, &a.ActorID, &a.Action, &a.Target, &a.DeliveryStatus, &a.CreatedAt); err != nil {
				return err
			}
			items = append(items, a)
		}
		return rows.Err()
	})
	return items, err
}
