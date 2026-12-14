export const DEFAULT_ADMIN_TOKEN = "adm_dev_local_admin_token_0001";
export const DEFAULT_GATEWAY_KEY = "gw_dev_local_test_key_0001";

export function getStoredAdminToken(): string {
  return localStorage.getItem("ai_guardrails_admin_token") || DEFAULT_ADMIN_TOKEN;
}

export function setStoredAdminToken(token: string): void {
  localStorage.setItem("ai_guardrails_admin_token", token);
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getStoredAdminToken();
  const res = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
      ...(init?.headers || {}),
    },
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data?.error?.message || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return data as T;
}

export interface RecentRequest {
  request_id: string;
  model_alias: string;
  policy_version: string;
  status: string;
  http_status: number;
  duration_ms: number;
  created_at: string;
}

export interface OverviewResponse {
  stats: {
    total_requests: number;
    completed_requests: number;
    blocked_requests: number;
    masked_decisions: number;
    error_requests: number;
    avg_latency_ms: number;
    total_prompt_tokens: number;
    total_output_tokens: number;
    total_tokens: number;
    recent_requests: RecentRequest[];
  };
  services: Record<string, string>;
}

export interface ApplicationItem {
  id: string;
  tenant_id: string;
  slug: string;
  name: string;
  status: string;
  profile_name: string;
  monthly_budget_usd: number;
  budget_action: "warn" | "block";
  created_at: string;
}

export interface APIKeyItem {
  id: string;
  app_id: string;
  app_slug: string;
  name: string;
  key_prefix: string;
  roles: string[];
  expires_at?: string;
  revoked_at?: string;
  rate_limit_rpm: number;
  rate_limit_tpm: number;
  daily_token_quota: number;
  daily_tokens_used: number;
  allowed_cidrs: string[];
  allowed_models: string[];
  require_hmac_signature: boolean;
  has_hmac_secret: boolean;
  hmac_secret_last4: string;
  created_at: string;
}

export interface APIKeyPolicyPayload {
  name?: string;
  expires_in_days?: number;
  clear_expiry?: boolean;
  rate_limit_rpm: number;
  rate_limit_tpm: number;
  daily_token_quota: number;
  allowed_cidrs: string[];
  allowed_models: string[];
  require_hmac_signature: boolean;
  rotate_hmac_secret?: boolean;
}

export interface ModelRouteItem {
  model_id: string;
  model_alias: string;
  upstream_model: string;
  residency: string;
  model_status: string;
  fallback_model_alias: string;
  input_cost_per_1m: number;
  output_cost_per_1m: number;
  provider_slug: string;
  provider_type: string;
  secret_ref: string;
  route_count: number;
}

export interface GuardrailsCatalog {
  profiles: { id: string; name: string; strict_buffer: boolean; created_at: string }[];
  scanners: {
    id: string;
    profile_name: string;
    scanner_id: string;
    version: string;
    threshold: number;
    required: boolean;
    timeout_ms: number;
    enabled: boolean;
  }[];
}

export interface PolicyVersionItem {
  id: string;
  policy_id: string;
  policy_slug: string;
  policy_name: string;
  version: string;
  digest: string;
  status: string;
  author_sub: string;
  approver_sub?: string;
  effective_at: string;
  created_at: string;
}

export interface SecurityEventItem {
  id: string;
  request_id: string;
  direction: string;
  category: string;
  severity: string;
  action: string;
  scanner_id: string;
  scanner_version: string;
  decision_id: string;
  created_at: string;
}

export interface AuditLogItem {
  id: string;
  event_id: string;
  actor_id: string;
  action: string;
  target: string;
  delivery_status: string;
  created_at: string;
}

export interface DryRunResponse {
  decision: "ALLOW" | "MASK" | "BLOCK";
  policy_version: string;
  findings: {
    segment_id: string;
    start: number;
    end: number;
    category: string;
    severity: string;
    scanner: string;
    confidence: number;
  }[];
  sanitized_segments: { id: string; role: string; text: string }[];
  mandatory_ok: boolean;
  duration_ms: number;
}

export interface PlaygroundChatResponse {
  http_status: number;
  latency_ms: number;
  body: Record<string, unknown>;
}

export interface RequestSummaryItem {
  request_id: string;
  app_slug: string;
  model_alias: string;
  policy_version: string;
  status: string;
  http_status: number;
  duration_ms: number;
  input_decision: string;
  output_decision: string;
  provider_slug: string;
  provider_ms: number;
  total_tokens: number;
  has_trace: boolean;
  created_at: string;
}

export interface TraceStep {
  step: string;
  status: string;
  duration_ms: number;
  detail: string;
}

export interface RequestTraceDetail {
  request: RequestSummaryItem;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  input_guardrails_ms: number;
  opa_input_ms: number;
  provider_ms: number;
  output_guardrails_ms: number;
  opa_output_ms: number;
  input_decision: string;
  output_decision: string;
  provider_slug: string;
  upstream_model: string;
  provider_http_status: number;
  provider_request_json?: unknown;
  provider_response_json?: unknown;
  error_code: string;
  error_message: string;
  timeline: TraceStep[];
  security_events: SecurityEventItem[];
}

export interface TenantSettingsItem {
  tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
  tenant_status: string;
  environment: "development" | "staging" | "production";
  default_profile: "standard" | "restricted" | "monitor";
  allowed_residencies: string[];
  audit_retention_days: number;
  default_key_expiry_days: number;
  require_key_expiry: boolean;
  enforce_hmac_all_keys: boolean;
  tenant_allowed_cidrs: string[];
  tenant_rate_limit_rpm: number;
  capture_sanitized_payloads: boolean;
  max_body_bytes: number;
  request_timeout_ms: number;
  guardrails_timeout_ms: number;
  opa_timeout_ms: number;
  allow_buffered_streaming: boolean;
  cb_failure_threshold: number;
  cb_cooldown_seconds: number;
  updated_at: string;
}

export interface CircuitBreakerItem {
  provider_slug: string;
  state: "closed" | "open" | "half_open";
  consecutive_failures: number;
  total_failures: number;
  total_successes: number;
  last_error?: string;
  last_failure_at?: string;
  opened_at?: string;
  retry_after_seconds: number;
}

export interface ProviderItem {
  id: string;
  slug: string;
  provider_type: string;
  base_url: string;
  secret_ref: string;
  auth_type: string;
  auth_header: string;
  api_version: string;
  extra_headers: Record<string, string>;
  has_stored_secret: boolean;
  secret_last4: string;
  residency: string;
  status: string;
  created_at: string;
}

export interface ProviderTestResult {
  ok: boolean;
  provider_type: string;
  target_url: string;
  http_status: number;
  latency_ms: number;
  message: string;
  sample_models?: string[];
}

export interface DiscoveredModel {
  id: string;
  owned_by?: string;
}

export interface DiscoverModelsResponse {
  ok: boolean;
  target_url: string;
  http_status: number;
  latency_ms: number;
  message: string;
  models: DiscoveredModel[];
}

export interface ImportModelsResponse {
  imported: number;
  skipped: number;
  items: ModelRouteItem[];
}

export interface CustomGuardrailRuleItem {
  id: string;
  profile_name: string;
  name: string;
  direction: "input" | "output" | "both";
  match_type: "keyword" | "regex";
  pattern: string;
  category: string;
  action: "BLOCK" | "MASK";
  severity: "low" | "medium" | "high" | "critical";
  enabled: boolean;
  created_at: string;
}

export interface AppRouteItem {
  id: string;
  app_id: string;
  app_slug: string;
  model_id: string;
  model_alias: string;
  route_policy: string;
  priority: number;
  residency: string;
  status: string;
}

export interface AdminTokenItem {
  id: string;
  name: string;
  token_prefix: string;
  roles: string[];
  expires_at?: string;
  revoked_at?: string;
  last_used_at?: string;
  created_at: string;
}

export interface PortalUserItem {
  id: string;
  tenant_id: string;
  username: string;
  email: string;
  display_name: string;
  auth_source: "local" | "ldap";
  ldap_dn?: string;
  role: "user" | "power_user";
  status: "active" | "suspended";
  last_login_at?: string;
  created_at: string;
}

export interface LDAPConfigItem {
  tenant_id: string;
  enabled: boolean;
  host: string;
  port: number;
  use_tls: boolean;
  start_tls: boolean;
  insecure_skip_verify: boolean;
  base_dn: string;
  bind_dn: string;
  has_bind_password: boolean;
  bind_password_last4: string;
  user_filter: string;
  user_dn_template: string;
  default_domain: string;
  auto_provision: boolean;
  user_type: "ad" | "openldap";
  search_subcontexts: boolean;
  deref_aliases: boolean;
  user_attribute: string;
  attr_first_name: string;
  attr_last_name: string;
  attr_email: string;
  updated_at: string;
}

export interface LDAPTestResult {
  ok: boolean;
  address: string;
  tls_mode: string;
  latency_ms: number;
  message: string;
}

export interface AnalyticsResponse {
  total_spend_usd: number;
  month_spend_usd: number;
  total_tokens: number;
  total_requests: number;
  blocked_requests: number;
  masked_requests: number;
  by_model: {
    model_alias: string;
    requests: number;
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    spend_usd: number;
  }[];
  by_app: {
    app_id: string;
    app_slug: string;
    app_name: string;
    monthly_budget_usd: number;
    budget_action: string;
    month_spend_usd: number;
    requests: number;
    total_tokens: number;
  }[];
  daily: {
    day: string;
    requests: number;
    total_tokens: number;
    spend_usd: number;
  }[];
}

export interface WebhookEndpointItem {
  id: string;
  name: string;
  url: string;
  has_secret: boolean;
  secret_last4: string;
  event_types: string[];
  enabled: boolean;
  last_status: number;
  last_error: string;
  last_triggered_at?: string;
  created_at: string;
}

export interface WebhookTestResult {
  ok: boolean;
  http_status: number;
  latency_ms: number;
  message: string;
}

export const api = {
  getOverview: () => apiFetch<OverviewResponse>("/admin/v1/overview"),
  listApplications: () => apiFetch<{ items: ApplicationItem[] }>("/admin/v1/applications"),
  createApplication: (slug: string, name: string) =>
    apiFetch<ApplicationItem>("/admin/v1/applications", {
      method: "POST",
      body: JSON.stringify({ slug, name }),
    }),
  updateApplication: (
    id: string,
    payload: {
      name: string;
      status: string;
      profile_name: string;
      monthly_budget_usd?: number;
      budget_action?: string;
    }
  ) =>
    apiFetch<ApplicationItem>(`/admin/v1/applications/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listAPIKeys: () => apiFetch<{ items: APIKeyItem[] }>("/admin/v1/api-keys"),
  createAPIKey: (payload: { app_id: string } & Partial<APIKeyPolicyPayload>) =>
    apiFetch<{ key: APIKeyItem; plaintext_key: string; plaintext_hmac_secret?: string; algorithm?: string }>(
      "/admin/v1/api-keys",
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  updateAPIKey: (id: string, payload: APIKeyPolicyPayload) =>
    apiFetch<{ key: APIKeyItem; plaintext_hmac_secret?: string }>(`/admin/v1/api-keys/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  rotateAPIKey: (id: string) =>
    apiFetch<{ key: APIKeyItem; plaintext_key: string; algorithm?: string }>(`/admin/v1/api-keys/${id}/rotate`, {
      method: "POST",
    }),
  revokeAPIKey: (id: string) =>
    apiFetch<{ status: string }>(`/admin/v1/api-keys/${id}/revoke`, { method: "POST" }),
  listAdminTokens: () => apiFetch<{ items: AdminTokenItem[] }>("/admin/v1/admin-tokens"),
  createAdminToken: (payload: { name: string; expires_in_days?: number }) =>
    apiFetch<{ token: AdminTokenItem; plaintext_token: string; algorithm?: string }>("/admin/v1/admin-tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  revokeAdminToken: (id: string) =>
    apiFetch<{ status: string }>(`/admin/v1/admin-tokens/${id}/revoke`, { method: "POST" }),
  getAnalytics: () => apiFetch<AnalyticsResponse>("/admin/v1/analytics"),
  listModels: () => apiFetch<{ items: ModelRouteItem[] }>("/admin/v1/models"),
  createModel: (payload: {
    provider_id: string;
    model_alias: string;
    upstream_model: string;
    residency: string;
    fallback_model_alias?: string;
    input_cost_per_1m?: number;
    output_cost_per_1m?: number;
  }) =>
    apiFetch<ModelRouteItem>("/admin/v1/models", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateModel: (
    id: string,
    payload: {
      upstream_model: string;
      residency: string;
      status: string;
      fallback_model_alias?: string;
      input_cost_per_1m?: number;
      output_cost_per_1m?: number;
    }
  ) =>
    apiFetch<{ status: string }>(`/admin/v1/models/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listProviders: () => apiFetch<{ items: ProviderItem[] }>("/admin/v1/providers"),
  createProvider: (payload: {
    slug: string;
    provider_type: string;
    base_url: string;
    secret_ref?: string;
    api_key?: string;
    auth_type?: string;
    auth_header?: string;
    api_version?: string;
    extra_headers?: Record<string, string>;
    residency: string;
    initial_model_alias?: string;
    initial_upstream_model?: string;
    bind_default_app?: boolean;
  }) =>
    apiFetch<ProviderItem>("/admin/v1/providers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateProvider: (
    id: string,
    payload: {
      provider_type?: string;
      base_url: string;
      secret_ref?: string;
      api_key?: string;
      clear_secret?: boolean;
      auth_type?: string;
      auth_header?: string;
      api_version?: string;
      extra_headers?: Record<string, string>;
      residency: string;
      status: string;
    }
  ) =>
    apiFetch<{ status: string }>(`/admin/v1/providers/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testProvider: (id: string, model?: string) =>
    apiFetch<ProviderTestResult>(`/admin/v1/providers/${id}/test`, {
      method: "POST",
      body: JSON.stringify(model ? { model } : {}),
    }),
  discoverModels: (payload: {
    provider_id?: string;
    provider_type?: string;
    base_url?: string;
    auth_type?: string;
    auth_header?: string;
    api_version?: string;
    api_key?: string;
    secret_ref?: string;
    extra_headers?: Record<string, string>;
  }) =>
    apiFetch<DiscoverModelsResponse>("/admin/v1/providers/discover-models", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  importProviderModels: (
    providerId: string,
    payload: {
      bind_default_app: boolean;
      models: { model_alias: string; upstream_model: string; residency?: string }[];
    }
  ) =>
    apiFetch<ImportModelsResponse>(`/admin/v1/providers/${providerId}/import-models`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listRoutes: () => apiFetch<{ items: AppRouteItem[] }>("/admin/v1/routes"),
  upsertRoute: (payload: {
    app_id: string;
    model_id: string;
    route_policy: string;
    priority: number;
    status: string;
  }) =>
    apiFetch<AppRouteItem>("/admin/v1/routes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateRoute: (id: string, payload: { route_policy: string; priority: number; status: string }) =>
    apiFetch<{ status: string }>(`/admin/v1/routes/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listGuardrails: () => apiFetch<GuardrailsCatalog>("/admin/v1/guardrails"),
  updateProfile: (id: string, strict_buffer: boolean) =>
    apiFetch<{ status: string }>(`/admin/v1/profiles/${id}`, {
      method: "PUT",
      body: JSON.stringify({ strict_buffer }),
    }),
  updateScanner: (
    id: string,
    payload: { threshold: number; required: boolean; timeout_ms: number; enabled: boolean }
  ) =>
    apiFetch<{ status: string }>(`/admin/v1/scanners/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listCustomRules: () => apiFetch<{ items: CustomGuardrailRuleItem[] }>("/admin/v1/guardrails/rules"),
  createCustomRule: (payload: Omit<CustomGuardrailRuleItem, "id" | "created_at">) =>
    apiFetch<CustomGuardrailRuleItem>("/admin/v1/guardrails/rules", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateCustomRule: (id: string, payload: Omit<CustomGuardrailRuleItem, "id" | "created_at">) =>
    apiFetch<CustomGuardrailRuleItem>(`/admin/v1/guardrails/rules/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteCustomRule: (id: string) =>
    apiFetch<{ status: string }>(`/admin/v1/guardrails/rules/${id}`, { method: "DELETE" }),
  dryRunGuardrails: (text: string, profile = "standard") =>
    apiFetch<DryRunResponse>("/admin/v1/guardrails/dry-run", {
      method: "POST",
      body: JSON.stringify({ text, profile }),
    }),
  listPolicies: () => apiFetch<{ items: PolicyVersionItem[] }>("/admin/v1/policies"),
  publishPolicy: (policyId: string, version: string, bundle_rego: string) =>
    apiFetch<PolicyVersionItem>(`/admin/v1/policies/${policyId}/publish`, {
      method: "POST",
      body: JSON.stringify({ version, bundle_rego }),
    }),
  activatePolicyVersion: (versionId: string) =>
    apiFetch<PolicyVersionItem>(`/admin/v1/policy-versions/${versionId}/activate`, {
      method: "POST",
    }),
  listEvents: (params?: { direction?: string; action?: string; category?: string }) => {
    const sp = new URLSearchParams();
    if (params?.direction) sp.set("direction", params.direction);
    if (params?.action) sp.set("action", params.action);
    if (params?.category) sp.set("category", params.category);
    const qs = sp.toString();
    return apiFetch<{ items: SecurityEventItem[] }>(`/admin/v1/events${qs ? `?${qs}` : ""}`);
  },
  listAuditLogs: () => apiFetch<{ items: AuditLogItem[] }>("/admin/v1/audit-logs"),
  listRequests: (params?: { status?: string; model_alias?: string; http_status?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.model_alias) sp.set("model_alias", params.model_alias);
    if (params?.http_status) sp.set("http_status", params.http_status);
    if (params?.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return apiFetch<{ items: RequestSummaryItem[] }>(`/admin/v1/requests${qs ? `?${qs}` : ""}`);
  },
  getRequestTrace: (requestId: string) =>
    apiFetch<RequestTraceDetail>(`/admin/v1/requests/${encodeURIComponent(requestId)}`),
  getSettings: () => apiFetch<TenantSettingsItem>("/admin/v1/settings"),
  updateSettings: (payload: {
    tenant_name?: string;
    environment?: string;
    default_profile?: string;
    allowed_residencies?: string[];
    audit_retention_days?: number;
    default_key_expiry_days?: number;
    require_key_expiry?: boolean;
    enforce_hmac_all_keys?: boolean;
    tenant_allowed_cidrs?: string[];
    tenant_rate_limit_rpm?: number;
    capture_sanitized_payloads: boolean;
    max_body_bytes: number;
    request_timeout_ms: number;
    guardrails_timeout_ms: number;
    opa_timeout_ms: number;
    allow_buffered_streaming: boolean;
    cb_failure_threshold: number;
    cb_cooldown_seconds: number;
  }) =>
    apiFetch<TenantSettingsItem>("/admin/v1/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  listCircuitBreakers: () => apiFetch<{ items: CircuitBreakerItem[] }>("/admin/v1/circuit-breakers"),
  resetCircuitBreaker: (slug: string) =>
    apiFetch<{ ok: boolean; provider_slug: string; state: string }>(
      `/admin/v1/circuit-breakers/${encodeURIComponent(slug)}/reset`,
      { method: "POST" }
    ),
  listWebhooks: () => apiFetch<{ items: WebhookEndpointItem[] }>("/admin/v1/webhooks"),
  createWebhook: (payload: { name: string; url: string; event_types: string[]; enabled?: boolean }) =>
    apiFetch<{ webhook: WebhookEndpointItem; plaintext_secret: string; algorithm?: string }>("/admin/v1/webhooks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateWebhook: (id: string, payload: { name: string; url: string; event_types: string[]; enabled: boolean }) =>
    apiFetch<WebhookEndpointItem>(`/admin/v1/webhooks/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteWebhook: (id: string) => apiFetch<{ status: string }>(`/admin/v1/webhooks/${id}`, { method: "DELETE" }),
  testWebhook: (id: string) =>
    apiFetch<WebhookTestResult>(`/admin/v1/webhooks/${id}/test`, { method: "POST" }),
  listUsers: () => apiFetch<{ items: PortalUserItem[] }>("/admin/v1/users"),
  createUser: (payload: {
    username: string;
    email: string;
    display_name: string;
    password: string;
    role: string;
  }) =>
    apiFetch<PortalUserItem>("/admin/v1/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUser: (
    id: string,
    payload: {
      display_name: string;
      email: string;
      password?: string;
      role: string;
      status: string;
    }
  ) =>
    apiFetch<PortalUserItem>(`/admin/v1/users/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteUser: (id: string) =>
    apiFetch<{ status: string }>(`/admin/v1/users/${id}`, { method: "DELETE" }),
  getLDAPConfig: () => apiFetch<LDAPConfigItem>("/admin/v1/ldap"),
  updateLDAPConfig: (payload: {
    enabled: boolean;
    host: string;
    port: number;
    use_tls: boolean;
    start_tls: boolean;
    insecure_skip_verify: boolean;
    base_dn: string;
    bind_dn: string;
    bind_password?: string;
    clear_bind_password?: boolean;
    user_filter: string;
    user_dn_template: string;
    default_domain: string;
    auto_provision: boolean;
    user_type?: "ad" | "openldap";
    search_subcontexts?: boolean;
    deref_aliases?: boolean;
    user_attribute?: string;
    attr_first_name?: string;
    attr_last_name?: string;
    attr_email?: string;
  }) =>
    apiFetch<LDAPConfigItem>("/admin/v1/ldap", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testLDAPConnection: (override?: {
    host?: string;
    port?: number;
    use_tls?: boolean;
    start_tls?: boolean;
    insecure_skip_verify?: boolean;
    base_dn?: string;
    bind_dn?: string;
    bind_password?: string;
    user_type?: "ad" | "openldap";
    search_subcontexts?: boolean;
    deref_aliases?: boolean;
    user_attribute?: string;
  }) =>
    apiFetch<LDAPTestResult>("/admin/v1/ldap/test", {
      method: "POST",
      body: JSON.stringify(override || {}),
    }),
  playgroundChat: (payload: {
    api_key: string;
    model: string;
    messages: { role: string; content: string }[];
    stream?: boolean;
  }) =>
    apiFetch<PlaygroundChatResponse>("/admin/v1/playground/chat", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
