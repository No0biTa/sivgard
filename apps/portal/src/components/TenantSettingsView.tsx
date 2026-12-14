import { useEffect, useState } from "react";
import {
  Bell,
  Building2,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Globe,
  KeyRound,
  Lock,
  Plus,
  RotateCcw,
  Save,
  Server,
  Shield,
  Trash2,
  Users,
  Zap,
} from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  api,
  type AdminTokenItem,
  getStoredAdminToken,
  type LDAPConfigItem,
  type LDAPTestResult,
  type PortalUserItem,
  setStoredAdminToken,
  type TenantSettingsItem,
  type WebhookEndpointItem,
} from "@/lib/api";

const STANDARD_RESIDENCIES = [
  "id-local",
  "ap-southeast-1",
  "ap-southeast-3",
  "us-east-1",
  "eu-west-1",
  "global",
];

const BODY_SIZE_PRESETS = [
  { label: "256 KB", bytes: 262144 },
  { label: "1 MB", bytes: 1048576 },
  { label: "4 MB", bytes: 4194304 },
];

const RETENTION_PRESETS = [30, 90, 180, 365];

const KEY_EXPIRY_PRESETS = [
  { label: "30d", days: 30 },
  { label: "90d", days: 90 },
  { label: "180d", days: 180 },
  { label: "Never", days: 0 },
];

function fmtTime(iso?: string): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function TenantSettingsView({
  settings,
  onSaved,
  onError,
}: {
  settings: TenantSettingsItem | null;
  onSaved: () => Promise<void>;
  onError: (msg: string) => void;
}) {
  // General & Governance
  const [tenantName, setTenantName] = useState("Default Enterprise Tenant");
  const [environment, setEnvironment] = useState<"development" | "staging" | "production">("production");
  const [defaultProfile, setDefaultProfile] = useState<"standard" | "restricted" | "monitor">("standard");
  const [allowedResidencies, setAllowedResidencies] = useState<string[]>([
    "id-local",
    "global",
    "ap-southeast-1",
  ]);
  const [customResidency, setCustomResidency] = useState("");
  const [auditRetentionDays, setAuditRetentionDays] = useState(90);

  // Runtime & Resilience
  const [capture, setCapture] = useState(true);
  const [maxBodyBytes, setMaxBodyBytes] = useState(262144);
  const [requestTimeoutMs, setRequestTimeoutMs] = useState(30000);
  const [guardrailsTimeoutMs, setGuardrailsTimeoutMs] = useState(2500);
  const [opaTimeoutMs, setOpaTimeoutMs] = useState(2000);
  const [allowBufferedStreaming, setAllowBufferedStreaming] = useState(false);
  const [cbFailureThreshold, setCbFailureThreshold] = useState(3);
  const [cbCooldownSeconds, setCbCooldownSeconds] = useState(30);

  // Security & Access
  const [tenantRateLimitRpm, setTenantRateLimitRpm] = useState(0);
  const [defaultKeyExpiryDays, setDefaultKeyExpiryDays] = useState(90);
  const [requireKeyExpiry, setRequireKeyExpiry] = useState(false);
  const [enforceHmacAllKeys, setEnforceHmacAllKeys] = useState(false);
  const [tenantCidrsText, setTenantCidrsText] = useState("");

  // UI state
  const [saving, setSaving] = useState(false);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [copiedTenantId, setCopiedTenantId] = useState(false);
  const [tokenInput, setTokenInput] = useState(getStoredAdminToken());

  // SHA-256 Admin Tokens
  const [adminTokens, setAdminTokens] = useState<AdminTokenItem[]>([]);
  const [newAdmName, setNewAdmName] = useState("");
  const [newAdmExpDays, setNewAdmExpDays] = useState(30);
  const [generatedAdmToken, setGeneratedAdmToken] = useState<string | null>(null);
  const [copiedAdm, setCopiedAdm] = useState(false);

  // SIEM & Webhook Alerts
  const [webhooks, setWebhooks] = useState<WebhookEndpointItem[]>([]);
  const [whName, setWhName] = useState("");
  const [whUrl, setWhUrl] = useState("");
  const [whEvents, setWhEvents] = useState<string[]>([
    "security.block",
    "security.mask",
    "budget.exceeded",
    "circuit.open",
  ]);
  const [generatedWhSecret, setGeneratedWhSecret] = useState<string | null>(null);
  const [copiedWh, setCopiedWh] = useState(false);

  // Portal Users & Corporate LDAP
  const [portalUsers, setPortalUsers] = useState<PortalUserItem[]>([]);
  const [newUsername, setNewUsername] = useState("");
  const [newDisplayName, setNewDisplayName] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newUserPass, setNewUserPass] = useState("");
  const [newUserRole, setNewUserRole] = useState<"user" | "power_user">("user");

  const [ldapCfg, setLdapCfg] = useState<LDAPConfigItem | null>(null);
  const [ldapEnabled, setLdapEnabled] = useState(false);
  const [ldapHost, setLdapHost] = useState("ldap.example.local");
  const [ldapPort, setLdapPort] = useState(389);
  const [ldapUseTls, setLdapUseTls] = useState(false);
  const [ldapStartTls, setLdapStartTls] = useState(false);
  const [ldapSkipVerify, setLdapSkipVerify] = useState(true);
  const [ldapBaseDn, setLdapBaseDn] = useState("ou=users,dc=example,dc=local");
  const [ldapBindDn, setLdapBindDn] = useState("");
  const [ldapBindPass, setLdapBindPass] = useState("");
  const [ldapClearPass, setLdapClearPass] = useState(false);
  const [ldapUserFilter, setLdapUserFilter] = useState(
    "(&(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)(mail=%s)))"
  );
  const [ldapDnTemplate, setLdapDnTemplate] = useState("");
  const [ldapDomain, setLdapDomain] = useState("example.local");
  const [ldapAutoProv, setLdapAutoProv] = useState(true);
  const [ldapUserType, setLdapUserType] = useState<"ad" | "openldap">("ad");
  const [ldapSearchSub, setLdapSearchSub] = useState(true);
  const [ldapDeref, setLdapDeref] = useState(false);
  const [ldapUserAttr, setLdapUserAttr] = useState("samaccountname");
  const [ldapFirstNameAttr, setLdapFirstNameAttr] = useState("givenName");
  const [ldapLastNameAttr, setLdapLastNameAttr] = useState("sn");
  const [ldapEmailAttr, setLdapEmailAttr] = useState("userPrincipalName,mail");
  const [ldapSaving, setLdapSaving] = useState(false);
  const [ldapTesting, setLdapTesting] = useState(false);
  const [ldapTestRes, setLdapTestRes] = useState<LDAPTestResult | null>(null);

  function syncFromSettings(s: TenantSettingsItem) {
    setTenantName(s.tenant_name || "Default Enterprise Tenant");
    setEnvironment(s.environment || "production");
    setDefaultProfile(s.default_profile || "standard");
    setAllowedResidencies(
      s.allowed_residencies && s.allowed_residencies.length > 0
        ? s.allowed_residencies
        : ["id-local", "global", "ap-southeast-1"]
    );
    setAuditRetentionDays(s.audit_retention_days || 90);
    setDefaultKeyExpiryDays(
      typeof s.default_key_expiry_days === "number" ? s.default_key_expiry_days : 90
    );
    setRequireKeyExpiry(Boolean(s.require_key_expiry));
    setEnforceHmacAllKeys(Boolean(s.enforce_hmac_all_keys));
    setTenantCidrsText((s.tenant_allowed_cidrs || []).join("\n"));
    setTenantRateLimitRpm(s.tenant_rate_limit_rpm || 0);
    setCapture(s.capture_sanitized_payloads);
    setMaxBodyBytes(s.max_body_bytes);
    setRequestTimeoutMs(s.request_timeout_ms);
    setGuardrailsTimeoutMs(s.guardrails_timeout_ms);
    setOpaTimeoutMs(s.opa_timeout_ms);
    setAllowBufferedStreaming(Boolean(s.allow_buffered_streaming));
    setCbFailureThreshold(s.cb_failure_threshold || 3);
    setCbCooldownSeconds(s.cb_cooldown_seconds || 30);
  }

  async function loadAdminTokensAndWebhooks() {
    try {
      const [tokRes, whRes, usrRes, lRes] = await Promise.all([
        api.listAdminTokens(),
        api.listWebhooks(),
        api.listUsers().catch(() => ({ items: [] as PortalUserItem[] })),
        api.getLDAPConfig().catch(() => null),
      ]);
      setAdminTokens(tokRes.items || []);
      setWebhooks(whRes.items || []);
      setPortalUsers(usrRes.items || []);
      if (lRes) {
        setLdapCfg(lRes);
        setLdapEnabled(lRes.enabled);
        setLdapHost(lRes.host || "ldap.example.local");
        setLdapPort(lRes.port || 389);
        setLdapUseTls(Boolean(lRes.use_tls));
        setLdapStartTls(Boolean(lRes.start_tls));
        setLdapSkipVerify(Boolean(lRes.insecure_skip_verify));
        setLdapBaseDn(lRes.base_dn || "");
        setLdapBindDn(lRes.bind_dn || "");
        setLdapUserFilter(lRes.user_filter || "");
        setLdapDnTemplate(lRes.user_dn_template || "");
        setLdapDomain(lRes.default_domain || "");
        setLdapAutoProv(Boolean(lRes.auto_provision));
        setLdapUserType(lRes.user_type === "openldap" ? "openldap" : "ad");
        setLdapSearchSub(typeof lRes.search_subcontexts === "boolean" ? lRes.search_subcontexts : true);
        setLdapDeref(Boolean(lRes.deref_aliases));
        setLdapUserAttr(lRes.user_attribute || "samaccountname");
        setLdapFirstNameAttr(lRes.attr_first_name || "givenName");
        setLdapLastNameAttr(lRes.attr_last_name || "sn");
        setLdapEmailAttr(lRes.attr_email || "userPrincipalName,mail");
      }
    } catch {
      // Ignore if admin token/webhook list unavailable
    }
  }

  useEffect(() => {
    void loadAdminTokensAndWebhooks();
  }, []);

  useEffect(() => {
    if (settings) {
      syncFromSettings(settings);
    }
  }, [settings]);

  function toggleResidency(region: string) {
    setAllowedResidencies((prev) =>
      prev.includes(region) ? (prev.length > 1 ? prev.filter((r) => r !== region) : prev) : [...prev, region]
    );
  }

  function addCustomResidency() {
    const clean = customResidency.trim().toLowerCase();
    if (!clean) return;
    if (!allowedResidencies.includes(clean)) {
      setAllowedResidencies((prev) => [...prev, clean]);
    }
    setCustomResidency("");
  }

  async function handleSaveSettings() {
    setSaving(true);
    setSavedBanner(null);
    onError("");
    const tenant_allowed_cidrs = tenantCidrsText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      await api.updateSettings({
        tenant_name: tenantName.trim(),
        environment,
        default_profile: defaultProfile,
        allowed_residencies: allowedResidencies,
        audit_retention_days: Number(auditRetentionDays),
        default_key_expiry_days: Number(defaultKeyExpiryDays),
        require_key_expiry: requireKeyExpiry,
        enforce_hmac_all_keys: enforceHmacAllKeys,
        tenant_allowed_cidrs,
        tenant_rate_limit_rpm: Number(tenantRateLimitRpm),
        capture_sanitized_payloads: capture,
        max_body_bytes: Number(maxBodyBytes),
        request_timeout_ms: Number(requestTimeoutMs),
        guardrails_timeout_ms: Number(guardrailsTimeoutMs),
        opa_timeout_ms: Number(opaTimeoutMs),
        allow_buffered_streaming: allowBufferedStreaming,
        cb_failure_threshold: Number(cbFailureThreshold),
        cb_cooldown_seconds: Number(cbCooldownSeconds),
      });
      await onSaved();
      setSavedBanner(
        "Konfigurasi tenant & kebijakan keamanan tersimpan ke PostgreSQL dan langsung aktif di Gateway tanpa restart."
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed saving tenant configuration");
    } finally {
      setSaving(false);
    }
  }

  const allResidencyChips = Array.from(new Set([...STANDARD_RESIDENCIES, ...allowedResidencies]));

  const SaveBar = (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/30 px-4 py-3">
      <div className="text-xs text-muted-foreground">
        {settings?.updated_at ? `Terakhir diperbarui: ${fmtTime(settings.updated_at)}` : "Siap disimpan"}
      </div>
      <div className="flex items-center gap-2">
        {settings && (
          <Button type="button" variant="outline" size="sm" onClick={() => syncFromSettings(settings)}>
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </Button>
        )}
        <Button type="button" size="sm" onClick={() => void handleSaveSettings()} disabled={saving}>
          <Save className="h-3.5 w-3.5" />
          {saving ? "Saving..." : "Save Tenant Configuration"}
        </Button>
      </div>
    </div>
  );

  return (
    <div className="space-y-6">
      {savedBanner && (
        <Alert variant="success">
          <CheckCircle2 className="mb-1 mr-2 inline h-4 w-4" />
          <AlertDescription className="inline">{savedBanner}</AlertDescription>
        </Alert>
      )}

      {/* Tenant Identity Overview Strip */}
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-4 py-4">
          <div className="flex items-center gap-3.5">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border bg-muted/60 text-zinc-900">
              <Building2 className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-base font-semibold tracking-tight text-foreground">
                  {settings?.tenant_name || tenantName}
                </span>
                <Badge variant="default" className="uppercase text-[10px]">
                  {settings?.environment || environment}
                </Badge>
                <Badge variant="outline" className="text-[10px]">
                  {settings?.tenant_status || "active"}
                </Badge>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="font-mono">{settings?.tenant_slug || "default-enterprise"}</span>
                <span>•</span>
                <button
                  type="button"
                  onClick={() => {
                    if (settings?.tenant_id) {
                      void navigator.clipboard.writeText(settings.tenant_id);
                      setCopiedTenantId(true);
                      setTimeout(() => setCopiedTenantId(false), 1800);
                    }
                  }}
                  className="inline-flex items-center gap-1 font-mono hover:text-foreground"
                >
                  <span>{settings?.tenant_id || "—"}</span>
                  <Copy className="h-3 w-3" />
                  {copiedTenantId && <span className="text-[10px] font-sans">Copied</span>}
                </button>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline">Profile: {settings?.default_profile || defaultProfile}</Badge>
            <Badge variant="outline">
              Retention: {settings?.audit_retention_days || auditRetentionDays}d
            </Badge>
            <Badge variant="outline">
              Global RPM: {(settings?.tenant_rate_limit_rpm || 0) === 0 ? "∞" : settings?.tenant_rate_limit_rpm}
            </Badge>
            <Badge variant={enforceHmacAllKeys ? "default" : "outline"}>
              HMAC All Keys: {enforceHmacAllKeys ? "ON" : "Optional"}
            </Badge>
          </div>
        </CardContent>
      </Card>

      <Tabs defaultValue="general" className="space-y-4">
        <TabsList className="flex h-auto w-full flex-wrap justify-start gap-1 p-1">
          <TabsTrigger value="general" className="gap-1.5">
            <Globe className="h-3.5 w-3.5" />
            General &amp; Governance
          </TabsTrigger>
          <TabsTrigger value="runtime" className="gap-1.5">
            <Cpu className="h-3.5 w-3.5" />
            Runtime &amp; Resilience
          </TabsTrigger>
          <TabsTrigger value="security" className="gap-1.5">
            <Shield className="h-3.5 w-3.5" />
            Security &amp; Access
          </TabsTrigger>
          <TabsTrigger value="tokens" className="gap-1.5">
            <KeyRound className="h-3.5 w-3.5" />
            Admin Tokens ({adminTokens.filter((t) => !t.revoked_at).length})
          </TabsTrigger>
          <TabsTrigger value="webhooks" className="gap-1.5">
            <Bell className="h-3.5 w-3.5" />
            SIEM &amp; Webhooks ({webhooks.length})
          </TabsTrigger>
          <TabsTrigger value="users_ldap" className="gap-1.5">
            <Users className="h-3.5 w-3.5" />
            Users &amp; LDAP ({portalUsers.length})
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: General & Governance */}
        <TabsContent value="general" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Organization Profile &amp; Governance</CardTitle>
              <CardDescription>
                Identitas tenant, environment deployment, default security profile untuk aplikasi baru, dan kebijakan data residency.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="grid gap-4 md:grid-cols-3">
                <div className="space-y-1.5 md:col-span-2">
                  <Label htmlFor="tenant-display-name">Tenant Organization Name</Label>
                  <Input
                    id="tenant-display-name"
                    value={tenantName}
                    onChange={(e) => setTenantName(e.target.value)}
                    placeholder="Enterprise Organization Name"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="tenant-slug-ro">Tenant Slug (Immutable)</Label>
                  <Input
                    id="tenant-slug-ro"
                    className="font-mono text-xs"
                    disabled
                    value={settings?.tenant_slug || "default-enterprise"}
                  />
                </div>
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="tenant-env">Deployment Environment</Label>
                  <Select
                    id="tenant-env"
                    value={environment}
                    onChange={(e) =>
                      setEnvironment(e.target.value as "development" | "staging" | "production")
                    }
                  >
                    <option value="production">production (Strict Governance &amp; Audit)</option>
                    <option value="staging">staging (Pre-Production Validation)</option>
                    <option value="development">development (Sandbox Integration)</option>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="tenant-def-profile">Default Security Profile</Label>
                  <Select
                    id="tenant-def-profile"
                    value={defaultProfile}
                    onChange={(e) =>
                      setDefaultProfile(e.target.value as "standard" | "restricted" | "monitor")
                    }
                  >
                    <option value="standard">standard (Mask PII, Block Secrets &amp; Injection)</option>
                    <option value="restricted">restricted (Strict Fail-Closed High Sensitivity)</option>
                    <option value="monitor">monitor (Observe &amp; Log Findings)</option>
                  </Select>
                </div>
              </div>

              <Separator />

              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <Label>Allowed Data Residency Regions</Label>
                    <p className="text-xs text-muted-foreground">
                      Region model &amp; provider yang diizinkan untuk pemrosesan AI pada tenant ini.
                    </p>
                  </div>
                  <Badge variant="outline">{allowedResidencies.length} active</Badge>
                </div>

                <div className="flex flex-wrap gap-2 rounded-lg border bg-muted/20 p-3">
                  {allResidencyChips.map((region) => {
                    const active = allowedResidencies.includes(region);
                    return (
                      <button
                        key={region}
                        type="button"
                        onClick={() => toggleResidency(region)}
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs transition-colors ${
                          active
                            ? "border-zinc-900 bg-zinc-900 text-white"
                            : "border-zinc-200 bg-background text-zinc-700 hover:bg-muted"
                        }`}
                      >
                        <Check className={`h-3 w-3 ${active ? "opacity-100" : "opacity-25"}`} />
                        {region}
                      </button>
                    );
                  })}
                </div>

                <div className="flex max-w-sm gap-2">
                  <Input
                    className="h-8 font-mono text-xs"
                    placeholder="Tambah region kustom (e.g. id-jakarta)"
                    value={customResidency}
                    onChange={(e) => setCustomResidency(e.target.value)}
                  />
                  <Button type="button" size="sm" variant="outline" onClick={addCustomResidency}>
                    Add Region
                  </Button>
                </div>
              </div>

              <Separator />

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="audit-retention">Audit &amp; Trace Retention Policy (Days)</Label>
                  <Input
                    id="audit-retention"
                    type="number"
                    min="7"
                    max="3650"
                    value={auditRetentionDays}
                    onChange={(e) => setAuditRetentionDays(Number(e.target.value))}
                  />
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {RETENTION_PRESETS.map((days) => (
                      <button
                        key={days}
                        type="button"
                        onClick={() => setAuditRetentionDays(days)}
                        className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                          auditRetentionDays === days
                            ? "border-zinc-900 bg-zinc-900 text-white"
                            : "border-zinc-200 bg-background text-muted-foreground hover:bg-muted"
                        }`}
                      >
                        {days}d
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {SaveBar}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 2: Runtime & Resilience */}
        <TabsContent value="runtime" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Dynamic Gateway Runtime &amp; Resilience</CardTitle>
              <CardDescription>
                Parameter eksekusi real-time dibaca oleh Go Gateway per-request tanpa restart container.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-4 rounded-lg border bg-muted/20 p-4">
                  <div className="space-y-1">
                    <div className="text-sm font-medium text-foreground">
                      Capture Sanitized Provider Payloads &amp; Feedback
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      Menyimpan <code>provider_request_json</code> (post-input-guardrails) dan{" "}
                      <code>provider_response_json</code> (post-output-guardrails) di <code>request_traces</code> untuk inspeksi UI. Raw PII tetap tidak disimpan.
                    </p>
                  </div>
                  <Switch checked={capture} onCheckedChange={setCapture} />
                </div>

                <div className="flex items-start justify-between gap-4 rounded-lg border bg-muted/20 p-4">
                  <div className="space-y-1">
                    <div className="text-sm font-medium text-foreground">
                      Enable Buffered Streaming SSE (<code>stream=true</code>)
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      Saat aktif, request OpenAI SDK dengan <code>stream: true</code> tetap melewati full Output Guardrails &amp; OPA policy (strict buffer) lalu dikirim sebagai chunk SSE (<code>text/event-stream</code>).
                    </p>
                  </div>
                  <Switch checked={allowBufferedStreaming} onCheckedChange={setAllowBufferedStreaming} />
                </div>
              </div>

              <Separator />

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="max-body-bytes">Max Request Body Bytes (4096 – 10485760)</Label>
                  <Input
                    id="max-body-bytes"
                    type="number"
                    value={maxBodyBytes}
                    onChange={(e) => setMaxBodyBytes(Number(e.target.value))}
                  />
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {BODY_SIZE_PRESETS.map((p) => (
                      <button
                        key={p.label}
                        type="button"
                        onClick={() => setMaxBodyBytes(p.bytes)}
                        className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                          maxBodyBytes === p.bytes
                            ? "border-zinc-900 bg-zinc-900 text-white"
                            : "border-zinc-200 bg-background text-muted-foreground hover:bg-muted"
                        }`}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="req-timeout-ms">Gateway Request Timeout (ms)</Label>
                  <Input
                    id="req-timeout-ms"
                    type="number"
                    value={requestTimeoutMs}
                    onChange={(e) => setRequestTimeoutMs(Number(e.target.value))}
                  />
                  <p className="text-[11px] text-muted-foreground">Batas end-to-end 1000 – 120000 ms</p>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="gr-timeout-ms">Guardrails Service Timeout (ms)</Label>
                  <Input
                    id="gr-timeout-ms"
                    type="number"
                    value={guardrailsTimeoutMs}
                    onChange={(e) => setGuardrailsTimeoutMs(Number(e.target.value))}
                  />
                  <p className="text-[11px] text-muted-foreground">Fail-closed budget 100 – 30000 ms</p>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="opa-timeout-ms">OPA Policy Timeout (ms)</Label>
                  <Input
                    id="opa-timeout-ms"
                    type="number"
                    value={opaTimeoutMs}
                    onChange={(e) => setOpaTimeoutMs(Number(e.target.value))}
                  />
                  <p className="text-[11px] text-muted-foreground">Fail-closed policy eval 100 – 15000 ms</p>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="cb-thresh">Circuit Breaker Failure Threshold (1 – 50)</Label>
                  <Input
                    id="cb-thresh"
                    type="number"
                    value={cbFailureThreshold}
                    onChange={(e) => setCbFailureThreshold(Number(e.target.value))}
                  />
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="cb-cooldown">Circuit Breaker Cooldown (seconds)</Label>
                  <Input
                    id="cb-cooldown"
                    type="number"
                    value={cbCooldownSeconds}
                    onChange={(e) => setCbCooldownSeconds(Number(e.target.value))}
                  />
                </div>
              </div>

              {SaveBar}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 3: Security & Access */}
        <TabsContent value="security" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Tenant Security Guardrails &amp; Access Policy</CardTitle>
              <CardDescription>
                Kebijakan keamanan lintas semua aplikasi &amp; API key dalam tenant ini — langsung ditegakkan oleh Go Gateway dan Control Plane.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="tenant-rpm">Tenant Global Rate Limit (RPM)</Label>
                  <Input
                    id="tenant-rpm"
                    type="number"
                    min="0"
                    value={tenantRateLimitRpm}
                    onChange={(e) => setTenantRateLimitRpm(Number(e.target.value))}
                  />
                  <p className="text-[11px] text-muted-foreground">
                    Total batas request per menit gabungan semua API key di tenant ini (0 = unlimited).
                  </p>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="def-key-expiry">Default API Key Expiration (Days)</Label>
                  <Input
                    id="def-key-expiry"
                    type="number"
                    min="0"
                    max="3650"
                    value={defaultKeyExpiryDays}
                    onChange={(e) => setDefaultKeyExpiryDays(Number(e.target.value))}
                  />
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {KEY_EXPIRY_PRESETS.map((p) => (
                      <button
                        key={p.label}
                        type="button"
                        onClick={() => setDefaultKeyExpiryDays(p.days)}
                        className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                          defaultKeyExpiryDays === p.days
                            ? "border-zinc-900 bg-zinc-900 text-white"
                            : "border-zinc-200 bg-background text-muted-foreground hover:bg-muted"
                        }`}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex items-start justify-between gap-4 rounded-lg border bg-muted/20 p-4">
                  <div className="space-y-1">
                    <div className="text-sm font-medium text-foreground">
                      Require Expiration on All API Keys
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      Melarang pembuatan API key tanpa masa berlaku (otomatis memakai Default Key Expiry jika diisi 0, dan mencegah penghapusan expiry).
                    </p>
                  </div>
                  <Switch checked={requireKeyExpiry} onCheckedChange={setRequireKeyExpiry} />
                </div>

                <div className="flex items-start justify-between gap-4 rounded-lg border bg-muted/20 p-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 text-sm font-medium text-foreground">
                      <Lock className="h-3.5 w-3.5 text-zinc-700" />
                      Enforce HMAC-SHA256 Signing Across All Tenant Keys
                    </div>
                    <p className="text-xs leading-relaxed text-muted-foreground">
                      Mewajibkan header <code>X-Timestamp</code> &amp; <code>X-Signature</code> untuk seluruh request <code>/v1/*</code> tenant ini (zero-trust request integrity).
                    </p>
                  </div>
                  <Switch checked={enforceHmacAllKeys} onCheckedChange={setEnforceHmacAllKeys} />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="tenant-cidrs">Tenant-Wide IP / CIDR Allowlist</Label>
                  <span className="text-[11px] text-muted-foreground">
                    Kosong = izinkan semua IP (per-key CIDR tetap berlaku)
                  </span>
                </div>
                <Textarea
                  id="tenant-cidrs"
                  rows={3}
                  className="font-mono text-xs"
                  value={tenantCidrsText}
                  onChange={(e) => setTenantCidrsText(e.target.value)}
                  placeholder={"10.0.0.0/8\n198.51.100.10/32\n192.168.10.0/24"}
                />
              </div>

              {SaveBar}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 4: Admin Tokens (SHA-256) */}
        <TabsContent value="tokens" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Portal Browser Session Token</CardTitle>
              <CardDescription>
                Token lokal browser yang digunakan UI Portal saat berkomunikasi ke Control Plane Admin API.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex gap-2">
              <Input
                className="font-mono text-xs"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
              />
              <Button
                variant="outline"
                onClick={() => {
                  setStoredAdminToken(tokenInput.trim());
                  void onSaved();
                }}
              >
                Update Session Token
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <KeyRound className="h-4 w-4" />
                Admin Console Tokens (Cryptographic CSPRNG SHA-256)
              </CardTitle>
              <CardDescription>
                Generate random 256-bit admin bearer tokens via <code>crypto/rand</code> + SHA-256 (<code>adm_live_&lt;64-hex&gt;</code>). Hanya hash HMAC-SHA256 yang tersimpan di database.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap gap-2">
                <Input
                  className="min-w-[200px] flex-1"
                  placeholder="Label token (e.g. Ops Lead Console)"
                  value={newAdmName}
                  onChange={(e) => setNewAdmName(e.target.value)}
                />
                <Input
                  type="number"
                  className="w-32"
                  placeholder="Exp days"
                  value={newAdmExpDays}
                  onChange={(e) => setNewAdmExpDays(Number(e.target.value))}
                />
                <Button
                  onClick={async () => {
                    onError("");
                    try {
                      const res = await api.createAdminToken({
                        name: newAdmName.trim() || "Portal Admin Token",
                        expires_in_days: Number(newAdmExpDays) || 0,
                      });
                      setGeneratedAdmToken(res.plaintext_token);
                      setCopiedAdm(false);
                      setNewAdmName("");
                      await loadAdminTokensAndWebhooks();
                    } catch (err) {
                      onError(err instanceof Error ? err.message : "Failed generating admin token");
                    }
                  }}
                >
                  <Plus className="h-4 w-4" />
                  Generate SHA-256 Admin Token
                </Button>
              </div>

              {generatedAdmToken && (
                <Alert variant="success">
                  <AlertDescription className="space-y-2">
                    <div className="text-xs font-semibold">
                      Token SHA-256 Baru (ditampilkan sekali — simpan sekarang):
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <code className="break-all rounded border bg-white px-2 py-1 font-mono text-xs text-zinc-900">
                        {generatedAdmToken}
                      </code>
                      <div className="flex gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            void navigator.clipboard.writeText(generatedAdmToken);
                            setCopiedAdm(true);
                          }}
                        >
                          <Copy className="h-3.5 w-3.5" />
                          {copiedAdm ? "Copied" : "Copy"}
                        </Button>
                        <Button
                          size="sm"
                          onClick={() => {
                            setStoredAdminToken(generatedAdmToken);
                            setTokenInput(generatedAdmToken);
                            setSavedBanner("Admin token SHA-256 aktif dipakai browser Portal.");
                          }}
                        >
                          Use in Portal
                        </Button>
                      </div>
                    </div>
                  </AlertDescription>
                </Alert>
              )}

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Prefix / Label</TableHead>
                    <TableHead>Last Used</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {adminTokens.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="text-center text-xs text-muted-foreground">
                        Belum ada SHA-256 admin token tambahan di database (menggunakan bootstrap env token).
                      </TableCell>
                    </TableRow>
                  ) : (
                    adminTokens.map((t) => (
                      <TableRow key={t.id}>
                        <TableCell>
                          <div className="font-mono text-xs font-semibold">{t.token_prefix}…</div>
                          <div className="text-xs text-muted-foreground">{t.name}</div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {t.last_used_at ? fmtTime(t.last_used_at) : "Never"}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {t.expires_at ? fmtTime(t.expires_at) : "Never"}
                        </TableCell>
                        <TableCell>
                          <Badge variant={t.revoked_at ? "destructive" : "success"}>
                            {t.revoked_at ? "revoked" : "active"}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          {!t.revoked_at && (
                            <Button
                              size="sm"
                              variant="destructive"
                              onClick={async () => {
                                onError("");
                                try {
                                  await api.revokeAdminToken(t.id);
                                  await loadAdminTokensAndWebhooks();
                                } catch (err) {
                                  onError(err instanceof Error ? err.message : "Failed revoking token");
                                }
                              }}
                            >
                              Revoke
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 5: SIEM & Webhooks */}
        <TabsContent value="webhooks" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bell className="h-4 w-4" />
                SIEM &amp; Security Webhook Alerts (HMAC-SHA256 Signed)
              </CardTitle>
              <CardDescription>
                Mengirim alert metadata-only (tanpa raw PII/prompt) ke SIEM/Slack/Webhook saat terjadi{" "}
                <code>security.block</code>, <code>security.mask</code>, <code>budget.exceeded</code>, atau{" "}
                <code>circuit.open</code>. Ditandatangani dengan header <code>X-AI-Gateway-Signature</code>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 md:grid-cols-2">
                <Input
                  placeholder="Webhook name (e.g. SOC SIEM Receiver)"
                  value={whName}
                  onChange={(e) => setWhName(e.target.value)}
                />
                <Input
                  placeholder="Target URL (https://siem.company.local/hook)"
                  value={whUrl}
                  onChange={(e) => setWhUrl(e.target.value)}
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap gap-2 text-xs">
                  {(["security.block", "security.mask", "budget.exceeded", "circuit.open"] as const).map(
                    (ev) => {
                      const active = whEvents.includes(ev);
                      return (
                        <button
                          key={ev}
                          type="button"
                          onClick={() =>
                            setWhEvents((prev) =>
                              prev.includes(ev) ? prev.filter((item) => item !== ev) : [...prev, ev]
                            )
                          }
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs transition-colors ${
                            active
                              ? "border-zinc-900 bg-zinc-900 text-white"
                              : "border-zinc-200 bg-background text-zinc-700 hover:bg-muted"
                          }`}
                        >
                          <Check className={`h-3 w-3 ${active ? "opacity-100" : "opacity-25"}`} />
                          {ev}
                        </button>
                      );
                    }
                  )}
                </div>
                <Button
                  size="sm"
                  onClick={async () => {
                    onError("");
                    try {
                      const res = await api.createWebhook({
                        name: whName.trim(),
                        url: whUrl.trim(),
                        event_types: whEvents,
                        enabled: true,
                      });
                      setGeneratedWhSecret(res.plaintext_secret);
                      setCopiedWh(false);
                      setWhName("");
                      setWhUrl("");
                      await loadAdminTokensAndWebhooks();
                    } catch (err) {
                      onError(err instanceof Error ? err.message : "Failed creating webhook");
                    }
                  }}
                >
                  <Plus className="h-4 w-4" />
                  Add Webhook
                </Button>
              </div>

              {generatedWhSecret && (
                <Alert variant="success">
                  <AlertDescription className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <span className="mr-2 font-semibold">Webhook Signing Secret (SHA-256):</span>
                      <code className="rounded border bg-white px-2 py-0.5 font-mono text-zinc-900">
                        {generatedWhSecret}
                      </code>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        void navigator.clipboard.writeText(generatedWhSecret);
                        setCopiedWh(true);
                      }}
                    >
                      <Copy className="h-3.5 w-3.5" />
                      {copiedWh ? "Copied" : "Copy"}
                    </Button>
                  </AlertDescription>
                </Alert>
              )}

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name &amp; URL</TableHead>
                    <TableHead>Events</TableHead>
                    <TableHead>Last Delivery</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead>Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {webhooks.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="text-center text-xs text-muted-foreground">
                        Belum ada SIEM webhook dikonfigurasi.
                      </TableCell>
                    </TableRow>
                  ) : (
                    webhooks.map((w) => (
                      <TableRow key={w.id}>
                        <TableCell>
                          <div className="text-xs font-semibold">{w.name}</div>
                          <div className="max-w-xs truncate font-mono text-[11px] text-muted-foreground">
                            {w.url}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {w.event_types.map((ev) => (
                              <Badge key={ev} variant="outline">
                                {ev}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs">
                          {w.last_status > 0 ? (
                            <Badge variant={w.last_status >= 200 && w.last_status < 300 ? "success" : "destructive"}>
                              HTTP {w.last_status}
                            </Badge>
                          ) : w.last_error ? (
                            <Badge variant="destructive">{w.last_error.slice(0, 32)}</Badge>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={w.enabled}
                            onCheckedChange={async (checked) => {
                              onError("");
                              try {
                                await api.updateWebhook(w.id, {
                                  name: w.name,
                                  url: w.url,
                                  event_types: w.event_types,
                                  enabled: checked,
                                });
                                await loadAdminTokensAndWebhooks();
                              } catch (err) {
                                onError(err instanceof Error ? err.message : "Failed toggling webhook");
                              }
                            }}
                          />
                        </TableCell>
                        <TableCell>
                          <div className="flex gap-1.5">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={async () => {
                                onError("");
                                try {
                                  const res = await api.testWebhook(w.id);
                                  setSavedBanner(
                                    res.ok
                                      ? `Webhook ${w.name} berhasil terkirim (HTTP ${res.http_status}, ${res.latency_ms} ms).`
                                      : `Webhook test gagal: ${res.message}`
                                  );
                                  await loadAdminTokensAndWebhooks();
                                } catch (err) {
                                  onError(err instanceof Error ? err.message : "Failed testing webhook");
                                }
                              }}
                            >
                              <Zap className="h-3.5 w-3.5" />
                              Test
                            </Button>
                            <Button
                              size="sm"
                              variant="destructive"
                              onClick={async () => {
                                onError("");
                                try {
                                  await api.deleteWebhook(w.id);
                                  await loadAdminTokensAndWebhooks();
                                } catch (err) {
                                  onError(err instanceof Error ? err.message : "Failed deleting webhook");
                                }
                              }}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 6: End-User Chat Portal Users & Corporate LDAP */}
        <TabsContent value="users_ldap" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-4 w-4" />
                Corporate LDAP / Active Directory Integration (Moodle-Parity)
              </CardTitle>
              <CardDescription>
                Konfigurasi autentikasi direktori perusahaan untuk User Chat Portal (<code>chat.sivgard.local:18400</code> / <code>:18431</code>). Mendukung MS Active Directory Bind+Search multi-context (<code>;</code>), attribute mapping, serta LDAPS/StartTLS.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="flex items-start justify-between gap-4 rounded-lg border bg-muted/20 p-4">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium">Enable LDAP Authentication</div>
                  <div className="text-xs text-muted-foreground">
                    Mengizinkan user login di Chat Portal menggunakan akun Active Directory / LDAP (<code>ldap.example.local:389</code>).
                  </div>
                </div>
                <Switch checked={ldapEnabled} onCheckedChange={setLdapEnabled} />
              </div>

              {/* 1. LDAP Server Settings */}
              <div className="space-y-3 rounded-lg border p-4">
                <div className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                  1. LDAP Server Settings
                </div>
                <div className="grid gap-4 md:grid-cols-4">
                  <div className="space-y-1.5 md:col-span-2">
                    <Label>Host URL / IP (auth_ldap | host_url)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapHost}
                      onChange={(e) => setLdapHost(e.target.value)}
                      placeholder="ldap://ldap.example.local atau 10.0.0.10"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>Port</Label>
                    <Input
                      type="number"
                      value={ldapPort}
                      onChange={(e) => setLdapPort(Number(e.target.value))}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>Default Domain (AD UPN, Optional)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapDomain}
                      onChange={(e) => setLdapDomain(e.target.value)}
                      placeholder="example.local"
                    />
                  </div>
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
                    <span>LDAPS (SSL 636)</span>
                    <Switch checked={ldapUseTls} onCheckedChange={setLdapUseTls} />
                  </div>
                  <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
                    <span>Use TLS / StartTLS</span>
                    <Switch checked={ldapStartTls} onCheckedChange={setLdapStartTls} />
                  </div>
                  <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
                    <span>Skip TLS Verify</span>
                    <Switch checked={ldapSkipVerify} onCheckedChange={setLdapSkipVerify} />
                  </div>
                </div>
              </div>

              {/* 2. Bind Settings (Service Account) */}
              <div className="space-y-3 rounded-lg border p-4">
                <div className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                  2. Bind Settings (Service Account untuk Lookup User)
                </div>
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label>Distinguished Name / Bind DN (auth_ldap | bind_dn)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapBindDn}
                      onChange={(e) => setLdapBindDn(e.target.value)}
                      placeholder="cn=svc-ldap,ou=services,dc=example,dc=local"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>Bind Password (auth_ldap | bind_pw — Encrypted AES-256-GCM)</Label>
                    <Input
                      type="password"
                      value={ldapBindPass}
                      onChange={(e) => setLdapBindPass(e.target.value)}
                      placeholder={
                        ldapCfg?.has_bind_password
                          ? `Tersimpan (••••${ldapCfg.bind_password_last4}) — ketik password baru untuk mengganti`
                          : "Masukkan password bind account Anda"
                      }
                    />
                  </div>
                </div>
              </div>

              {/* 3. User Lookup Settings */}
              <div className="space-y-3 rounded-lg border p-4">
                <div className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                  3. User Lookup Settings
                </div>
                <div className="grid gap-4 md:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label>User Type (auth_ldap | user_type)</Label>
                    <Select
                      value={ldapUserType}
                      onChange={(e) => setLdapUserType(e.target.value as "ad" | "openldap")}
                    >
                      <option value="ad">MS ActiveDirectory</option>
                      <option value="openldap">OpenLDAP / POSIX RFC2307</option>
                    </Select>
                  </div>
                  <div className="space-y-1.5">
                    <Label>User Attribute (auth_ldap | user_attribute)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapUserAttr}
                      onChange={(e) => setLdapUserAttr(e.target.value)}
                      placeholder="samaccountname"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>User DN Template (Jika tanpa Bind DN)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapDnTemplate}
                      onChange={(e) => setLdapDnTemplate(e.target.value)}
                      placeholder="(kosongkan untuk Search + Bind)"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label>Contexts / Base DN (auth_ldap | contexts — pisahkan multiple OU dengan titik koma `;`)</Label>
                  <Input
                    className="font-mono text-xs"
                    value={ldapBaseDn}
                    onChange={(e) => setLdapBaseDn(e.target.value)}
                    placeholder="ou=users,dc=example,dc=local"
                  />
                </div>

                <div className="space-y-1.5">
                  <Label>LDAP Search Filter</Label>
                  <Input
                    className="font-mono text-xs"
                    value={ldapUserFilter}
                    onChange={(e) => setLdapUserFilter(e.target.value)}
                  />
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
                    <span>Search Subcontexts (auth_ldap | search_sub)</span>
                    <Switch checked={ldapSearchSub} onCheckedChange={setLdapSearchSub} />
                  </div>
                  <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
                    <span>Dereference Aliases (auth_ldap | opt_deref)</span>
                    <Switch checked={ldapDeref} onCheckedChange={setLdapDeref} />
                  </div>
                </div>
              </div>

              {/* 4. Data Mapping */}
              <div className="space-y-3 rounded-lg border p-4">
                <div className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                  4. Data Mapping &amp; Auto-Provisioning
                </div>
                <div className="grid gap-4 md:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label>First Name Attribute (field_map_firstname)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapFirstNameAttr}
                      onChange={(e) => setLdapFirstNameAttr(e.target.value)}
                      placeholder="givenName"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>Last Name Attribute (field_map_lastname)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapLastNameAttr}
                      onChange={(e) => setLdapLastNameAttr(e.target.value)}
                      placeholder="sn"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>Email Attribute (field_map_email)</Label>
                    <Input
                      className="font-mono text-xs"
                      value={ldapEmailAttr}
                      onChange={(e) => setLdapEmailAttr(e.target.value)}
                      placeholder="userPrincipalName,mail"
                    />
                  </div>
                </div>
                <div className="flex items-center justify-between rounded-md border px-3 py-2 text-xs">
                  <span>Auto-Provision &amp; Update Profile on Every Login</span>
                  <Switch checked={ldapAutoProv} onCheckedChange={setLdapAutoProv} />
                </div>
              </div>

              {ldapTestRes && (
                <Alert variant={ldapTestRes.ok ? "success" : "destructive"}>
                  <AlertDescription className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <strong>{ldapTestRes.ok ? "LDAP Reachable" : "LDAP Probe Failed"}</strong> ({ldapTestRes.address}, {ldapTestRes.tls_mode}): {ldapTestRes.message}
                    </div>
                    <Badge variant="outline">{ldapTestRes.latency_ms} ms</Badge>
                  </AlertDescription>
                </Alert>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={ldapTesting}
                  onClick={async () => {
                    setLdapTesting(true);
                    setLdapTestRes(null);
                    onError("");
                    try {
                      const res = await api.testLDAPConnection({
                        host: ldapHost.trim(),
                        port: Number(ldapPort),
                        use_tls: ldapUseTls,
                        start_tls: ldapStartTls,
                        insecure_skip_verify: ldapSkipVerify,
                        base_dn: ldapBaseDn.trim(),
                        bind_dn: ldapBindDn.trim(),
                        bind_password: ldapBindPass || undefined,
                        user_type: ldapUserType,
                        search_subcontexts: ldapSearchSub,
                        deref_aliases: ldapDeref,
                        user_attribute: ldapUserAttr.trim(),
                      });
                      setLdapTestRes(res);
                    } catch (err) {
                      onError(err instanceof Error ? err.message : "LDAP test failed");
                    } finally {
                      setLdapTesting(false);
                    }
                  }}
                >
                  <Zap className="h-3.5 w-3.5" />
                  {ldapTesting ? "Testing..." : "Test Connection"}
                </Button>
                <Button
                  type="button"
                  disabled={ldapSaving}
                  onClick={async () => {
                    setLdapSaving(true);
                    setSavedBanner(null);
                    onError("");
                    try {
                      await api.updateLDAPConfig({
                        enabled: ldapEnabled,
                        host: ldapHost.trim(),
                        port: Number(ldapPort),
                        use_tls: ldapUseTls,
                        start_tls: ldapStartTls,
                        insecure_skip_verify: ldapSkipVerify,
                        base_dn: ldapBaseDn.trim(),
                        bind_dn: ldapBindDn.trim(),
                        bind_password: ldapBindPass || undefined,
                        clear_bind_password: ldapClearPass,
                        user_filter: ldapUserFilter.trim(),
                        user_dn_template: ldapDnTemplate.trim(),
                        default_domain: ldapDomain.trim(),
                        auto_provision: ldapAutoProv,
                        user_type: ldapUserType,
                        search_subcontexts: ldapSearchSub,
                        deref_aliases: ldapDeref,
                        user_attribute: ldapUserAttr.trim(),
                        attr_first_name: ldapFirstNameAttr.trim(),
                        attr_last_name: ldapLastNameAttr.trim(),
                        attr_email: ldapEmailAttr.trim(),
                      });
                      setLdapBindPass("");
                      setLdapClearPass(false);
                      await loadAdminTokensAndWebhooks();
                      setSavedBanner("Konfigurasi LDAP tersimpan dan langsung aktif di User Chat Portal.");
                    } catch (err) {
                      onError(err instanceof Error ? err.message : "Failed saving LDAP config");
                    } finally {
                      setLdapSaving(false);
                    }
                  }}
                >
                  <Save className="h-3.5 w-3.5" />
                  {ldapSaving ? "Saving..." : "Save LDAP Config"}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Users className="h-4 w-4" />
                End-User Chat Portal Accounts
              </CardTitle>
              <CardDescription>
                Buat akun lokal atau pantau user hasil auto-provisioning LDAP yang mengakses Chat Portal (<code>chat.ai-guardrails.local:18400</code> / <code>:18431</code>). Password lokal di-hash dengan PBKDF2-HMAC-SHA256.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-2 md:grid-cols-6">
                <Input
                  placeholder="username"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                />
                <Input
                  placeholder="Display Name"
                  value={newDisplayName}
                  onChange={(e) => setNewDisplayName(e.target.value)}
                />
                <Input
                  placeholder="email@company.com"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                />
                <Input
                  type="password"
                  placeholder="Password (min 6)"
                  value={newUserPass}
                  onChange={(e) => setNewUserPass(e.target.value)}
                />
                <Select value={newUserRole} onChange={(e) => setNewUserRole(e.target.value as "user" | "power_user")}>
                  <option value="user">user</option>
                  <option value="power_user">power_user</option>
                </Select>
                <Button
                  onClick={async () => {
                    onError("");
                    try {
                      await api.createUser({
                        username: newUsername.trim(),
                        display_name: newDisplayName.trim() || newUsername.trim(),
                        email: newEmail.trim(),
                        password: newUserPass,
                        role: newUserRole,
                      });
                      setNewUsername("");
                      setNewDisplayName("");
                      setNewEmail("");
                      setNewUserPass("");
                      await loadAdminTokensAndWebhooks();
                      setSavedBanner("Akun user lokal berhasil dibuat.");
                    } catch (err) {
                      onError(err instanceof Error ? err.message : "Failed creating user");
                    }
                  }}
                >
                  <Plus className="h-4 w-4" />
                  Add User
                </Button>
              </div>

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>User</TableHead>
                    <TableHead>Source</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>Last Login</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {portalUsers.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="text-center text-xs text-muted-foreground">
                        Belum ada user terdaftar.
                      </TableCell>
                    </TableRow>
                  ) : (
                    portalUsers.map((u) => (
                      <TableRow key={u.id}>
                        <TableCell>
                          <div className="text-xs font-semibold">{u.display_name}</div>
                          <div className="font-mono text-[11px] text-muted-foreground">
                            {u.username}{u.email ? ` • ${u.email}` : ""}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="uppercase text-[10px]">
                            {u.auth_source}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{u.role}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {u.last_login_at ? fmtTime(u.last_login_at) : "Never"}
                        </TableCell>
                        <TableCell>
                          <Badge variant={u.status === "active" ? "success" : "destructive"}>
                            {u.status}
                          </Badge>
                        </TableCell>
                        <TableCell className="flex gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={async () => {
                              onError("");
                              try {
                                await api.updateUser(u.id, {
                                  display_name: u.display_name,
                                  email: u.email,
                                  role: u.role,
                                  status: u.status === "active" ? "suspended" : "active",
                                });
                                await loadAdminTokensAndWebhooks();
                              } catch (err) {
                                onError(err instanceof Error ? err.message : "Failed updating user");
                              }
                            }}
                          >
                            {u.status === "active" ? "Suspend" : "Activate"}
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            onClick={async () => {
                              onError("");
                              try {
                                await api.deleteUser(u.id);
                                await loadAdminTokensAndWebhooks();
                              } catch (err) {
                                onError(err instanceof Error ? err.message : "Failed deleting user");
                              }
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
