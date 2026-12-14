import { useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Eye,
  FileCode2,
  FileSearch,
  FlaskConical,
  Lock,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  Zap,
} from "lucide-react";

import { DiscoverModelsDialog } from "@/components/DiscoverModelsDialog";
import { ProviderWizardDialog } from "@/components/ProviderWizardDialog";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  api,
  type AnalyticsResponse,
  type ApplicationItem,
  type AppRouteItem,
  type CircuitBreakerItem,
  type CustomGuardrailRuleItem,
  type GuardrailsCatalog,
  type ModelRouteItem,
  type ProviderItem,
  type ProviderTestResult,
  type RequestSummaryItem,
  type TenantSettingsItem,
} from "@/lib/api";

export { TenantSettingsView as SettingsView } from "@/components/TenantSettingsView";

function fmtTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function decisionVariant(decision?: string): "success" | "warning" | "destructive" | "secondary" {
  if (!decision) return "secondary";
  if (decision === "ALLOW") return "success";
  if (decision === "MASK") return "warning";
  if (decision === "BLOCK" || decision.startsWith("ERROR")) return "destructive";
  return "secondary";
}

export function ModelBadge({ alias }: { alias: string }) {
  return (
    <span className="inline-flex items-center whitespace-nowrap rounded-md border border-blue-200/90 bg-blue-50/80 px-2.5 py-0.5 font-model text-xs font-semibold tracking-[-0.01em] text-blue-950 shadow-[0_1px_1px_rgba(15,23,42,0.03)]">
      {alias || "-"}
    </span>
  );
}

export function ProviderBadge({ slug }: { slug?: string }) {
  return (
    <span className="inline-flex items-center whitespace-nowrap rounded-md border border-slate-200 bg-slate-50 px-2.5 py-0.5 font-sans text-xs font-medium tracking-[-0.01em] text-slate-700">
      {slug || "-"}
    </span>
  );
}

export function AppBadge({ slug }: { slug?: string }) {
  return (
    <span className="inline-flex items-center whitespace-nowrap rounded-md bg-zinc-100 px-2 py-0.5 font-sans text-xs font-medium text-zinc-700">
      {slug || "-"}
    </span>
  );
}

export function CompactRequestId({ id }: { id: string }) {
  const [copied, setCopied] = useState(false);
  const display = id.length > 20 ? `${id.slice(0, 10)}…${id.slice(-4)}` : id;

  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span title={id} className="font-mono text-xs tabular-nums text-slate-600">
        {display}
      </span>
      <button
        type="button"
        title="Copy Request ID"
        onClick={(e) => {
          e.stopPropagation();
          void navigator.clipboard.writeText(id);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1200);
        }}
        className="inline-flex h-5 w-5 items-center justify-center rounded text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700"
      >
        {copied ? <Check className="h-3 w-3 text-blue-600" /> : <Copy className="h-3 w-3" />}
      </button>
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* 1. Request Logs & Traces                                                   */
/* -------------------------------------------------------------------------- */

export function RequestsLogsView({
  requests,
  statusFilter,
  modelFilter,
  httpStatusFilter,
  onStatusFilterChange,
  onModelFilterChange,
  onHttpStatusFilterChange,
  onSelectRequest,
}: {
  requests: RequestSummaryItem[];
  statusFilter: string;
  modelFilter: string;
  httpStatusFilter: string;
  onStatusFilterChange: (v: string) => void;
  onModelFilterChange: (v: string) => void;
  onHttpStatusFilterChange: (v: string) => void;
  onSelectRequest: (requestId: string) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Request Logs & Provider Traces</CardTitle>
        <CardDescription>
          Klik <strong>View Trace</strong> pada baris mana pun untuk memeriksa stage timeline, sanitized payload yang terkirim ke provider, dan sanitized feedback dari provider.
        </CardDescription>
        <div className="flex flex-wrap gap-2 pt-2">
          <Select
            wrapperClassName="w-44"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="completed">completed</option>
            <option value="blocked_input">blocked_input</option>
            <option value="blocked_output">blocked_output</option>
            <option value="forbidden_model">forbidden_model</option>
            <option value="upstream_error">upstream_error</option>
          </Select>
          <Select
            wrapperClassName="w-40"
            value={httpStatusFilter}
            onChange={(e) => onHttpStatusFilterChange(e.target.value)}
          >
            <option value="">All HTTP Codes</option>
            <option value="200">200</option>
            <option value="400">400</option>
            <option value="403">403</option>
            <option value="422">422</option>
            <option value="502">502</option>
          </Select>
          <Input
            className="w-52"
            placeholder="Filter model_alias..."
            value={modelFilter}
            onChange={(e) => onModelFilterChange(e.target.value)}
          />
        </div>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Request ID</TableHead>
              <TableHead>App / Model</TableHead>
              <TableHead>Provider</TableHead>
              <TableHead>Decisions (In / Out)</TableHead>
              <TableHead>HTTP</TableHead>
              <TableHead>Latency</TableHead>
              <TableHead>Tokens</TableHead>
              <TableHead>Time</TableHead>
              <TableHead>Trace</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {requests.length === 0 ? (
              <TableRow>
                <TableCell colSpan={9} className="text-center text-xs text-muted-foreground">
                  Belum ada request tercatat dengan filter ini.
                </TableCell>
              </TableRow>
            ) : (
              requests.map((r) => (
                <TableRow
                  key={r.request_id}
                  className="cursor-pointer hover:bg-muted/50"
                  onClick={() => onSelectRequest(r.request_id)}
                >
                  <TableCell className="whitespace-nowrap">
                    <CompactRequestId id={r.request_id} />
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap items-center gap-1.5 whitespace-nowrap">
                      <AppBadge slug={r.app_slug} />
                      <ModelBadge alias={r.model_alias} />
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <ProviderBadge slug={r.provider_slug} />
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <div className="flex items-center gap-1">
                      <Badge variant={decisionVariant(r.input_decision)}>{r.input_decision || "-"}</Badge>
                      <span className="text-xs text-muted-foreground">/</span>
                      <Badge variant={decisionVariant(r.output_decision)}>{r.output_decision || "-"}</Badge>
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <Badge
                      variant={
                        r.http_status === 200 ? "success" : r.http_status === 422 ? "destructive" : "warning"
                      }
                    >
                      {r.http_status}
                    </Badge>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-xs tabular-nums">
                    {r.duration_ms} ms
                    {r.provider_ms > 0 && (
                      <span className="block text-[11px] text-muted-foreground">llm {r.provider_ms} ms</span>
                    )}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-xs tabular-nums">{r.total_tokens}</TableCell>
                  <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{fmtTime(r.created_at)}</TableCell>
                  <TableCell className="whitespace-nowrap">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectRequest(r.request_id);
                      }}
                    >
                      <Eye className="h-3.5 w-3.5" />
                      {r.has_trace ? "View Trace" : "Metadata"}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

/* -------------------------------------------------------------------------- */
/* 3. Guardrails Dynamic Profile & Scanner Controls                           */
/* -------------------------------------------------------------------------- */

const PROFILE_META: Record<
  string,
  { label: string; summary: string; order: number }
> = {
  standard: {
    label: "Standard",
    summary: "Profil enterprise seimbang untuk chatbot & copilot umum. Masking PII dan blokir Secret/Prompt Injection.",
    order: 0,
  },
  restricted: {
    label: "Restricted",
    summary: "Profil ketat untuk data finansial/HR sensitif dengan strict buffering fail-closed dan threshold tinggi.",
    order: 1,
  },
  monitor: {
    label: "Monitor",
    summary: "Mode audit/observability yang tetap mencatat event keamanan tanpa menahan streaming respons.",
    order: 2,
  },
};

const SCANNER_META: Record<
  string,
  { title: string; subtitle: string; defaultAction: "MASK" | "BLOCK" }
> = {
  pii: {
    title: "PII & Data Pribadi",
    subtitle: "NIK, Email, No. Telepon, NPWP, Kartu Kredit / Rekening — otomatis disamarkan sebelum ke LLM.",
    defaultAction: "MASK",
  },
  secret: {
    title: "Secrets & Credentials",
    subtitle: "API Key, Bearer Token, Private Key, AWS/GCP/Alibaba Credential — blokir kebocoran kredensial.",
    defaultAction: "BLOCK",
  },
  prompt_injection: {
    title: "Prompt Injection & Jailbreak",
    subtitle: "Deteksi instruksi override sistem, role hijack, dan upaya system-prompt extraction.",
    defaultAction: "BLOCK",
  },
};

const CORE_DLP_ENGINES = [
  {
    id: "deep-file-ocr",
    title: "Deep File & OCR Content Inspector",
    scope: "PDF · DOCX · XLSX · CSV · TXT · Source Code · OCR Gambar",
    description:
      "Mengekstrak teks penuh dari dokumen & lampiran gambar pada End-User Chat Portal maupun Gateway sebelum prompt diproses AI.",
  },
  {
    id: "confidential-classifier",
    title: "Confidential Document Classifier",
    scope: "Hard Block HTTP 422 · Auto-Stop Pipeline",
    description:
      "Menghentikan eksekusi AI secara otomatis apabila isi file atau prompt terdeteksi berlabel CONFIDENTIAL, RAHASIA, INTERNAL ONLY, atau RESTRICTED.",
  },
  {
    id: "anti-evasion-decoder",
    title: "Anti-Evasion & Encoded Payload Scanner",
    scope: "Base64 · Hex · URL-Encoding Normalization",
    description:
      "Melakukan decode bertingkat atas payload tersandi untuk mencegah bypass scanner PII, secret, atau prompt injection.",
  },
];

interface SecurityRuleTemplate {
  id: string;
  label: string;
  name: string;
  direction: "input" | "output" | "both";
  match_type: "keyword" | "regex";
  pattern: string;
  category: string;
  action: "BLOCK" | "MASK";
  severity: "low" | "medium" | "high" | "critical";
  sampleText: string;
}

const SECURITY_RULE_TEMPLATES: SecurityRuleTemplate[] = [
  {
    id: "secret-project",
    label: "Kode Proyek / M&A Rahasia",
    name: "Block Confidential Project Codename",
    direction: "both",
    match_type: "keyword",
    pattern: "Project Garuda",
    category: "CONFIDENTIAL_PROJECT",
    action: "BLOCK",
    severity: "critical",
    sampleText: "Tolong review arsitektur akuisisi Project Garuda untuk Q3.",
  },
  {
    id: "internal-sk",
    label: "Nomor Surat / SK / Memo",
    name: "Block Internal Memo / SK Number",
    direction: "input",
    match_type: "regex",
    pattern: "\\b(?:SK|MEMO|NODIN)-[A-Z]{2,6}/\\d{2,4}/20\\d{2}\\b",
    category: "INTERNAL_MEMO_ID",
    action: "BLOCK",
    severity: "high",
    sampleText: "Ringkas isi surat keputusan SK-DIR/042/2026 berikut.",
  },
  {
    id: "customer-cif",
    label: "Nomor CIF / ID Nasabah",
    name: "Mask Customer CIF Identifier",
    direction: "both",
    match_type: "regex",
    pattern: "\\bCIF-\\d{8,12}\\b",
    category: "CUSTOMER_CIF",
    action: "MASK",
    severity: "high",
    sampleText: "Nasabah dengan ID CIF-20260012345 mengajukan reset akses.",
  },
  {
    id: "db-dsn",
    label: "Database Connection String",
    name: "Block Database DSN & Credentials",
    direction: "both",
    match_type: "regex",
    pattern: "\\b(?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis|mssql)://[^\\s\"']+\\b",
    category: "DB_CONNECTION_STRING",
    action: "BLOCK",
    severity: "critical",
    sampleText: "Cek koneksi postgresql://appuser:S3cretPass@10.20.1.5:5432/prod_db",
  },
  {
    id: "internal-host",
    label: "Hostname / Domain Internal",
    name: "Mask Internal Corporate Hostname",
    direction: "both",
    match_type: "regex",
    pattern: "\\b(?:[a-z0-9-]+\\.)+(?:acme\\.local|corp\\.local|internal)\\b",
    category: "INTERNAL_INFRA_HOST",
    action: "MASK",
    severity: "medium",
    sampleText: "Server ldap-dc01.acme.local gagal sinkron dengan core-api.internal.",
  },
  {
    id: "destructive-sql",
    label: "SQL Destruktif (DROP/TRUNCATE)",
    name: "Block Destructive SQL Statements",
    direction: "both",
    match_type: "regex",
    pattern: "\\b(?:DROP\\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\\s+TABLE)\\b",
    category: "DANGEROUS_SQL_COMMAND",
    action: "BLOCK",
    severity: "high",
    sampleText: "Jalankan query migrasi: DROP TABLE audit_logs; lalu TRUNCATE TABLE users;",
  },
  {
    id: "compliance-claim",
    label: "Klaim Jaminan Profit (Output)",
    name: "Block Uncompliant Return Guarantee",
    direction: "output",
    match_type: "regex",
    pattern: "\\b(?:jaminan\\s+profit|pasti\\s+untung|guaranteed\\s+return)\\b",
    category: "COMPLIANCE_FINANCIAL_CLAIM",
    action: "BLOCK",
    severity: "high",
    sampleText: "Produk investasi ini memberikan jaminan profit 20% per bulan.",
  },
  {
    id: "internal-token",
    label: "Prefix Token Aplikasi Internal",
    name: "Block Internal App Secret Token",
    direction: "both",
    match_type: "regex",
    pattern: "\\b(?:acme|corp|int)_(?:live|prod|sec)_[A-Za-z0-9]{16,}\\b",
    category: "INTERNAL_APP_SECRET",
    action: "BLOCK",
    severity: "critical",
    sampleText: "Gunakan token acme_live_98a76b54c32d10ef987654321 untuk auth.",
  },
];

const CUSTOM_RULE_JSON_TEMPLATE = JSON.stringify(
  [
    {
      profile_name: "standard",
      name: "Block Internal Project Codename",
      direction: "both",
      match_type: "keyword",
      pattern: "Project Garuda",
      category: "CONFIDENTIAL_PROJECT",
      action: "BLOCK",
      severity: "critical",
      enabled: true,
    },
    {
      profile_name: "standard",
      name: "Mask Customer CIF Number",
      direction: "both",
      match_type: "regex",
      pattern: "\\bCIF-\\d{8,12}\\b",
      category: "CUSTOMER_CIF",
      action: "MASK",
      severity: "high",
      enabled: true,
    },
  ],
  null,
  2
);

function evaluateRulePreview(
  matchType: "keyword" | "regex",
  pattern: string,
  action: "BLOCK" | "MASK",
  category: string,
  sampleText: string
): { valid: boolean; error?: string; matchCount: number; previewText: string } {
  if (!pattern.trim()) {
    return { valid: true, matchCount: 0, previewText: sampleText };
  }
  const escapedKeyword = pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let re: RegExp;
  try {
    re = new RegExp(matchType === "keyword" ? escapedKeyword : pattern, "gi");
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Regex tidak valid",
      matchCount: 0,
      previewText: sampleText,
    };
  }
  if (!sampleText) {
    return { valid: true, matchCount: 0, previewText: "" };
  }
  const cat = (category.trim() || "CUSTOM_POLICY").toUpperCase();
  let count = 0;
  const masked = sampleText.replace(re, (m) => {
    if (!m) return m;
    count++;
    return action === "BLOCK" ? `«BLOCKED:${m}»` : `[${cat}_${String(count).padStart(2, "0")}]`;
  });
  return { valid: true, matchCount: count, previewText: masked };
}

export function GuardrailsConfigView({
  catalog,
  customRules,
  apps = [],
  tenantSettings = null,
  onSaved,
  onError,
}: {
  catalog: GuardrailsCatalog;
  customRules: CustomGuardrailRuleItem[];
  apps?: ApplicationItem[];
  tenantSettings?: TenantSettingsItem | null;
  onSaved: () => Promise<void>;
  onError: (msg: string) => void;
}) {
  const defaultProfileName = (tenantSettings?.default_profile || "standard").toLowerCase();

  const [drafts, setDrafts] = useState<
    Record<string, { threshold: number; required: boolean; timeout_ms: number; enabled: boolean }>
  >({});
  const [selectedProfileTab, setSelectedProfileTab] = useState<string>(defaultProfileName);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  // Add / Edit custom rule dialog state
  const [ruleOpen, setRuleOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editingRuleEnabled, setEditingRuleEnabled] = useState(true);
  const [rProfile, setRProfile] = useState(defaultProfileName);
  const [rName, setRName] = useState("");
  const [rDirection, setRDirection] = useState<"input" | "output" | "both">("both");
  const [rMatchType, setRMatchType] = useState<"keyword" | "regex">("keyword");
  const [rPattern, setRPattern] = useState("");
  const [rCategory, setRCategory] = useState("CUSTOM_POLICY");
  const [rAction, setRAction] = useState<"BLOCK" | "MASK">("BLOCK");
  const [rSeverity, setRSeverity] = useState<"low" | "medium" | "high" | "critical">("high");
  const [rSampleText, setRSampleText] = useState("Contoh teks uji untuk memeriksa pattern guardrail ini.");

  // JSON Template Import dialog state
  const [importOpen, setImportOpen] = useState(false);
  const [importJson, setImportJson] = useState(CUSTOM_RULE_JSON_TEMPLATE);
  const [importing, setImporting] = useState(false);
  const [copiedJsonTemplate, setCopiedJsonTemplate] = useState(false);

  function openNewRuleDialog(tpl?: SecurityRuleTemplate) {
    setEditingRuleId(null);
    setEditingRuleEnabled(true);
    setRProfile(defaultProfileName);
    if (tpl) {
      setRName(tpl.name);
      setRDirection(tpl.direction);
      setRMatchType(tpl.match_type);
      setRPattern(tpl.pattern);
      setRCategory(tpl.category);
      setRAction(tpl.action);
      setRSeverity(tpl.severity);
      setRSampleText(tpl.sampleText);
    } else {
      setRName("");
      setRDirection("both");
      setRMatchType("keyword");
      setRPattern("");
      setRCategory("CUSTOM_POLICY");
      setRAction("BLOCK");
      setRSeverity("high");
      setRSampleText("Contoh teks uji untuk memeriksa pattern guardrail ini.");
    }
    setRuleOpen(true);
  }

  function openEditRuleDialog(cr: CustomGuardrailRuleItem) {
    setEditingRuleId(cr.id);
    setEditingRuleEnabled(cr.enabled);
    setRProfile(cr.profile_name);
    setRName(cr.name);
    setRDirection(cr.direction);
    setRMatchType(cr.match_type);
    setRPattern(cr.pattern);
    setRCategory(cr.category);
    setRAction(cr.action);
    setRSeverity(cr.severity);
    setRSampleText(
      SECURITY_RULE_TEMPLATES.find((t) => t.pattern === cr.pattern)?.sampleText ||
        `Contoh kalimat uji yang memuat ${cr.match_type === "keyword" ? cr.pattern : "pola sensitif"} untuk validasi.`
    );
    setRuleOpen(true);
  }

  const rulePreview = evaluateRulePreview(rMatchType, rPattern, rAction, rCategory, rSampleText);

  useEffect(() => {
    const next: Record<string, { threshold: number; required: boolean; timeout_ms: number; enabled: boolean }> = {};
    for (const s of catalog.scanners) {
      next[s.id] = {
        threshold: s.threshold,
        required: s.required,
        timeout_ms: s.timeout_ms,
        enabled: s.enabled,
      };
    }
    setDrafts(next);
  }, [catalog]);

  useEffect(() => {
    if (tenantSettings?.default_profile) {
      setSelectedProfileTab((prev) => (prev === "all" ? prev : tenantSettings.default_profile.toLowerCase()));
      setRProfile(tenantSettings.default_profile.toLowerCase());
    }
  }, [tenantSettings?.default_profile]);

  async function toggleProfileStrict(profileId: string, profileName: string, nextStrict: boolean) {
    setBusyId(profileId);
    setSavedNotice(null);
    onError("");
    try {
      await api.updateProfile(profileId, nextStrict);
      await onSaved();
      setSavedNotice(
        `Mode stream buffer profil ${profileName.toUpperCase()} diubah ke ${
          nextStrict ? "Strict Fail-Closed Buffer (AKTIF)" : "Monitor Pass-Through"
        }.`
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed updating profile");
    } finally {
      setBusyId(null);
    }
  }

  async function setAsDefaultProfile(profileName: "standard" | "restricted" | "monitor") {
    if (!tenantSettings) return;
    setBusyId(`default-${profileName}`);
    setSavedNotice(null);
    onError("");
    try {
      await api.updateSettings({
        ...tenantSettings,
        default_profile: profileName,
      });
      setSelectedProfileTab(profileName);
      await onSaved();
      setSavedNotice(
        `Profil default tenant diubah ke ${profileName.toUpperCase()} (sekarang AKTIF untuk End-User Chat Portal & aplikasi default).`
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed updating default profile");
    } finally {
      setBusyId(null);
    }
  }

  async function saveScanner(
    scannerId: string,
    override?: { threshold: number; required: boolean; timeout_ms: number; enabled: boolean }
  ) {
    const d = override ?? drafts[scannerId];
    if (!d) return;
    setBusyId(scannerId);
    setSavedNotice(null);
    onError("");
    try {
      await api.updateScanner(scannerId, {
        threshold: Number(d.threshold),
        required: d.required,
        timeout_ms: Number(d.timeout_ms),
        enabled: d.enabled,
      });
      await onSaved();
      setSavedNotice(
        d.enabled
          ? "Scanner disimpan & AKTIF di Gateway."
          : "Scanner dinonaktifkan (NONAKTIF) dan langsung berlaku di Gateway."
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed updating scanner");
    } finally {
      setBusyId(null);
    }
  }

  const orderedProfiles = [...catalog.profiles].sort((a, b) => {
    const ao = PROFILE_META[a.name.toLowerCase()]?.order ?? 99;
    const bo = PROFILE_META[b.name.toLowerCase()]?.order ?? 99;
    return ao - bo;
  });

  const activeProfileScanners = catalog.scanners.filter(
    (s) => s.profile_name.toLowerCase() === defaultProfileName
  );
  const activeProfileEnabledCount = activeProfileScanners.filter(
    (s) => drafts[s.id]?.enabled ?? s.enabled
  ).length;
  const activeCustomRulesCount = customRules.filter((r) => r.enabled).length;

  const visibleScanners = catalog.scanners
    .filter((s) => selectedProfileTab === "all" || s.profile_name.toLowerCase() === selectedProfileTab)
    .sort((a, b) => {
      if (a.profile_name !== b.profile_name) return a.profile_name.localeCompare(b.profile_name);
      return a.scanner_id.localeCompare(b.scanner_id);
    });

  return (
    <div className="space-y-6">
      {savedNotice && (
        <Alert variant="success">
          <CheckCircle2 className="mb-1 mr-2 inline h-4 w-4 text-blue-600" />
          <AlertDescription className="inline">{savedNotice}</AlertDescription>
        </Alert>
      )}

      {/* Ringkasan Guardrails Aktif */}
      <Card className="border-blue-200 bg-blue-50/40">
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base text-slate-900">
                <ShieldCheck className="h-5 w-5 text-blue-600" />
                Status Guardrails yang Sedang Berjalan (Live)
              </CardTitle>
              <CardDescription className="mt-1 text-slate-600">
                Ringkasan profil aktif, aplikasi yang terlindungi, serta jumlah engine DLP &amp; scanner yang sedang aktif vs nonaktif.
              </CardDescription>
            </div>
            <Badge className="border-blue-600 bg-blue-600 text-white">
              DEFAULT AKTIF: {(PROFILE_META[defaultProfileName]?.label || defaultProfileName).toUpperCase()}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-3">
          <div className="rounded-lg border border-blue-200/80 bg-white p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Profil Default Tenant
            </div>
            <div className="mt-1 flex items-center gap-2">
              <span className="text-base font-bold text-slate-900 capitalize">{defaultProfileName}</span>
              <Badge className="border-blue-200 bg-blue-50 text-blue-800">AKTIF</Badge>
            </div>
            <div className="mt-1 text-xs text-slate-600">
              Dipakai otomatis oleh <strong>End-User Chat Portal</strong> &amp; request tanpa override aplikasi.
            </div>
          </div>

          <div className="rounded-lg border border-blue-200/80 bg-white p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Pemakaian per Aplikasi
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              <span className="inline-flex items-center gap-1 rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 text-xs font-medium text-blue-900">
                chat-portal → <strong className="capitalize">{defaultProfileName}</strong>
              </span>
              {apps.map((a) => (
                <span
                  key={a.id}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs font-medium text-slate-800"
                >
                  {a.slug} → <strong className="capitalize">{a.profile_name || defaultProfileName}</strong>
                </span>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-blue-200/80 bg-white p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              Engine &amp; Scanner Aktif Saat Ini
            </div>
            <div className="mt-1 text-base font-bold text-slate-900 tabular-nums">
              {3 + activeProfileEnabledCount} Aktif{" "}
              <span className="text-xs font-medium text-slate-500">
                (3 Core DLP + {activeProfileEnabledCount}/{activeProfileScanners.length || 3} AI Scanner{" "}
                <span className="capitalize">{defaultProfileName}</span> + {activeCustomRulesCount} Custom Rules)
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-600">
              Semua request masuk &amp; keluar melewati pemeriksaan ini sebelum dan sesudah LLM.
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 1. Security Profiles */}
      <Card>
        <CardHeader>
          <CardTitle>1. Security Profiles — Status Pemakaian &amp; Stream Buffer</CardTitle>
          <CardDescription>
            Menunjukkan profil mana yang <strong>sedang AKTIF dipakai</strong> vs <strong>tidak dipakai</strong>. Klik{" "}
            <strong>Jadikan Default Tenant</strong> untuk mengganti profil utama, atau ubah switch <strong>Strict Fail-Closed Buffer</strong>.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4 md:grid-cols-3">
          {orderedProfiles.map((p) => {
            const pKey = p.name.toLowerCase();
            const meta = PROFILE_META[pKey] || {
              label: p.name,
              summary: "Custom security profile.",
              order: 99,
            };
            const isDefaultTenant = pKey === defaultProfileName;
            const boundApps = apps.filter(
              (a) => (a.profile_name || defaultProfileName).toLowerCase() === pKey
            );
            const isInUse = isDefaultTenant || boundApps.length > 0;
            const pScanners = catalog.scanners.filter((s) => s.profile_name.toLowerCase() === pKey);
            const pEnabledCount = pScanners.filter((s) => drafts[s.id]?.enabled ?? s.enabled).length;

            return (
              <div
                key={p.id}
                className={`flex flex-col justify-between rounded-lg border p-4 transition-colors ${
                  isInUse
                    ? "border-blue-300 bg-blue-50/25 shadow-sm"
                    : "border-slate-200 bg-slate-50/60"
                }`}
              >
                <div className="space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-base font-bold text-slate-900">{meta.label}</div>
                    {isDefaultTenant ? (
                      <Badge className="border-blue-600 bg-blue-600 text-white">AKTIF · DEFAULT TENANT</Badge>
                    ) : boundApps.length > 0 ? (
                      <Badge className="border-blue-200 bg-blue-50 text-blue-800">
                        AKTIF · {boundApps.length} APLIKASI
                      </Badge>
                    ) : (
                      <Badge variant="secondary" className="border-slate-200 bg-slate-100 text-slate-500">
                        TIDAK DIPAKAI
                      </Badge>
                    )}
                  </div>

                  <p className="text-xs leading-relaxed text-slate-600">{meta.summary}</p>

                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    <span className="rounded bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700 ring-1 ring-slate-200">
                      {pEnabledCount}/{pScanners.length} Scanner ON
                    </span>
                    <span className="rounded bg-white px-2 py-0.5 text-[11px] font-semibold text-blue-800 ring-1 ring-blue-200">
                      3 Core DLP ON
                    </span>
                  </div>

                  <div className="text-[11px] text-slate-600">
                    <span className="font-semibold text-slate-700">Dipakai oleh:</span>{" "}
                    {isDefaultTenant || boundApps.length > 0 ? (
                      <span>
                        {[
                          ...(isDefaultTenant ? ["End-User Chat Portal"] : []),
                          ...boundApps.map((a) => a.slug),
                        ].join(", ")}
                      </span>
                    ) : (
                      <span className="italic text-slate-500">Belum ada aplikasi yang memakai profil ini</span>
                    )}
                  </div>
                </div>

                <div className="mt-4 space-y-2.5 border-t pt-3">
                  <div className="flex items-center justify-between gap-2 rounded-md bg-white px-2.5 py-2 ring-1 ring-slate-200">
                    <div>
                      <div className="text-xs font-semibold text-slate-800">Strict Fail-Closed Buffer</div>
                      <div className="text-[11px] text-slate-500">
                        {p.strict_buffer ? "AKTIF: Tahan & blokir jika melanggar" : "NONAKTIF: Monitor pass-through"}
                      </div>
                    </div>
                    <Switch
                      checked={p.strict_buffer}
                      disabled={busyId === p.id}
                      onCheckedChange={(checked) => void toggleProfileStrict(p.id, p.name, checked)}
                    />
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    {isDefaultTenant ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-blue-700">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Sedang Aktif (Default Tenant)
                      </span>
                    ) : (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={!tenantSettings || busyId === `default-${pKey}`}
                        onClick={() =>
                          void setAsDefaultProfile(pKey as "standard" | "restricted" | "monitor")
                        }
                      >
                        Jadikan Default Tenant
                      </Button>
                    )}

                    <Button
                      size="sm"
                      variant={selectedProfileTab === pKey ? "default" : "ghost"}
                      onClick={() => setSelectedProfileTab(pKey)}
                    >
                      Lihat Scanner
                    </Button>
                  </div>
                </div>
              </div>
            );
          })}
        </CardContent>
      </Card>

      {/* 2. Core Always-On Guardrail & File DLP Engines */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Lock className="h-4 w-4 text-blue-600" />
            2. Core Guardrail &amp; File DLP Engines (Selalu Aktif di Semua Profil)
          </CardTitle>
          <CardDescription>
            Proteksi inti di layer Gateway &amp; Guardrails Service yang selalu menyala untuk mencegah kebocoran file confidential dan payload tersandi.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-3">
          {CORE_DLP_ENGINES.map((eng) => (
            <div key={eng.id} className="rounded-lg border border-blue-200/70 bg-blue-50/20 p-3.5">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <FileSearch className="h-4 w-4 shrink-0 text-blue-600" />
                  <span>{eng.title}</span>
                </div>
                <Badge className="shrink-0 border-blue-200 bg-blue-50 text-blue-800">SELALU AKTIF</Badge>
              </div>
              <div className="mt-1.5 text-[11px] font-medium text-blue-800">{eng.scope}</div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600">{eng.description}</p>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* 3. Configurable AI Scanners per Profile */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle>3. Configurable AI Scanners (Aktif / Nonaktif per Profil)</CardTitle>
              <CardDescription>
                Switch <strong>AKTIF / NONAKTIF</strong> langsung menyimpan perubahan ke Gateway. Gunakan tombol <strong>Save</strong> bila mengubah threshold, mode fail-closed, atau timeout.
              </CardDescription>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {[...orderedProfiles.map((p) => p.name.toLowerCase()), "all"].map((tab) => {
                const isDefault = tab === defaultProfileName;
                const countInTab =
                  tab === "all"
                    ? catalog.scanners.filter((s) => drafts[s.id]?.enabled ?? s.enabled).length
                    : catalog.scanners.filter(
                        (s) => s.profile_name.toLowerCase() === tab && (drafts[s.id]?.enabled ?? s.enabled)
                      ).length;
                const totalInTab =
                  tab === "all"
                    ? catalog.scanners.length
                    : catalog.scanners.filter((s) => s.profile_name.toLowerCase() === tab).length;
                return (
                  <Button
                    key={tab}
                    size="sm"
                    variant={selectedProfileTab === tab ? "default" : "outline"}
                    onClick={() => setSelectedProfileTab(tab)}
                    className="gap-1.5 capitalize"
                  >
                    <span>{tab === "all" ? "Semua Profil" : tab}</span>
                    {isDefault && <span className="text-[10px] opacity-85">(Aktif)</span>}
                    <span
                      className={`rounded px-1.5 py-0.2 text-[10px] font-semibold ${
                        selectedProfileTab === tab
                          ? "bg-white/20 text-white"
                          : "bg-slate-100 text-slate-700"
                      }`}
                    >
                      {countInTab}/{totalInTab}
                    </span>
                  </Button>
                );
              })}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Profile</TableHead>
                <TableHead>Scanner &amp; Cakupan Proteksi</TableHead>
                <TableHead>Status Aktif</TableHead>
                <TableHead>Threshold</TableHead>
                <TableHead>Mandatory Fail-Closed</TableHead>
                <TableHead>Timeout (ms)</TableHead>
                <TableHead>Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visibleScanners.map((s) => {
                const d = drafts[s.id] ?? {
                  threshold: s.threshold,
                  required: s.required,
                  timeout_ms: s.timeout_ms,
                  enabled: s.enabled,
                };
                const sMeta = SCANNER_META[s.scanner_id] || {
                  title: s.scanner_id,
                  subtitle: "Configurable guardrail scanner.",
                  defaultAction: "BLOCK" as const,
                };
                const isDirty =
                  d.threshold !== s.threshold ||
                  d.required !== s.required ||
                  d.timeout_ms !== s.timeout_ms ||
                  d.enabled !== s.enabled;
                const isProfileActive = s.profile_name.toLowerCase() === defaultProfileName;

                return (
                  <TableRow
                    key={s.id}
                    className={!d.enabled ? "bg-slate-50/75 text-muted-foreground" : undefined}
                  >
                    <TableCell className="whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <span className="font-semibold capitalize text-slate-900">{s.profile_name}</span>
                        {isProfileActive && (
                          <Badge className="border-blue-200 bg-blue-50 text-[10px] text-blue-800">
                            DEFAULT
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="min-w-[260px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-slate-900">{sMeta.title}</span>
                        <Badge variant={sMeta.defaultAction === "BLOCK" ? "destructive" : "warning"}>
                          {sMeta.defaultAction}
                        </Badge>
                        <code className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600">
                          {s.scanner_id} ({s.version})
                        </code>
                      </div>
                      <div className="mt-0.5 text-xs text-slate-500">{sMeta.subtitle}</div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div className="flex items-center gap-2.5">
                        <Switch
                          checked={d.enabled}
                          disabled={busyId === s.id}
                          onCheckedChange={(checked) => {
                            const updated = { ...d, enabled: checked };
                            setDrafts((prev) => ({ ...prev, [s.id]: updated }));
                            void saveScanner(s.id, updated);
                          }}
                        />
                        <Badge
                          className={
                            d.enabled
                              ? "border-blue-600 bg-blue-600 text-white"
                              : "border-slate-200 bg-slate-100 text-slate-500"
                          }
                        >
                          {d.enabled ? "AKTIF" : "NONAKTIF"}
                        </Badge>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Input
                        type="number"
                        step="0.05"
                        min="0"
                        max="1"
                        className="h-8 w-20 tabular-nums"
                        value={d.threshold}
                        onChange={(e) =>
                          setDrafts((prev) => ({
                            ...prev,
                            [s.id]: { ...d, threshold: Number(e.target.value) },
                          }))
                        }
                      />
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div className="flex items-center gap-2 text-xs">
                        <Checkbox
                          checked={d.required}
                          onCheckedChange={(checked) =>
                            setDrafts((prev) => ({ ...prev, [s.id]: { ...d, required: checked } }))
                          }
                        />
                        <span>{d.required ? "Wajib (Fail-Closed)" : "Opsional"}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Input
                        type="number"
                        className="h-8 w-24 tabular-nums"
                        value={d.timeout_ms}
                        onChange={(e) =>
                          setDrafts((prev) => ({
                            ...prev,
                            [s.id]: { ...d, timeout_ms: Number(e.target.value) },
                          }))
                        }
                      />
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Button
                        size="sm"
                        variant={isDirty ? "default" : "outline"}
                        disabled={busyId === s.id}
                        onClick={() => void saveScanner(s.id)}
                      >
                        <Save className="h-3.5 w-3.5" />
                        {isDirty ? "Simpan Perubahan" : "Save"}
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* 4. Custom Guardrail Rules */}
      <Card>
        <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-blue-600" />
              4. Custom Guardrail Rules (Tim Security · Keyword / Regex Block &amp; Mask)
            </CardTitle>
            <CardDescription>
              Aturan khusus perusahaan yang langsung aktif pada Prompt, Output LLM, dan <strong>isi lampiran dokumen (PDF/DOCX/XLSX/OCR/ZIP)</strong>. Pilih template cepat, edit kapan saja, atau import via JSON.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Dialog open={importOpen} onOpenChange={setImportOpen}>
              <DialogTrigger asChild>
                <Button size="sm" variant="outline">
                  <FileCode2 className="h-4 w-4" />
                  Template JSON / Import
                </Button>
              </DialogTrigger>
              <DialogContent className="max-w-2xl">
                <DialogHeader>
                  <DialogTitle>Template JSON &amp; Bulk Import Custom Guardrail</DialogTitle>
                  <DialogDescription>
                    Salin format JSON di bawah untuk dokumentasi/GitOps Tim Security atau tempel array JSON rule untuk di-import langsung ke database.
                  </DialogDescription>
                </DialogHeader>
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-xs text-slate-600">
                    <span>
                      Field wajib: <code>name</code>, <code>pattern</code> · Opsional: <code>profile_name</code> (<code>standard</code>|<code>restricted</code>|<code>monitor</code>|<code>all</code>), <code>direction</code> (<code>input</code>|<code>output</code>|<code>both</code>), <code>match_type</code> (<code>keyword</code>|<code>regex</code>), <code>action</code> (<code>BLOCK</code>|<code>MASK</code>), <code>severity</code>.
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        void navigator.clipboard.writeText(importJson);
                        setCopiedJsonTemplate(true);
                        window.setTimeout(() => setCopiedJsonTemplate(false), 1500);
                      }}
                    >
                      {copiedJsonTemplate ? <Check className="h-3.5 w-3.5 text-blue-600" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedJsonTemplate ? "Tersalin" : "Copy JSON"}
                    </Button>
                  </div>
                  <Textarea
                    rows={13}
                    className="font-mono text-xs"
                    value={importJson}
                    onChange={(e) => setImportJson(e.target.value)}
                  />
                </div>
                <DialogFooter>
                  <Button variant="outline" onClick={() => setImportJson(CUSTOM_RULE_JSON_TEMPLATE)}>
                    Reset ke Contoh Template
                  </Button>
                  <Button
                    disabled={importing}
                    onClick={async () => {
                      onError("");
                      setSavedNotice(null);
                      setImporting(true);
                      try {
                        const parsed = JSON.parse(importJson);
                        const list = Array.isArray(parsed) ? parsed : [parsed];
                        let createdCount = 0;
                        for (const item of list) {
                          if (!item || typeof item !== "object") continue;
                          await api.createCustomRule({
                            profile_name: String(item.profile_name || defaultProfileName),
                            name: String(item.name || "").trim(),
                            direction: (item.direction || "both") as "input" | "output" | "both",
                            match_type: (item.match_type || "keyword") as "keyword" | "regex",
                            pattern: String(item.pattern || ""),
                            category: String(item.category || "CUSTOM_POLICY").trim() || "CUSTOM_POLICY",
                            action: (String(item.action || "BLOCK").toUpperCase() === "MASK" ? "MASK" : "BLOCK") as
                              | "BLOCK"
                              | "MASK",
                            severity: (item.severity || "high") as "low" | "medium" | "high" | "critical",
                            enabled: item.enabled !== false,
                          });
                          createdCount++;
                        }
                        setImportOpen(false);
                        await onSaved();
                        setSavedNotice(`${createdCount} custom guardrail rule berhasil di-import & langsung aktif.`);
                      } catch (err) {
                        onError(err instanceof Error ? err.message : "Format JSON atau rule tidak valid");
                      } finally {
                        setImporting(false);
                      }
                    }}
                  >
                    <Upload className="h-4 w-4" />
                    {importing ? "Importing..." : "Import Rules"}
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>

            <Button size="sm" onClick={() => openNewRuleDialog()}>
              <Plus className="h-4 w-4" />
              Add Custom Rule
            </Button>
          </div>

          <Dialog open={ruleOpen} onOpenChange={setRuleOpen}>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>
                  {editingRuleId ? "Edit Custom Guardrail Rule" : "Create Custom Guardrail Rule"}
                </DialogTitle>
                <DialogDescription>
                  Pilih template Tim Security atau isi pola keyword/regex sendiri dengan aksi <code>BLOCK</code> (HTTP 422) atau <code>MASK</code> (<code>[CATEGORY_01]</code>).
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3">
                <div className="rounded-lg border border-blue-200/80 bg-blue-50/40 p-2.5">
                  <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-blue-950">
                    <Sparkles className="h-3.5 w-3.5 text-blue-600" />
                    Template Cepat Tim Security (Klik untuk mengisi form):
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {SECURITY_RULE_TEMPLATES.map((tpl) => (
                      <button
                        key={tpl.id}
                        type="button"
                        onClick={() => {
                          setRName(tpl.name);
                          setRDirection(tpl.direction);
                          setRMatchType(tpl.match_type);
                          setRPattern(tpl.pattern);
                          setRCategory(tpl.category);
                          setRAction(tpl.action);
                          setRSeverity(tpl.severity);
                          setRSampleText(tpl.sampleText);
                        }}
                        className={`rounded-md border px-2 py-1 text-[11px] font-medium transition-colors ${
                          rPattern === tpl.pattern
                            ? "border-blue-600 bg-blue-600 text-white"
                            : "border-blue-200 bg-white text-slate-700 hover:border-blue-400 hover:bg-blue-50"
                        }`}
                      >
                        {tpl.label}
                      </button>
                    ))}
                  </div>
                </div>

                <Input
                  placeholder="Rule name (e.g. Block Project Garuda)"
                  value={rName}
                  onChange={(e) => setRName(e.target.value)}
                />
                <div className="grid grid-cols-2 gap-2">
                  <div className="space-y-1">
                    <Label>Profile</Label>
                    <Select value={rProfile} onChange={(e) => setRProfile(e.target.value)}>
                      <option value="standard">standard</option>
                      <option value="restricted">restricted</option>
                      <option value="monitor">monitor</option>
                      <option value="all">all</option>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label>Direction</Label>
                    <Select value={rDirection} onChange={(e) => setRDirection(e.target.value as "input" | "output" | "both")}>
                      <option value="both">both (input &amp; output)</option>
                      <option value="input">input only</option>
                      <option value="output">output only</option>
                    </Select>
                  </div>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  <div className="space-y-1">
                    <Label>Match</Label>
                    <Select value={rMatchType} onChange={(e) => setRMatchType(e.target.value as "keyword" | "regex")}>
                      <option value="keyword">keyword</option>
                      <option value="regex">regex</option>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label>Action</Label>
                    <Select value={rAction} onChange={(e) => setRAction(e.target.value as "BLOCK" | "MASK")}>
                      <option value="BLOCK">BLOCK (422)</option>
                      <option value="MASK">MASK ([CAT_01])</option>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label>Severity</Label>
                    <Select value={rSeverity} onChange={(e) => setRSeverity(e.target.value as "low" | "medium" | "high" | "critical")}>
                      <option value="high">high</option>
                      <option value="critical">critical</option>
                      <option value="medium">medium</option>
                      <option value="low">low</option>
                    </Select>
                  </div>
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label>Pattern</Label>
                    <Input
                      className="font-mono text-xs"
                      placeholder="e.g. Project Garuda or \bCIF-\d{8,12}\b"
                      value={rPattern}
                      onChange={(e) => setRPattern(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label>Category Badge (SIEM &amp; Mask Label)</Label>
                    <Input
                      className="font-mono text-xs"
                      placeholder="e.g. CONFIDENTIAL_PROJECT"
                      value={rCategory}
                      onChange={(e) => setRCategory(e.target.value)}
                    />
                  </div>
                </div>

                {/* Live Regex / Keyword Tester */}
                <div className="space-y-2 rounded-lg border bg-slate-50 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                      <FlaskConical className="h-3.5 w-3.5 text-blue-600" />
                      Uji Pola Secara Live (Preview Sebelum Disimpan)
                    </span>
                    {!rulePreview.valid ? (
                      <Badge variant="destructive">Regex Error: {rulePreview.error}</Badge>
                    ) : rulePreview.matchCount > 0 ? (
                      <Badge variant={rAction === "BLOCK" ? "destructive" : "warning"}>
                        COCOK {rulePreview.matchCount}x → AKAN DI-{rAction}
                      </Badge>
                    ) : (
                      <Badge variant="secondary">TIDAK COCOK → ALLOW</Badge>
                    )}
                  </div>
                  <Input
                    className="h-8 bg-white text-xs"
                    placeholder="Ketik contoh kalimat untuk menguji pattern..."
                    value={rSampleText}
                    onChange={(e) => setRSampleText(e.target.value)}
                  />
                  {rulePreview.valid && rSampleText && (
                    <div className="rounded border bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-700">
                      Hasil: {rulePreview.previewText}
                    </div>
                  )}
                </div>

                <Button
                  disabled={!rulePreview.valid || !rName.trim() || !rPattern.trim()}
                  onClick={async () => {
                    onError("");
                    setSavedNotice(null);
                    try {
                      const payload = {
                        profile_name: rProfile,
                        name: rName.trim(),
                        direction: rDirection,
                        match_type: rMatchType,
                        pattern: rPattern,
                        category: rCategory.trim() || "CUSTOM_POLICY",
                        action: rAction,
                        severity: rSeverity,
                        enabled: editingRuleId ? editingRuleEnabled : true,
                      };
                      if (editingRuleId) {
                        await api.updateCustomRule(editingRuleId, payload);
                        setSavedNotice(`Custom guardrail rule "${payload.name}" diperbarui & aktif.`);
                      } else {
                        await api.createCustomRule(payload);
                        setSavedNotice(`Custom guardrail rule "${payload.name}" ditambahkan & langsung aktif.`);
                      }
                      setEditingRuleId(null);
                      setRName("");
                      setRPattern("");
                      setRuleOpen(false);
                      await onSaved();
                    } catch (err) {
                      onError(err instanceof Error ? err.message : "Failed saving custom rule");
                    }
                  }}
                >
                  {editingRuleId ? "Update Rule" : "Save Rule"}
                </Button>
              </div>
            </DialogContent>
          </Dialog>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800">
                Quick-Add Template Tim Security (Klik salah satu untuk membuat rule baru dari template):
              </span>
              <span className="text-[11px] text-slate-500">
                Semua rule aktif otomatis memeriksa teks chat, respons LLM, dan isi lampiran file.
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {SECURITY_RULE_TEMPLATES.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => openNewRuleDialog(tpl)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition-colors hover:border-blue-400 hover:bg-blue-50 hover:text-blue-900"
                >
                  <Plus className="h-3 w-3 text-blue-600" />
                  <span>{tpl.label}</span>
                  <Badge variant={tpl.action === "BLOCK" ? "destructive" : "warning"} className="px-1 py-0 text-[10px]">
                    {tpl.action}
                  </Badge>
                </button>
              ))}
            </div>
          </div>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Rule</TableHead>
                <TableHead>Profile / Dir</TableHead>
                <TableHead>Match Pattern</TableHead>
                <TableHead>Action / Category</TableHead>
                <TableHead>Status Aktif</TableHead>
                <TableHead>Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {customRules.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-xs text-muted-foreground">
                    Belum ada custom rule. Klik Add Custom Rule untuk memblokir/masking kata atau regex khusus.
                  </TableCell>
                </TableRow>
              ) : (
                customRules.map((cr) => (
                  <TableRow
                    key={cr.id}
                    className={!cr.enabled ? "bg-slate-50/75 text-muted-foreground" : undefined}
                  >
                    <TableCell className="text-xs font-semibold text-slate-900">{cr.name}</TableCell>
                    <TableCell className="whitespace-nowrap text-xs">
                      <Badge variant="outline">{cr.profile_name}</Badge>{" "}
                      <Badge variant="secondary">{cr.direction}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      <span className="text-muted-foreground">[{cr.match_type}]</span> {cr.pattern}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Badge variant={cr.action === "BLOCK" ? "destructive" : "warning"}>{cr.action}</Badge>{" "}
                      <code className="text-[11px]">{cr.category}</code>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={cr.enabled}
                          onCheckedChange={async (checked) => {
                            onError("");
                            try {
                              await api.updateCustomRule(cr.id, {
                                profile_name: cr.profile_name,
                                name: cr.name,
                                direction: cr.direction,
                                match_type: cr.match_type,
                                pattern: cr.pattern,
                                category: cr.category,
                                action: cr.action,
                                severity: cr.severity,
                                enabled: checked,
                              });
                              await onSaved();
                              setSavedNotice(
                                `Rule "${cr.name}" diubah menjadi ${checked ? "AKTIF" : "NONAKTIF"}.`
                              );
                            } catch (err) {
                              onError(err instanceof Error ? err.message : "Failed toggling rule");
                            }
                          }}
                        />
                        <Badge
                          className={
                            cr.enabled
                              ? "border-blue-600 bg-blue-600 text-white"
                              : "border-slate-200 bg-slate-100 text-slate-500"
                          }
                        >
                          {cr.enabled ? "AKTIF" : "NONAKTIF"}
                        </Badge>
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => openEditRuleDialog(cr)}
                          title="Edit custom rule"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          onClick={async () => {
                            onError("");
                            try {
                              await api.deleteCustomRule(cr.id);
                              await onSaved();
                            } catch (err) {
                              onError(err instanceof Error ? err.message : "Failed deleting rule");
                            }
                          }}
                          title="Delete custom rule"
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
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 4. Models, Providers & App Routes Dynamic Management                       */
/* -------------------------------------------------------------------------- */

export function ModelsProvidersRoutesView({
  models,
  providers,
  routes,
  apps,
  onSaved,
  onError,
}: {
  models: ModelRouteItem[];
  providers: ProviderItem[];
  routes: AppRouteItem[];
  apps: ApplicationItem[];
  onSaved: () => Promise<void>;
  onError: (msg: string) => void;
}) {
  const [modelDialogOpen, setModelDialogOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<ProviderItem | null>(null);
  const [discoverProvider, setDiscoverProvider] = useState<ProviderItem | null>(null);
  const [testingProviderId, setTestingProviderId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ProviderTestResult>>({});
  const [breakersBySlug, setBreakersBySlug] = useState<Record<string, CircuitBreakerItem>>({});
  const [cbLoading, setCbLoading] = useState(false);
  const [routeDialogOpen, setRouteDialogOpen] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  // New model form
  const [mProviderId, setMProviderId] = useState("");
  const [mAlias, setMAlias] = useState("");
  const [mUpstream, setMUpstream] = useState("");
  const [mResidency, setMResidency] = useState("id-local");
  const [mFallbackAlias, setMFallbackAlias] = useState("");

  // New route form
  const [rAppId, setRAppId] = useState("");
  const [rModelId, setRModelId] = useState("");
  const [rPolicy, setRPolicy] = useState("allow");
  const [rPriority, setRPriority] = useState(100);

  // Inline drafts
  const [modelDrafts, setModelDrafts] = useState<
    Record<
      string,
      {
        upstream_model: string;
        residency: string;
        status: string;
        fallback_model_alias: string;
        input_cost_per_1m: number;
        output_cost_per_1m: number;
      }
    >
  >({});
  const [routeDrafts, setRouteDrafts] = useState<Record<string, { route_policy: string; priority: number; status: string }>>({});

  async function refreshCircuitBreakers() {
    setCbLoading(true);
    try {
      const res = await api.listCircuitBreakers();
      const map: Record<string, CircuitBreakerItem> = {};
      for (const item of res.items || []) {
        map[item.provider_slug] = item;
      }
      setBreakersBySlug(map);
    } catch {
      // Gateway might be unreachable temporarily; ignore silent poll failure
    } finally {
      setCbLoading(false);
    }
  }

  useEffect(() => {
    void refreshCircuitBreakers();
  }, [providers.length]);

  useEffect(() => {
    if (!mProviderId && providers[0]) setMProviderId(providers[0].id);
    if (!rAppId && apps[0]) setRAppId(apps[0].id);
    if (!rModelId && models[0]) setRModelId(models[0].model_id);

    const md: Record<
      string,
      {
        upstream_model: string;
        residency: string;
        status: string;
        fallback_model_alias: string;
        input_cost_per_1m: number;
        output_cost_per_1m: number;
      }
    > = {};
    for (const m of models) {
      md[m.model_id] = {
        upstream_model: m.upstream_model,
        residency: m.residency,
        status: m.model_status,
        fallback_model_alias: m.fallback_model_alias || "",
        input_cost_per_1m: m.input_cost_per_1m || 0,
        output_cost_per_1m: m.output_cost_per_1m || 0,
      };
    }
    setModelDrafts(md);

    const rd: Record<string, { route_policy: string; priority: number; status: string }> = {};
    for (const r of routes) rd[r.id] = { route_policy: r.route_policy, priority: r.priority, status: r.status };
    setRouteDrafts(rd);
  }, [models, providers, routes, apps, mProviderId, rAppId, rModelId]);

  async function handleTestProvider(providerId: string) {
    setTestingProviderId(providerId);
    onError("");
    try {
      const res = await api.testProvider(providerId);
      setTestResults((prev) => ({ ...prev, [providerId]: res }));
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed testing provider");
    } finally {
      setTestingProviderId(null);
    }
  }

  async function runAction(fn: () => Promise<unknown>, okText: string) {
    onError("");
    setSavedMsg(null);
    try {
      await fn();
      await onSaved();
      setSavedMsg(okText);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Operation failed");
    }
  }

  const activeModelsCount = models.filter((m) => (modelDrafts[m.model_id]?.status ?? m.model_status) === "active").length;
  const disabledModelsCount = models.length - activeModelsCount;
  const dirtyModelIds = models
    .filter((m) => {
      const d = modelDrafts[m.model_id];
      if (!d) return false;
      return (
        d.upstream_model !== m.upstream_model ||
        d.residency !== m.residency ||
        d.status !== m.model_status ||
        (d.fallback_model_alias || "") !== (m.fallback_model_alias || "") ||
        Number(d.input_cost_per_1m || 0) !== Number(m.input_cost_per_1m || 0) ||
        Number(d.output_cost_per_1m || 0) !== Number(m.output_cost_per_1m || 0)
      );
    })
    .map((m) => m.model_id);

  return (
    <div className="space-y-4">
      {savedMsg && (
        <Alert variant="success">
          <CheckCircle2 className="mb-1 mr-2 inline h-4 w-4 text-blue-600" />
          <AlertDescription className="inline">{savedMsg}</AlertDescription>
        </Alert>
      )}

      <Tabs defaultValue="models">
        <TabsList>
          <TabsTrigger value="models">
            AI Models ({activeModelsCount}/{models.length} Aktif)
          </TabsTrigger>
          <TabsTrigger value="providers">Providers ({providers.length})</TabsTrigger>
          <TabsTrigger value="routes">App Routes ({routes.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="models">
          <Card>
            <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-3">
              <div>
                <CardTitle>AI Models Registry</CardTitle>
                <CardDescription>
                  Alias model gateway ke upstream model ({activeModelsCount} Aktif · {disabledModelsCount} Nonaktif). Toggle{" "}
                  <strong>Status</strong> langsung tersimpan ke Gateway &amp; End-User Chat Portal.
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {dirtyModelIds.length > 0 && (
                  <Button
                    size="sm"
                    variant="default"
                    className="bg-blue-600 hover:bg-blue-700"
                    onClick={() =>
                      void runAction(
                        () =>
                          Promise.all(
                            dirtyModelIds.map((id) => api.updateModel(id, modelDrafts[id]))
                          ),
                        `${dirtyModelIds.length} perubahan model berhasil disimpan.`
                      )
                    }
                  >
                    <Save className="h-4 w-4" />
                    Simpan Semua ({dirtyModelIds.length})
                  </Button>
                )}
                <Dialog open={modelDialogOpen} onOpenChange={setModelDialogOpen}>
                  <DialogTrigger asChild>
                    <Button size="sm">
                      <Plus className="h-4 w-4" />
                      Add Model
                    </Button>
                  </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Register AI Model</DialogTitle>
                    <DialogDescription>Tambah alias model baru tanpa restart gateway.</DialogDescription>
                  </DialogHeader>
                  <div className="space-y-3">
                    <Select
                      value={mProviderId}
                      onChange={(e) => setMProviderId(e.target.value)}
                    >
                      {providers.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.slug} ({p.provider_type})
                        </option>
                      ))}
                    </Select>
                    <Input placeholder="model_alias (e.g. fast-chat)" value={mAlias} onChange={(e) => setMAlias(e.target.value)} />
                    <Input placeholder="upstream_model (e.g. openai/mock-gpt-4o-mini)" value={mUpstream} onChange={(e) => setMUpstream(e.target.value)} />
                    <Input placeholder="residency (e.g. id-local)" value={mResidency} onChange={(e) => setMResidency(e.target.value)} />
                    <div className="space-y-1">
                      <Label>Fallback Model (Failover otomatis saat error/CB open)</Label>
                      <Select
                        value={mFallbackAlias}
                        onChange={(e) => setMFallbackAlias(e.target.value)}
                      >
                        <option value="">None (no failover)</option>
                        {models.map((m) => (
                          <option key={m.model_id} value={m.model_alias}>
                            {m.model_alias} ({m.provider_slug})
                          </option>
                        ))}
                      </Select>
                    </div>
                    <Button
                      onClick={() =>
                        void runAction(async () => {
                          await api.createModel({
                            provider_id: mProviderId,
                            model_alias: mAlias.trim(),
                            upstream_model: mUpstream.trim(),
                            residency: mResidency.trim(),
                            fallback_model_alias: mFallbackAlias,
                          });
                          setMAlias("");
                          setMUpstream("");
                          setMFallbackAlias("");
                          setModelDialogOpen(false);
                        }, "Model alias baru ditambahkan.")
                      }
                    >
                      Create Model
                    </Button>
                  </div>
                </DialogContent>
              </Dialog>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Model Alias</TableHead>
                    <TableHead>Provider</TableHead>
                    <TableHead>Upstream Model</TableHead>
                    <TableHead>Fallback Model</TableHead>
                    <TableHead>Input $/1M</TableHead>
                    <TableHead>Output $/1M</TableHead>
                    <TableHead>Residency</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {models.map((m) => {
                    const d = modelDrafts[m.model_id] ?? {
                      upstream_model: m.upstream_model,
                      residency: m.residency,
                      status: m.model_status,
                      fallback_model_alias: m.fallback_model_alias || "",
                      input_cost_per_1m: m.input_cost_per_1m || 0,
                      output_cost_per_1m: m.output_cost_per_1m || 0,
                    };
                    const isActive = d.status === "active";
                    const isDirty = dirtyModelIds.includes(m.model_id);
                    return (
                      <TableRow
                        key={m.model_id}
                        className={!isActive ? "bg-slate-50/75 text-muted-foreground" : undefined}
                      >
                        <TableCell className="whitespace-nowrap">
                          <ModelBadge alias={m.model_alias} />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <ProviderBadge slug={m.provider_slug} />
                        </TableCell>
                        <TableCell>
                          <Input
                            className="h-8 min-w-[180px] font-sans text-xs font-medium tracking-[-0.01em]"
                            value={d.upstream_model}
                            onChange={(e) =>
                              setModelDrafts((prev) => ({
                                ...prev,
                                [m.model_id]: { ...d, upstream_model: e.target.value },
                              }))
                            }
                          />
                        </TableCell>
                        <TableCell>
                          <Select
                            className="h-8 font-sans text-xs font-medium"
                            wrapperClassName="w-40"
                            value={d.fallback_model_alias}
                            onChange={(e) =>
                              setModelDrafts((prev) => ({
                                ...prev,
                                [m.model_id]: { ...d, fallback_model_alias: e.target.value },
                              }))
                            }
                          >
                            <option value="">None</option>
                            {models
                              .filter((cand) => cand.model_alias !== m.model_alias)
                              .map((cand) => (
                                <option key={cand.model_id} value={cand.model_alias}>
                                  {cand.model_alias}
                                </option>
                              ))}
                          </Select>
                        </TableCell>
                        <TableCell>
                          <Input
                            type="number"
                            step="0.01"
                            min="0"
                            className="h-8 w-20 text-xs tabular-nums"
                            value={d.input_cost_per_1m}
                            onChange={(e) =>
                              setModelDrafts((prev) => ({
                                ...prev,
                                [m.model_id]: { ...d, input_cost_per_1m: Number(e.target.value) },
                              }))
                            }
                          />
                        </TableCell>
                        <TableCell>
                          <Input
                            type="number"
                            step="0.01"
                            min="0"
                            className="h-8 w-20 text-xs tabular-nums"
                            value={d.output_cost_per_1m}
                            onChange={(e) =>
                              setModelDrafts((prev) => ({
                                ...prev,
                                [m.model_id]: { ...d, output_cost_per_1m: Number(e.target.value) },
                              }))
                            }
                          />
                        </TableCell>
                        <TableCell>
                          <Input
                            className="h-8 w-24 text-xs"
                            value={d.residency}
                            onChange={(e) =>
                              setModelDrafts((prev) => ({
                                ...prev,
                                [m.model_id]: { ...d, residency: e.target.value },
                              }))
                            }
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <Switch
                              checked={isActive}
                              onCheckedChange={(checked) => {
                                const nextStatus = checked ? "active" : "disabled";
                                const nextDraft = { ...d, status: nextStatus };
                                setModelDrafts((prev) => ({ ...prev, [m.model_id]: nextDraft }));
                                void runAction(
                                  () => api.updateModel(m.model_id, nextDraft),
                                  checked
                                    ? `Model ${m.model_alias} diaktifkan (AKTIF) dan tersedia di Gateway & User Chat Portal.`
                                    : `Model ${m.model_alias} dinonaktifkan (DISABLED) — langsung disembunyikan dari User Chat Portal & /v1/models.`
                                );
                              }}
                            />
                            <Badge
                              className={
                                isActive
                                  ? "border-blue-600 bg-blue-600 text-white"
                                  : "border-slate-200 bg-slate-100 text-slate-500"
                              }
                            >
                              {isActive ? "AKTIF" : "DISABLED"}
                            </Badge>
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Button
                            size="sm"
                            variant={isDirty ? "default" : "outline"}
                            onClick={() =>
                              void runAction(
                                () => api.updateModel(m.model_id, d),
                                `Model ${m.model_alias} diperbarui.`
                              )
                            }
                          >
                            <Save className="h-3.5 w-3.5" />
                            {isDirty ? "Simpan" : "Save"}
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="providers">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>Universal LLM Providers</CardTitle>
                <CardDescription>
                  OpenAI, Anthropic Claude, Google Gemini, Azure OpenAI, OpenRouter, Groq, DeepSeek, Ollama, vLLM, atau custom OpenAI-compatible API — terenkripsi AES-256-GCM at rest.
                </CardDescription>
              </div>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="outline" disabled={cbLoading} onClick={() => void refreshCircuitBreakers()}>
                  <RefreshCw className={`h-3.5 w-3.5 ${cbLoading ? "animate-spin" : ""}`} />
                  Refresh CB
                </Button>
                <Button
                  size="sm"
                  onClick={() => {
                    setEditingProvider(null);
                    setWizardOpen(true);
                  }}
                >
                  <Plus className="h-4 w-4" />
                  Add Any LLM Provider
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Provider</TableHead>
                    <TableHead>Adapter</TableHead>
                    <TableHead>Base URL</TableHead>
                    <TableHead>Auth &amp; Credential</TableHead>
                    <TableHead>Circuit Breaker</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {providers.map((p) => {
                    const tr = testResults[p.id];
                    const cb = breakersBySlug[p.slug];
                    return (
                      <TableRow key={p.id}>
                        <TableCell className="whitespace-nowrap">
                          <div className="font-sans text-sm font-semibold tracking-tight text-slate-900">{p.slug}</div>
                          <div className="text-[11px] font-medium text-muted-foreground">{p.residency}</div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant="outline">{p.provider_type}</Badge>
                        </TableCell>
                        <TableCell className="max-w-xs truncate font-mono text-xs">{p.base_url}</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1">
                            <Badge variant="secondary">{p.auth_type || "bearer"}</Badge>
                            {p.auth_type === "none" ? (
                              <Badge variant="outline">No auth</Badge>
                            ) : p.has_stored_secret ? (
                              <Badge variant="success">Encrypted ••••{p.secret_last4}</Badge>
                            ) : (
                              <code className="text-[11px] text-muted-foreground">{p.secret_ref}</code>
                            )}
                          </div>
                          {tr && (
                            <div className="mt-1.5 text-[11px]">
                              <Badge variant={tr.ok ? "success" : "destructive"}>
                                {tr.ok ? `OK ${tr.http_status} (${tr.latency_ms} ms)` : `FAIL ${tr.http_status || "ERR"}`}
                              </Badge>{" "}
                              <span className="text-muted-foreground">{tr.message}</span>
                              {tr.sample_models && tr.sample_models.length > 0 && (
                                <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                                  Models: {tr.sample_models.slice(0, 5).join(", ")}
                                </div>
                              )}
                            </div>
                          )}
                        </TableCell>
                        <TableCell>
                          {cb ? (
                            <div className="space-y-1">
                              <Badge
                                variant={
                                  cb.state === "open" ? "destructive" : cb.state === "half_open" ? "warning" : "success"
                                }
                              >
                                {cb.state}
                                {cb.state === "open" && cb.retry_after_seconds > 0 ? ` (${cb.retry_after_seconds}s)` : ""}
                              </Badge>
                              <div className="text-[10px] text-muted-foreground">
                                ok {cb.total_successes} · err {cb.total_failures}
                              </div>
                            </div>
                          ) : (
                            <Badge variant="outline">closed</Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <Badge variant={p.status === "active" ? "success" : "secondary"}>{p.status}</Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1.5">
                            {cb && (cb.state !== "closed" || cb.consecutive_failures > 0) && (
                              <Button
                                size="sm"
                                variant="destructive"
                                onClick={() =>
                                  void runAction(async () => {
                                    await api.resetCircuitBreaker(p.slug);
                                    await refreshCircuitBreakers();
                                  }, `Circuit breaker ${p.slug} di-reset ke closed.`)
                                }
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                                Reset CB
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={testingProviderId === p.id}
                              onClick={() => void handleTestProvider(p.id)}
                            >
                              {testingProviderId === p.id ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <Zap className="h-3.5 w-3.5" />
                              )}
                              Test
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => setDiscoverProvider(p)}
                            >
                              <Sparkles className="h-3.5 w-3.5" />
                              Discover Models
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => {
                                setEditingProvider(p);
                                setWizardOpen(true);
                              }}
                            >
                              <Pencil className="h-3.5 w-3.5" />
                              Edit
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <ProviderWizardDialog
            open={wizardOpen}
            editing={editingProvider}
            onOpenChange={setWizardOpen}
            onSuccess={async (msg) => {
              await onSaved();
              setSavedMsg(msg);
            }}
          />
          <DiscoverModelsDialog
            provider={discoverProvider}
            onClose={() => setDiscoverProvider(null)}
            onImported={async (msg) => {
              await onSaved();
              setSavedMsg(msg);
            }}
          />
        </TabsContent>

        <TabsContent value="routes">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>Application → Model Routes</CardTitle>
                <CardDescription>Kontrol izin model mana yang dapat diakses setiap aplikasi</CardDescription>
              </div>
              <Dialog open={routeDialogOpen} onOpenChange={setRouteDialogOpen}>
                <DialogTrigger asChild>
                  <Button size="sm">
                    <Plus className="h-4 w-4" />
                    Bind Route
                  </Button>
                </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Bind Application Model Route</DialogTitle>
                  </DialogHeader>
                  <div className="space-y-3">
                    <Select value={rAppId} onChange={(e) => setRAppId(e.target.value)}>
                      {apps.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.slug} ({a.name})
                        </option>
                      ))}
                    </Select>
                    <Select value={rModelId} onChange={(e) => setRModelId(e.target.value)}>
                      {models.map((m) => (
                        <option key={m.model_id} value={m.model_id}>
                          {m.model_alias} ({m.provider_slug})
                        </option>
                      ))}
                    </Select>
                    <div className="flex gap-2">
                      <Select wrapperClassName="flex-1" value={rPolicy} onChange={(e) => setRPolicy(e.target.value)}>
                        <option value="allow">allow</option>
                        <option value="deny">deny</option>
                      </Select>
                      <Input
                        type="number"
                        className="w-28"
                        value={rPriority}
                        onChange={(e) => setRPriority(Number(e.target.value))}
                      />
                    </div>
                    <Button
                      onClick={() =>
                        void runAction(async () => {
                          await api.upsertRoute({
                            app_id: rAppId,
                            model_id: rModelId,
                            route_policy: rPolicy,
                            priority: Number(rPriority),
                            status: "active",
                          });
                          setRouteDialogOpen(false);
                        }, "Route berhasil disimpan.")
                      }
                    >
                      Save Route
                    </Button>
                  </div>
                </DialogContent>
              </Dialog>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Application</TableHead>
                    <TableHead>Model Alias</TableHead>
                    <TableHead>Policy</TableHead>
                    <TableHead>Priority</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {routes.map((r) => {
                    const d = routeDrafts[r.id] ?? {
                      route_policy: r.route_policy,
                      priority: r.priority,
                      status: r.status,
                    };
                    const routeActive = d.status === "active";
                    const routeDirty = d.route_policy !== r.route_policy || d.priority !== r.priority;
                    return (
                      <TableRow
                        key={r.id}
                        className={!routeActive ? "bg-slate-50/75 text-muted-foreground" : undefined}
                      >
                        <TableCell className="whitespace-nowrap">
                          <AppBadge slug={r.app_slug} />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <ModelBadge alias={r.model_alias} />
                        </TableCell>
                        <TableCell>
                          <Select
                            className="h-8 text-xs"
                            wrapperClassName="w-28"
                            value={d.route_policy}
                            onChange={(e) =>
                              setRouteDrafts((prev) => ({
                                ...prev,
                                [r.id]: { ...d, route_policy: e.target.value },
                              }))
                            }
                          >
                            <option value="primary">primary</option>
                            <option value="secondary">secondary</option>
                            <option value="allow">allow</option>
                            <option value="deny">deny</option>
                          </Select>
                        </TableCell>
                        <TableCell>
                          <Input
                            type="number"
                            className="h-8 w-20 text-xs tabular-nums"
                            value={d.priority}
                            onChange={(e) =>
                              setRouteDrafts((prev) => ({
                                ...prev,
                                [r.id]: { ...d, priority: Number(e.target.value) },
                              }))
                            }
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex items-center gap-2">
                            <Switch
                              checked={routeActive}
                              onCheckedChange={(checked) => {
                                const nextStatus = checked ? "active" : "disabled";
                                const nextDraft = { ...d, status: nextStatus };
                                setRouteDrafts((prev) => ({ ...prev, [r.id]: nextDraft }));
                                void runAction(
                                  () => api.updateRoute(r.id, nextDraft),
                                  `Route ${r.app_slug} -> ${r.model_alias} diubah ke ${nextStatus.toUpperCase()}.`
                                );
                              }}
                            />
                            <Badge
                              className={
                                routeActive
                                  ? "border-blue-600 bg-blue-600 text-white"
                                  : "border-slate-200 bg-slate-100 text-slate-500"
                              }
                            >
                              {routeActive ? "AKTIF" : "DISABLED"}
                            </Badge>
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Button
                            size="sm"
                            variant={routeDirty ? "default" : "outline"}
                            onClick={() =>
                              void runAction(
                                () => api.updateRoute(r.id, d),
                                `Route ${r.app_slug} -> ${r.model_alias} diperbarui.`
                              )
                            }
                          >
                            <Save className="h-3.5 w-3.5" />
                            {routeDirty ? "Simpan" : "Save"}
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/* 5. FinOps Spend, Budgets & Usage Analytics                                 */
/* -------------------------------------------------------------------------- */

export function AnalyticsView({ analytics }: { analytics: AnalyticsResponse | null }) {
  if (!analytics) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-muted-foreground">Memuat data FinOps &amp; analytics...</CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Month-to-Date Spend</CardDescription>
            <CardTitle className="text-2xl font-mono">${analytics.month_spend_usd.toFixed(4)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            All-time: ${analytics.total_spend_usd.toFixed(4)}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Total Tokens</CardDescription>
            <CardTitle className="text-2xl font-mono">{analytics.total_tokens.toLocaleString()}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Across {analytics.total_requests} request(s)
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Guardrails Masked</CardDescription>
            <CardTitle className="text-2xl font-mono">{analytics.masked_requests}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">PII &amp; policy redactions</CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Guardrails Blocked</CardDescription>
            <CardTitle className="text-2xl font-mono">{analytics.blocked_requests}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">HTTP 422 policy violations</CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Application Monthly Budgets</CardTitle>
          <CardDescription>
            Atur limit USD bulanan dan aksi <code>warn</code>/<code>block</code> pada menu Applications &amp; API Keys.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Application</TableHead>
                <TableHead>Month Spend</TableHead>
                <TableHead>Budget Limit</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Usage</TableHead>
                <TableHead>Tokens / Req</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {analytics.by_app.map((a) => {
                const pct = a.monthly_budget_usd > 0 ? Math.min(100, Math.round((a.month_spend_usd / a.monthly_budget_usd) * 100)) : 0;
                const over = a.monthly_budget_usd > 0 && a.month_spend_usd >= a.monthly_budget_usd;
                return (
                  <TableRow key={a.app_id}>
                    <TableCell className="whitespace-nowrap">
                      <AppBadge slug={a.app_slug} />
                      <div className="mt-1 text-xs text-muted-foreground">{a.app_name}</div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">${a.month_spend_usd.toFixed(4)}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {a.monthly_budget_usd > 0 ? `$${a.monthly_budget_usd.toFixed(2)}` : "Unlimited"}
                    </TableCell>
                    <TableCell>
                      <Badge variant={a.budget_action === "block" ? "warning" : "outline"}>{a.budget_action}</Badge>
                    </TableCell>
                    <TableCell className="w-40">
                      {a.monthly_budget_usd > 0 ? (
                        <div className="space-y-1">
                          <div className="h-2 w-full overflow-hidden rounded bg-zinc-200">
                            <div
                              className={`h-full ${over ? "bg-destructive" : "bg-zinc-900"}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <div className="text-[10px] text-muted-foreground">{pct}%</div>
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {a.total_tokens.toLocaleString()} / {a.requests} req
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Spend &amp; Usage by Model</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Model Alias</TableHead>
                  <TableHead>Requests</TableHead>
                  <TableHead>Tokens</TableHead>
                  <TableHead>Spend USD</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {analytics.by_model.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="text-center text-xs text-muted-foreground">
                      Belum ada trafik tercatat.
                    </TableCell>
                  </TableRow>
                ) : (
                  analytics.by_model.map((m) => (
                    <TableRow key={m.model_alias}>
                      <TableCell className="whitespace-nowrap">
                        <ModelBadge alias={m.model_alias} />
                      </TableCell>
                      <TableCell className="text-xs tabular-nums">{m.requests}</TableCell>
                      <TableCell className="font-mono text-xs tabular-nums">{m.total_tokens.toLocaleString()}</TableCell>
                      <TableCell className="font-mono text-xs tabular-nums">${m.spend_usd.toFixed(4)}</TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Daily Usage Trend (14 Days)</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>UTC Date</TableHead>
                  <TableHead>Requests</TableHead>
                  <TableHead>Tokens</TableHead>
                  <TableHead>Spend USD</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {analytics.daily.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="text-center text-xs text-muted-foreground">
                      Belum ada data harian.
                    </TableCell>
                  </TableRow>
                ) : (
                  analytics.daily.map((d) => (
                    <TableRow key={d.day}>
                      <TableCell className="font-mono text-xs">{d.day}</TableCell>
                      <TableCell className="text-xs">{d.requests}</TableCell>
                      <TableCell className="font-mono text-xs">{d.total_tokens.toLocaleString()}</TableCell>
                      <TableCell className="font-mono text-xs">${d.spend_usd.toFixed(4)}</TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
