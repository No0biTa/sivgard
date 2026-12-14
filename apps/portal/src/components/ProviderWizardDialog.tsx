import { useEffect, useState } from "react";
import { KeyRound, Loader2, Search, Sparkles } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api, type DiscoveredModel, type ProviderItem } from "@/lib/api";

interface ProviderPreset {
  label: string;
  slug: string;
  provider_type: string;
  base_url: string;
  auth_type: "bearer" | "api_key_header" | "none" | "custom_header";
  auth_header: string;
  api_version: string;
  secret_ref: string;
  residency: string;
  extra_headers: string;
  model_alias: string;
  upstream_model: string;
}

const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    label: "Alibaba AI Token Plan (SG)",
    slug: "alibaba-token-plan",
    provider_type: "openai_compatible",
    base_url: "https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "ap-southeast-1",
    extra_headers: "{}",
    model_alias: "qwen3.5-plus",
    upstream_model: "qwen3.5-plus",
  },
  {
    label: "Alibaba Coding Plan (Intl)",
    slug: "alibaba-coding-plan",
    provider_type: "openai_compatible",
    base_url: "https://coding-intl.dashscope.aliyuncs.com/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: "{}",
    model_alias: "qwen3-coder-plus",
    upstream_model: "qwen3-coder-plus",
  },
  {
    label: "Alibaba DashScope (SG)",
    slug: "alibaba-dashscope",
    provider_type: "openai_compatible",
    base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "ap-southeast-1",
    extra_headers: "{}",
    model_alias: "qwen-plus",
    upstream_model: "qwen-plus",
  },
  {
    label: "OpenAI",
    slug: "openai-prod",
    provider_type: "openai_compatible",
    base_url: "https://api.openai.com/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: "{}",
    model_alias: "gpt-4o-mini",
    upstream_model: "gpt-4o-mini",
  },
  {
    label: "Anthropic Claude",
    slug: "anthropic-claude",
    provider_type: "anthropic",
    base_url: "https://api.anthropic.com",
    auth_type: "api_key_header",
    auth_header: "x-api-key",
    api_version: "2023-06-01",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: "{}",
    model_alias: "claude-sonnet",
    upstream_model: "claude-3-5-sonnet-latest",
  },
  {
    label: "Google Gemini",
    slug: "google-gemini",
    provider_type: "gemini",
    base_url: "https://generativelanguage.googleapis.com/v1beta",
    auth_type: "api_key_header",
    auth_header: "x-goog-api-key",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: "{}",
    model_alias: "gemini-flash",
    upstream_model: "gemini-2.0-flash",
  },
  {
    label: "Azure OpenAI",
    slug: "azure-openai",
    provider_type: "azure_openai",
    base_url: "https://YOUR-RESOURCE.openai.azure.com",
    auth_type: "api_key_header",
    auth_header: "api-key",
    api_version: "2024-06-01",
    secret_ref: "encrypted://portal",
    residency: "region-managed",
    extra_headers: "{}",
    model_alias: "azure-gpt4o",
    upstream_model: "your-deployment-name",
  },
  {
    label: "OpenRouter",
    slug: "openrouter",
    provider_type: "openai_compatible",
    base_url: "https://openrouter.ai/api/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: '{"HTTP-Referer": "https://ai-gateway.local", "X-Title": "AI Gateway"}',
    model_alias: "openrouter-chat",
    upstream_model: "openai/gpt-4o-mini",
  },
  {
    label: "Groq",
    slug: "groq-fast",
    provider_type: "openai_compatible",
    base_url: "https://api.groq.com/openai/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: "{}",
    model_alias: "groq-llama",
    upstream_model: "llama-3.3-70b-versatile",
  },
  {
    label: "DeepSeek",
    slug: "deepseek-api",
    provider_type: "openai_compatible",
    base_url: "https://api.deepseek.com/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "encrypted://portal",
    residency: "global",
    extra_headers: "{}",
    model_alias: "deepseek-chat",
    upstream_model: "deepseek-chat",
  },
  {
    label: "Ollama (Local)",
    slug: "ollama-local",
    provider_type: "ollama",
    base_url: "http://host.containers.internal:11434",
    auth_type: "none",
    auth_header: "",
    api_version: "",
    secret_ref: "none://",
    residency: "local",
    extra_headers: "{}",
    model_alias: "local-llama",
    upstream_model: "llama3.1",
  },
  {
    label: "vLLM / Custom OpenAI",
    slug: "custom-vllm",
    provider_type: "openai_compatible",
    base_url: "http://host.containers.internal:8000/v1",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "none://",
    residency: "id-local",
    extra_headers: "{}",
    model_alias: "custom-model",
    upstream_model: "Qwen/Qwen2.5-7B-Instruct",
  },
  {
    label: "LiteLLM Proxy",
    slug: "litellm-proxy",
    provider_type: "litellm_proxy",
    base_url: "http://litellm:4000",
    auth_type: "bearer",
    auth_header: "",
    api_version: "",
    secret_ref: "env://LITELLM_MASTER_KEY",
    residency: "local",
    extra_headers: "{}",
    model_alias: "litellm-chat",
    upstream_model: "internal-chat",
  },
];

interface ProviderWizardDialogProps {
  open: boolean;
  editing: ProviderItem | null;
  onOpenChange: (open: boolean) => void;
  onSuccess: (msg: string) => Promise<void>;
}

export function ProviderWizardDialog({
  open,
  editing,
  onOpenChange,
  onSuccess,
}: ProviderWizardDialogProps) {
  const [slug, setSlug] = useState("");
  const [providerType, setProviderType] = useState("openai_compatible");
  const [baseUrl, setBaseUrl] = useState("https://api.openai.com/v1");
  const [authType, setAuthType] = useState<"bearer" | "api_key_header" | "none" | "custom_header">("bearer");
  const [authHeader, setAuthHeader] = useState("");
  const [apiVersion, setApiVersion] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [secretRef, setSecretRef] = useState("encrypted://portal");
  const [residency, setResidency] = useState("global");
  const [status, setStatus] = useState("active");
  const [extraHeadersText, setExtraHeadersText] = useState("{}");

  // Quick setup for new providers
  const [quickAddModel, setQuickAddModel] = useState(true);
  const [initialAlias, setInitialAlias] = useState("");
  const [initialUpstream, setInitialUpstream] = useState("");
  const [bindDefaultApp, setBindDefaultApp] = useState(true);

  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [discoveredModels, setDiscoveredModels] = useState<DiscoveredModel[]>([]);
  const [selectedDiscovered, setSelectedDiscovered] = useState<string[]>([]);
  const [discoverMsg, setDiscoverMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setFormErr(null);
    setDiscoverMsg(null);
    setDiscoveredModels([]);
    setSelectedDiscovered([]);
    setApiKey("");
    setClearSecret(false);

    if (editing) {
      setSlug(editing.slug);
      setProviderType(editing.provider_type || "openai_compatible");
      setBaseUrl(editing.base_url);
      setAuthType((editing.auth_type as "bearer" | "api_key_header" | "none" | "custom_header") || "bearer");
      setAuthHeader(editing.auth_header || "");
      setApiVersion(editing.api_version || "");
      setSecretRef(editing.secret_ref || "encrypted://portal");
      setResidency(editing.residency || "global");
      setStatus(editing.status || "active");
      setExtraHeadersText(JSON.stringify(editing.extra_headers || {}, null, 2));
      setQuickAddModel(false);
    } else {
      applyPreset(PROVIDER_PRESETS[0]);
      setQuickAddModel(true);
      setBindDefaultApp(true);
    }
  }, [open, editing]);

  function applyPreset(p: ProviderPreset) {
    setSlug(p.slug);
    setProviderType(p.provider_type);
    setBaseUrl(p.base_url);
    setAuthType(p.auth_type);
    setAuthHeader(p.auth_header);
    setApiVersion(p.api_version);
    setSecretRef(p.secret_ref);
    setResidency(p.residency);
    setExtraHeadersText(p.extra_headers);
    setInitialAlias(p.model_alias);
    setInitialUpstream(p.upstream_model);
  }

  function parseExtraHeaders(): Record<string, string> {
    const raw = JSON.parse(extraHeadersText.trim() || "{}");
    const parsedHeaders: Record<string, string> = {};
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      for (const [k, v] of Object.entries(raw)) {
        parsedHeaders[k] = String(v);
      }
      return parsedHeaders;
    }
    throw new Error("Extra headers harus berupa JSON object");
  }

  async function handleDiscoverInWizard() {
    setFormErr(null);
    setDiscoverMsg(null);
    let parsedHeaders: Record<string, string> = {};
    try {
      parsedHeaders = parseExtraHeaders();
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Invalid Extra Headers JSON");
      return;
    }
    setDiscovering(true);
    try {
      const res = await api.discoverModels({
        ...(editing ? { provider_id: editing.id } : {}),
        provider_type: providerType,
        base_url: baseUrl.trim(),
        auth_type: authType,
        auth_header: authHeader.trim(),
        api_version: apiVersion.trim(),
        ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
        secret_ref: secretRef.trim(),
        extra_headers: parsedHeaders,
      });
      if (!res.ok) {
        setFormErr(`Auto-discover gagal: ${res.message}`);
        return;
      }
      setDiscoveredModels(res.models || []);
      setSelectedDiscovered((res.models || []).slice(0, 10).map((m) => m.id));
      if (res.models && res.models.length > 0 && !editing) {
        setInitialAlias(res.models[0].id);
        setInitialUpstream(res.models[0].id);
      }
      setDiscoverMsg(`Ditemukan ${res.models?.length || 0} model (${res.latency_ms} ms) dari ${res.target_url}`);
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Gagal auto-discover models");
    } finally {
      setDiscovering(false);
    }
  }

  async function handleSubmit() {
    setFormErr(null);
    let parsedHeaders: Record<string, string> = {};
    try {
      parsedHeaders = parseExtraHeaders();
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Invalid Extra Headers JSON");
      return;
    }

    setBusy(true);
    try {
      if (editing) {
        await api.updateProvider(editing.id, {
          provider_type: providerType,
          base_url: baseUrl.trim(),
          secret_ref: secretRef.trim() || "encrypted://portal",
          ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
          clear_secret: clearSecret,
          auth_type: authType,
          auth_header: authHeader.trim(),
          api_version: apiVersion.trim(),
          extra_headers: parsedHeaders,
          residency: residency.trim() || "global",
          status,
        });
        if (selectedDiscovered.length > 0) {
          await api.importProviderModels(editing.id, {
            bind_default_app: bindDefaultApp,
            models: selectedDiscovered.map((id) => ({
              model_alias: id,
              upstream_model: id,
              residency: residency.trim() || "global",
            })),
          });
        }
        await onSuccess(`Provider ${editing.slug} diperbarui & siap di-routing.`);
      } else {
        const useBulkDiscovered = selectedDiscovered.length > 0;
        const created = await api.createProvider({
          slug: slug.trim(),
          provider_type: providerType,
          base_url: baseUrl.trim(),
          secret_ref: secretRef.trim(),
          ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
          auth_type: authType,
          auth_header: authHeader.trim(),
          api_version: apiVersion.trim(),
          extra_headers: parsedHeaders,
          residency: residency.trim() || "global",
          ...(!useBulkDiscovered && quickAddModel && initialAlias.trim() && initialUpstream.trim()
            ? {
                initial_model_alias: initialAlias.trim(),
                initial_upstream_model: initialUpstream.trim(),
                bind_default_app: bindDefaultApp,
              }
            : {}),
        });
        let countNote = "";
        if (useBulkDiscovered) {
          const imp = await api.importProviderModels(created.id, {
            bind_default_app: bindDefaultApp,
            models: selectedDiscovered.map((id) => ({
              model_alias: id,
              upstream_model: id,
              residency: residency.trim() || "global",
            })),
          });
          countNote = ` + ${imp.imported} model di-import`;
        } else if (quickAddModel && initialAlias.trim()) {
          countNote = ` beserta model ${initialAlias.trim()}`;
        }
        await onSuccess(`Provider ${slug.trim()} ditambahkan${countNote}.`);
      }
      onOpenChange(false);
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Gagal menyimpan provider");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-primary" />
            {editing ? `Edit Provider: ${editing.slug}` : "Add Universal LLM Provider"}
          </DialogTitle>
          <DialogDescription>
            Tambahkan OpenAI, Anthropic Claude, Google Gemini, Azure OpenAI, OpenRouter, Groq, DeepSeek, Ollama, vLLM, atau custom OpenAI-compatible server apa pun tanpa restart container.
          </DialogDescription>
        </DialogHeader>

        {!editing && (
          <div className="space-y-1.5">
            <div className="text-xs font-medium text-muted-foreground">1-Click Provider Templates</div>
            <div className="flex flex-wrap gap-1.5">
              {PROVIDER_PRESETS.map((preset) => (
                <Button
                  key={preset.label}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => applyPreset(preset)}
                >
                  {preset.label}
                </Button>
              ))}
            </div>
          </div>
        )}

        {formErr && (
          <Alert variant="destructive">
            <AlertDescription>{formErr}</AlertDescription>
          </Alert>
        )}

        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <label className="text-xs font-medium text-muted-foreground">Provider Slug</label>
            <Input
              value={slug}
              disabled={Boolean(editing)}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="e.g. anthropic-prod (lowercase & hyphens)"
            />
          </div>
          <div className="space-y-1.5">
            <Label>Protocol Adapter</Label>
            <Select value={providerType} onChange={(e) => setProviderType(e.target.value)}>
              <option value="openai_compatible">openai_compatible (OpenAI, OpenRouter, Groq, DeepSeek, vLLM, Together)</option>
              <option value="anthropic">anthropic (Claude /v1/messages)</option>
              <option value="gemini">gemini (Google Gemini :generateContent)</option>
              <option value="azure_openai">azure_openai (Azure Deployments + api-version)</option>
              <option value="ollama">ollama (Local /api/chat)</option>
              <option value="litellm_proxy">litellm_proxy (Forward via LiteLLM container)</option>
            </Select>
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-3">
          <div className="space-y-1 md:col-span-2">
            <label className="text-xs font-medium text-muted-foreground">Base URL</label>
            <Input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="https://api.openai.com/v1"
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-muted-foreground">Residency</label>
            <Input value={residency} onChange={(e) => setResidency(e.target.value)} placeholder="global / id-local" />
          </div>
        </div>

        <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label>Auth Mode</Label>
            <Select
              value={authType}
              onChange={(e) =>
                setAuthType(e.target.value as "bearer" | "api_key_header" | "none" | "custom_header")
              }
            >
              <option value="bearer">bearer (Authorization: Bearer &lt;key&gt;)</option>
              <option value="api_key_header">api_key_header (x-api-key / x-goog-api-key / api-key)</option>
              <option value="custom_header">custom_header (custom header name)</option>
              <option value="none">none (No authentication — local LLM)</option>
            </Select>
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-muted-foreground">Auth Header Name / API Version (Optional)</label>
            <div className="flex gap-2">
              <Input
                value={authHeader}
                onChange={(e) => setAuthHeader(e.target.value)}
                placeholder="e.g. x-api-key / api-key"
              />
              <Input
                value={apiVersion}
                onChange={(e) => setApiVersion(e.target.value)}
                placeholder="api-version (2023-06-01)"
              />
            </div>
          </div>

          {authType !== "none" && (
            <>
              <div className="space-y-1">
                <label className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>API Key (Encrypted AES-256-GCM at rest)</span>
                </label>
                <Input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={
                    editing?.has_stored_secret
                      ? `Kosongkan untuk tetap pakai ••••${editing.secret_last4}`
                      : "Paste API key di sini (opsional jika pakai env://)"
                  }
                />
                {editing?.has_stored_secret && (
                  <div className="flex items-center gap-2 pt-1 text-xs text-muted-foreground">
                    <Checkbox checked={clearSecret} onCheckedChange={setClearSecret} />
                    <span className="cursor-pointer select-none" onClick={() => setClearSecret(!clearSecret)}>
                      Hapus stored encrypted key saat ini
                    </span>
                  </div>
                )}
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium text-muted-foreground">Fallback Secret Ref (env://)</label>
                <Input
                  value={secretRef}
                  onChange={(e) => setSecretRef(e.target.value)}
                  placeholder="env://OPENAI_API_KEY atau encrypted://portal"
                />
              </div>
            </>
          )}
        </div>

        <div className="space-y-1">
          <label className="text-xs font-medium text-muted-foreground">Extra Headers JSON (Optional)</label>
          <Textarea
            rows={2}
            className="font-mono text-xs"
            value={extraHeadersText}
            onChange={(e) => setExtraHeadersText(e.target.value)}
          />
        </div>

        {editing && (
          <div className="flex items-center gap-3">
            <Label className="shrink-0">Status</Label>
            <Select wrapperClassName="w-40" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="active">active</option>
              <option value="disabled">disabled</option>
            </Select>
            {editing.has_stored_secret && (
              <Badge variant="success">Stored Secret ••••{editing.secret_last4}</Badge>
            )}
          </div>
        )}

        {!editing && (
          <div className="space-y-3 rounded-lg border bg-muted/15 p-3.5">
            <div className="flex items-center justify-between gap-3">
              <div className="text-sm font-medium">
                Quick Setup: Sekaligus daftarkan initial model alias &amp; route aplikasi
              </div>
              <Switch checked={quickAddModel} onCheckedChange={setQuickAddModel} />
            </div>
            {quickAddModel && (
              <div className="space-y-2.5 pt-1">
                <div className="grid gap-2 md:grid-cols-2">
                  <Input
                    value={initialAlias}
                    onChange={(e) => setInitialAlias(e.target.value)}
                    placeholder="model_alias di Gateway (e.g. claude-sonnet)"
                  />
                  <Input
                    value={initialUpstream}
                    onChange={(e) => setInitialUpstream(e.target.value)}
                    placeholder="upstream_model (e.g. claude-3-5-sonnet-latest)"
                  />
                </div>
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Checkbox checked={bindDefaultApp} onCheckedChange={setBindDefaultApp} />
                  <span className="cursor-pointer select-none" onClick={() => setBindDefaultApp(!bindDefaultApp)}>
                    Otomatis izinkan aplikasi utama mengakses model alias ini (langsung bisa dites di Playground)
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

        <div className="space-y-2 rounded-lg border bg-muted/10 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold">Auto-Discover Models (Live)</div>
              <div className="text-[11px] text-muted-foreground">
                Klik sebelum atau sesudah simpan untuk mengambil daftar model aktif dari provider (termasuk Alibaba Token/Coding Plan).
              </div>
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={discovering}
              onClick={() => void handleDiscoverInWizard()}
            >
              {discovering ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Search className="h-3.5 w-3.5" />
              )}
              {discovering ? "Discovering..." : "Auto-Discover Models"}
            </Button>
          </div>
          {discoverMsg && <div className="text-xs text-zinc-700">{discoverMsg}</div>}
          {discoveredModels.length > 0 && (
            <div className="max-h-36 space-y-1 overflow-y-auto rounded border bg-background p-2">
              <div className="flex items-center gap-2 pb-1 text-[11px]">
                <button
                  type="button"
                  className="underline"
                  onClick={() => setSelectedDiscovered(discoveredModels.map((m) => m.id))}
                >
                  Select all ({discoveredModels.length})
                </button>
                <button
                  type="button"
                  className="underline"
                  onClick={() => setSelectedDiscovered([])}
                >
                  Clear
                </button>
              </div>
              {discoveredModels.map((m) => (
                <div key={m.id} className="flex items-center gap-2 py-0.5 text-xs">
                  <Checkbox
                    checked={selectedDiscovered.includes(m.id)}
                    onCheckedChange={() =>
                      setSelectedDiscovered((prev) =>
                        prev.includes(m.id) ? prev.filter((x) => x !== m.id) : [...prev, m.id]
                      )
                    }
                  />
                  <span
                    className="cursor-pointer font-mono"
                    onClick={() =>
                      setSelectedDiscovered((prev) =>
                        prev.includes(m.id) ? prev.filter((x) => x !== m.id) : [...prev, m.id]
                      )
                    }
                  >
                    {m.id}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="button" onClick={() => void handleSubmit()} disabled={busy}>
            {busy ? "Saving..." : editing ? "Save Provider Changes" : "Create Provider"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
