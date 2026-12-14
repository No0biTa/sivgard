import { useEffect, useState } from "react";
import { Check, KeyRound, Lock, RefreshCw, ShieldCheck } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  api,
  type APIKeyItem,
  type ApplicationItem,
  type ModelRouteItem,
  type TenantSettingsItem,
} from "@/lib/api";

interface ApiKeySecurityDialogProps {
  open: boolean;
  editing: APIKeyItem | null;
  apps: ApplicationItem[];
  models: ModelRouteItem[];
  defaultAppId: string;
  tenantSettings?: TenantSettingsItem | null;
  onOpenChange: (open: boolean) => void;
  onSaved: (res: { plaintextKey?: string; plaintextHmacSecret?: string }) => Promise<void>;
}

const EXPIRY_PRESETS = [
  { label: "30d", days: 30 },
  { label: "90d", days: 90 },
  { label: "365d", days: 365 },
  { label: "Never", days: 0 },
];

export function ApiKeySecurityDialog({
  open,
  editing,
  apps,
  models,
  defaultAppId,
  tenantSettings,
  onOpenChange,
  onSaved,
}: ApiKeySecurityDialogProps) {
  const [appId, setAppId] = useState(defaultAppId);
  const [name, setName] = useState("");
  const [expiresInDays, setExpiresInDays] = useState(90);
  const [clearExpiry, setClearExpiry] = useState(false);
  const [rpm, setRpm] = useState(60);
  const [tpm, setTpm] = useState(0);
  const [dailyQuota, setDailyQuota] = useState(0);
  const [cidrsText, setCidrsText] = useState("");
  const [selectedModels, setSelectedModels] = useState<string[]>([]);
  const [requireHmac, setRequireHmac] = useState(false);
  const [rotateHmac, setRotateHmac] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const policyRequiresExpiry = Boolean(tenantSettings?.require_key_expiry);
  const policyEnforcesHmac = Boolean(tenantSettings?.enforce_hmac_all_keys);

  useEffect(() => {
    if (!open) return;
    setFormErr(null);
    setRotateHmac(false);
    setClearExpiry(false);

    if (editing) {
      setAppId(editing.app_id);
      setName(editing.name || "");
      setExpiresInDays(0);
      setRpm(editing.rate_limit_rpm || 0);
      setTpm(editing.rate_limit_tpm || 0);
      setDailyQuota(editing.daily_token_quota || 0);
      setCidrsText((editing.allowed_cidrs || []).join("\n"));
      setSelectedModels(editing.allowed_models || []);
      setRequireHmac(policyEnforcesHmac || Boolean(editing.require_hmac_signature));
    } else {
      const defExp =
        tenantSettings && tenantSettings.default_key_expiry_days >= 0
          ? tenantSettings.default_key_expiry_days
          : 90;
      setAppId(defaultAppId || apps[0]?.id || "");
      setName("");
      setExpiresInDays(defExp || (policyRequiresExpiry ? 90 : 0));
      setRpm(60);
      setTpm(0);
      setDailyQuota(0);
      setCidrsText("");
      setSelectedModels([]);
      setRequireHmac(policyEnforcesHmac);
    }
  }, [open, editing, apps, defaultAppId, tenantSettings, policyEnforcesHmac, policyRequiresExpiry]);

  function toggleModel(alias: string) {
    setSelectedModels((prev) =>
      prev.includes(alias) ? prev.filter((m) => m !== alias) : [...prev, alias]
    );
  }

  async function handleSubmit() {
    setFormErr(null);
    setBusy(true);
    const allowed_cidrs = cidrsText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      if (editing) {
        const res = await api.updateAPIKey(editing.id, {
          name: name.trim(),
          expires_in_days: Number(expiresInDays),
          clear_expiry: clearExpiry,
          rate_limit_rpm: Number(rpm),
          rate_limit_tpm: Number(tpm),
          daily_token_quota: Number(dailyQuota),
          allowed_cidrs,
          allowed_models: selectedModels,
          require_hmac_signature: policyEnforcesHmac ? true : requireHmac,
          rotate_hmac_secret: rotateHmac,
        });
        await onSaved({ plaintextHmacSecret: res.plaintext_hmac_secret });
      } else {
        const targetApp = appId || apps[0]?.id;
        if (!targetApp) {
          setFormErr("Pilih aplikasi target terlebih dahulu.");
          setBusy(false);
          return;
        }
        const res = await api.createAPIKey({
          app_id: targetApp,
          name: name.trim(),
          expires_in_days: Number(expiresInDays),
          rate_limit_rpm: Number(rpm),
          rate_limit_tpm: Number(tpm),
          daily_token_quota: Number(dailyQuota),
          allowed_cidrs,
          allowed_models: selectedModels,
          require_hmac_signature: policyEnforcesHmac ? true : requireHmac,
        });
        await onSaved({
          plaintextKey: res.plaintext_key,
          plaintextHmacSecret: res.plaintext_hmac_secret,
        });
      }
      onOpenChange(false);
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Failed saving API key policy");
    } finally {
      setBusy(false);
    }
  }

  const activeModels = models.filter((m) => m.model_status === "active");

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="sm:max-w-[560px]">
        <SheetHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border bg-muted/60 text-zinc-900">
                {editing ? <ShieldCheck className="h-4 w-4" /> : <KeyRound className="h-4 w-4" />}
              </div>
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SheetTitle>
                    {editing ? `Security Policy — ${editing.key_prefix}…` : "Generate Hardened API Key"}
                  </SheetTitle>
                  <Badge variant="outline" className="font-mono text-[10px]">
                    CSPRNG SHA-256
                  </Badge>
                </div>
                <SheetDescription>
                  Konfigurasi masa berlaku token, rate limit, CIDR allowlist, model scope, dan anti-replay HMAC signing.
                </SheetDescription>
              </div>
            </div>
          </div>
        </SheetHeader>

        <SheetBody className="space-y-6">
          {formErr && (
            <Alert variant="destructive">
              <AlertDescription>{formErr}</AlertDescription>
            </Alert>
          )}

          {/* Section 1: Identity */}
          <section className="space-y-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              1. Identity &amp; Target Application
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              {!editing && (
                <div className="space-y-1.5">
                  <Label htmlFor="key-target-app">Target Application</Label>
                  <Select
                    id="key-target-app"
                    value={appId}
                    onChange={(e) => setAppId(e.target.value)}
                  >
                    {apps.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.slug} ({a.name})
                      </option>
                    ))}
                  </Select>
                </div>
              )}
              <div className={`space-y-1.5 ${editing ? "sm:col-span-2" : ""}`}>
                <Label htmlFor="key-label-input">Key Label (Optional)</Label>
                <Input
                  id="key-label-input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. prod-billing-backend"
                />
              </div>
            </div>
          </section>

          <Separator />

          {/* Section 2: Rate Limits & Expiration */}
          <section className="space-y-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              2. Quotas, Rate Limits &amp; Lifecycle
            </div>
            <div className="grid gap-3.5 sm:grid-cols-2">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="key-rpm">Rate Limit (RPM)</Label>
                  <span className="font-mono text-[10px] text-muted-foreground">req / min</span>
                </div>
                <Input
                  id="key-rpm"
                  type="number"
                  min="0"
                  value={rpm}
                  onChange={(e) => setRpm(Number(e.target.value))}
                />
                <p className="text-[11px] text-muted-foreground">0 = mengikuti batas tenant global</p>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="key-tpm">Token Limit (TPM)</Label>
                  <span className="font-mono text-[10px] text-muted-foreground">tok / min</span>
                </div>
                <Input
                  id="key-tpm"
                  type="number"
                  min="0"
                  value={tpm}
                  onChange={(e) => setTpm(Number(e.target.value))}
                />
                <p className="text-[11px] text-muted-foreground">0 = unlimited per minute</p>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="key-daily-quota">Daily Token Quota</Label>
                  <span className="font-mono text-[10px] text-muted-foreground">tok / UTC day</span>
                </div>
                <Input
                  id="key-daily-quota"
                  type="number"
                  min="0"
                  value={dailyQuota}
                  onChange={(e) => setDailyQuota(Number(e.target.value))}
                />
                <p className="text-[11px] text-muted-foreground">Reset otomatis setiap 00:00 UTC</p>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="key-expiry-days">
                    {editing ? "Extend Expiry (days)" : "Expires In (days)"}
                  </Label>
                  <span className="font-mono text-[10px] text-muted-foreground">days</span>
                </div>
                <Input
                  id="key-expiry-days"
                  type="number"
                  min="0"
                  value={expiresInDays}
                  onChange={(e) => setExpiresInDays(Number(e.target.value))}
                  disabled={editing ? clearExpiry : false}
                />
                <div className="flex flex-wrap items-center gap-1 pt-0.5">
                  {EXPIRY_PRESETS.filter((p) => !(policyRequiresExpiry && p.days === 0)).map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      onClick={() => {
                        setClearExpiry(false);
                        setExpiresInDays(p.days);
                      }}
                      className={`rounded border px-2 py-0.5 text-[10px] font-medium transition-colors ${
                        expiresInDays === p.days && !clearExpiry
                          ? "border-zinc-900 bg-zinc-900 text-white"
                          : "border-zinc-200 bg-background text-muted-foreground hover:bg-muted hover:text-foreground"
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {editing && (
              <div className="flex items-center justify-between rounded-lg border bg-muted/25 px-3.5 py-2.5">
                <div className="space-y-0.5 pr-4">
                  <div className="text-xs font-medium text-foreground">Hapus Masa Berlaku (Never Expires)</div>
                  <div className="text-[11px] text-muted-foreground">
                    {policyRequiresExpiry
                      ? "Dinonaktifkan oleh kebijakan tenant (Require Key Expiry aktif)."
                      : "Key tidak akan kadaluarsa otomatis hingga direvoke manual."}
                  </div>
                </div>
                <Switch
                  checked={clearExpiry}
                  disabled={policyRequiresExpiry}
                  onCheckedChange={setClearExpiry}
                />
              </div>
            )}
          </section>

          <Separator />

          {/* Section 3: Network & Model Scope */}
          <section className="space-y-4">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              3. Network &amp; Model Access Control
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label htmlFor="key-cidrs">Allowed Client IPs / CIDRs</Label>
                <span className="text-[11px] text-muted-foreground">Kosong = izinkan semua IP</span>
              </div>
              <Textarea
                id="key-cidrs"
                rows={3}
                className="font-mono text-xs"
                value={cidrsText}
                onChange={(e) => setCidrsText(e.target.value)}
                placeholder={"10.0.0.0/8\n192.168.1.50/32\n198.51.100.10/32"}
              />
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <Label>Model Access Scope</Label>
                <Badge variant="outline" className="text-[10px]">
                  {selectedModels.length === 0 ? "All app routes" : `${selectedModels.length} scoped`}
                </Badge>
              </div>
              <p className="text-[11px] text-muted-foreground">
                Klik model untuk membatasi akses key ini. Jika tidak ada yang dipilih, mengikuti seluruh route aplikasi.
              </p>
              <div className="flex flex-wrap gap-2 rounded-lg border bg-muted/20 p-3">
                {activeModels.length === 0 ? (
                  <span className="text-xs text-muted-foreground">Belum ada model aktif.</span>
                ) : (
                  activeModels.map((m) => {
                    const active = selectedModels.includes(m.model_alias);
                    return (
                      <button
                        key={m.model_id}
                        type="button"
                        onClick={() => toggleModel(m.model_alias)}
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs transition-colors ${
                          active
                            ? "border-zinc-900 bg-zinc-900 text-white shadow-sm"
                            : "border-zinc-200 bg-background text-zinc-700 hover:border-zinc-300 hover:bg-muted/60"
                        }`}
                      >
                        <Check className={`h-3 w-3 ${active ? "opacity-100" : "opacity-25"}`} />
                        {m.model_alias}
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          </section>

          <Separator />

          {/* Section 4: Cryptographic Signing */}
          <section className="space-y-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              4. Cryptographic Request Signing
            </div>

            <div className="space-y-3 rounded-lg border bg-muted/20 p-4">
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-1.5 text-sm font-medium text-foreground">
                    <Lock className="h-3.5 w-3.5 text-zinc-700" />
                    Require HMAC-SHA256 Request Signature &amp; Anti-Replay
                  </div>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    Klien wajib mengirim header <code>X-Timestamp</code> &amp; <code>X-Signature</code> (HMAC-SHA256 atas{" "}
                    <code>METHOD\nPATH\nTIMESTAMP\nSHA256(BODY)</code>, toleransi ±5 menit).
                  </p>
                  {policyEnforcesHmac && (
                    <div className="pt-1">
                      <Badge variant="outline" className="text-[10px]">
                        Diwajibkan oleh kebijakan keamanan Tenant
                      </Badge>
                    </div>
                  )}
                </div>
                <Switch
                  checked={policyEnforcesHmac || requireHmac}
                  disabled={policyEnforcesHmac}
                  onCheckedChange={setRequireHmac}
                />
              </div>

              {editing && (policyEnforcesHmac || requireHmac) && editing.has_hmac_secret && (
                <div className="flex items-center justify-between gap-3 border-t pt-3">
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <RefreshCw className="h-3.5 w-3.5 shrink-0" />
                    <span>Rotate HMAC signing secret (secret baru ditampilkan sekali saat disimpan)</span>
                  </div>
                  <Switch checked={rotateHmac} onCheckedChange={setRotateHmac} />
                </div>
              )}
            </div>
          </section>
        </SheetBody>

        <SheetFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="button" onClick={() => void handleSubmit()} disabled={busy}>
            {busy ? "Saving..." : editing ? "Save Security Policy" : "Generate API Key"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
