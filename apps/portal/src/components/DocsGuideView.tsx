import { useState } from "react";
import {
  Activity,
  BookOpen,
  Bot,
  Check,
  Copy,
  FileCode2,
  FileSearch,
  Globe,
  KeyRound,
  Lock,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
  Webhook,
} from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

type SectionId =
  | "topology"
  | "architecture"
  | "auth-hmac"
  | "inference-api"
  | "file-dlp"
  | "custom-guardrails"
  | "user-ldap"
  | "providers"
  | "errors-siem";

const SECTIONS: { id: SectionId; label: string; icon: typeof BookOpen }[] = [
  { id: "topology", label: "1. Domain & Port Topology", icon: Globe },
  { id: "architecture", label: "2. Security Pipeline", icon: ShieldCheck },
  { id: "auth-hmac", label: "3. Auth, Keys & HMAC-SHA256", icon: Lock },
  { id: "inference-api", label: "4. Inference API & SDKs", icon: Terminal },
  { id: "file-dlp", label: "5. Deep File & DLP Guardrails", icon: FileSearch },
  { id: "custom-guardrails", label: "6. Custom Guardrails & Templates", icon: FileCode2 },
  { id: "user-ldap", label: "7. User Portal & LDAP Auth", icon: Users },
  { id: "providers", label: "8. Multi-Provider & Discovery", icon: Bot },
  { id: "errors-siem", label: "9. Error Codes & SIEM Webhooks", icon: Webhook },
];

function CodeSnippet({
  title,
  code,
  id,
  copiedId,
  onCopy,
}: {
  title?: string;
  code: string;
  id: string;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
}) {
  return (
    <div className="overflow-hidden rounded-lg border bg-slate-950 text-slate-100">
      <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/90 px-3.5 py-2">
        <span className="font-mono text-[11px] font-medium text-slate-300">{title || "Snippet"}</span>
        <button
          type="button"
          onClick={() => onCopy(id, code)}
          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200 transition-colors hover:bg-slate-700"
        >
          {copiedId === id ? (
            <>
              <Check className="h-3 w-3 text-blue-300" /> Copied
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" /> Copy
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed">{code}</pre>
    </div>
  );
}

export function DocsGuideView({
  onNavigate,
}: {
  onNavigate?: (target: "overview" | "apps" | "models" | "guardrails" | "settings" | "events") => void;
}) {
  const [activeSection, setActiveSection] = useState<SectionId>("topology");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const detectedHost =
    typeof window !== "undefined" && window.location.hostname ? window.location.hostname : "127.0.0.1";
  const isLocalDomain =
    detectedHost.endsWith(".ai-guardrails.local") ||
    detectedHost === "ai-guardrails.local" ||
    detectedHost.endsWith(".sivgard.local") ||
    detectedHost === "sivgard.local";
  const lanHost = isLocalDomain ? "127.0.0.1" : detectedHost;

  const domainApiBase = "http://api.ai-guardrails.local:18400/v1";
  const directApiBase = `http://${lanHost}:18480/v1`;

  function handleCopy(id: string, text: string) {
    void navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  }

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <Card className="border-blue-200 bg-gradient-to-r from-slate-50 via-white to-blue-50/60">
        <CardContent className="flex flex-wrap items-center justify-between gap-4 py-5">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Badge className="bg-blue-600 text-white hover:bg-blue-600">Enterprise Reference</Badge>
              <Badge variant="outline" className="font-mono text-[11px]">
                v1 • OpenAI-Compatible + Deep File DLP
              </Badge>
            </div>
            <h2 className="text-lg font-bold tracking-tight text-slate-900">
              AI Gateway &amp; Guardrails — Developer, Security &amp; Operations Guide
            </h2>
            <p className="max-w-3xl text-xs leading-relaxed text-slate-600">
              Panduan lengkap konfigurasi domain lokal (<code>*.ai-guardrails.local:18400</code>), port terisolasi non-konflik (<code>184xx</code> via IP <code>{lanHost}</code>), autentikasi &amp; HMAC-SHA256 signing, SDK OpenAI, Deep File Anti-Evasion DLP, LDAP corporate auth, hingga SIEM webhook.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {onNavigate && (
              <>
                <Button size="sm" variant="outline" onClick={() => onNavigate("apps")}>
                  <KeyRound className="h-3.5 w-3.5" /> Kelola API Keys
                </Button>
                <Button size="sm" variant="outline" onClick={() => onNavigate("guardrails")}>
                  <ShieldCheck className="h-3.5 w-3.5" /> Kelola Guardrails
                </Button>
                <Button size="sm" variant="outline" onClick={() => onNavigate("settings")}>
                  <Users className="h-3.5 w-3.5" /> Users &amp; LDAP
                </Button>
              </>
            )}
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-[260px_1fr]">
        {/* Sticky Left Outline */}
        <aside className="space-y-2 lg:sticky lg:top-6 lg:self-start">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Daftar Materi Docs
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1 p-2">
              {SECTIONS.map((sec) => {
                const Icon = sec.icon;
                const active = activeSection === sec.id;
                return (
                  <button
                    key={sec.id}
                    type="button"
                    onClick={() => setActiveSection(sec.id)}
                    className={`flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-xs font-medium transition-colors ${
                      active
                        ? "bg-blue-600 text-white shadow-sm"
                        : "text-slate-700 hover:bg-slate-100 hover:text-slate-900"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{sec.label}</span>
                  </button>
                );
              })}
            </CardContent>
          </Card>

          <Card className="bg-slate-50/80">
            <CardHeader className="pb-2">
              <CardTitle className="text-xs">Quick Endpoints</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-[11px]">
              <div>
                <div className="font-semibold text-slate-700">Gateway (Domain)</div>
                <code className="break-all font-mono text-blue-700">{domainApiBase}</code>
              </div>
              <div>
                <div className="font-semibold text-slate-700">Gateway (LAN IP Direct)</div>
                <code className="break-all font-mono text-slate-800">{directApiBase}</code>
              </div>
              <div>
                <div className="font-semibold text-slate-700">Chat Portal</div>
                <code className="break-all font-mono text-blue-700">http://chat.ai-guardrails.local:18400</code>
              </div>
            </CardContent>
          </Card>
        </aside>

        {/* Main Detail Area */}
        <div className="min-w-0 space-y-6">
          {/* SECTION 1: TOPOLOGY */}
          {activeSection === "topology" && (
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Globe className="h-4 w-4 text-blue-600" />
                    1. Domain Lokal &amp; Matriks Port Terisolasi (Non-Konflik <code>184xx</code>)
                  </CardTitle>
                  <CardDescription>
                    Seluruh layanan dipindahkan ke rentang port <code>18400–18488</code> agar tidak bertabrakan dengan aplikasi Podman/IIS lain (port 80, 3000, 8080, 13000) dan tetap dapat diakses lewat domain lokal maupun IP LAN asli (<code>{lanHost}</code>).
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Layanan</TableHead>
                        <TableHead>URL Domain Lokal (Via Edge :18400)</TableHead>
                        <TableHead>URL Direct IP LAN &amp; Port</TableHead>
                        <TableHead>Container Internal</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className="font-mono text-xs">
                      <TableRow>
                        <TableCell className="font-sans font-semibold">Service Hub</TableCell>
                        <TableCell className="text-blue-700">http://ai-guardrails.local:18400</TableCell>
                        <TableCell>http://{lanHost}:18400</TableCell>
                        <TableCell>ai-guardrails-edge:8080</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-sans font-semibold">End-User Chat Portal</TableCell>
                        <TableCell className="text-blue-700">http://chat.ai-guardrails.local:18400</TableCell>
                        <TableCell>http://{lanHost}:18431</TableCell>
                        <TableCell>ai-guardrails-chat-portal:3000</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-sans font-semibold">Admin Console Portal</TableCell>
                        <TableCell className="text-blue-700">http://admin.ai-guardrails.local:18400</TableCell>
                        <TableCell>http://{lanHost}:18430</TableCell>
                        <TableCell>ai-guardrails-portal:3000</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-sans font-semibold">Docs &amp; API Guide</TableCell>
                        <TableCell className="text-blue-700">http://docs.ai-guardrails.local:18400</TableCell>
                        <TableCell>http://{lanHost}:18430/docs</TableCell>
                        <TableCell>ai-guardrails-portal:3000</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-sans font-semibold">Inference Gateway API</TableCell>
                        <TableCell className="text-blue-700">http://api.ai-guardrails.local:18400/v1</TableCell>
                        <TableCell>http://{lanHost}:18480/v1</TableCell>
                        <TableCell>ai-guardrails-gateway:8000</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-sans font-semibold">Control Plane Admin API</TableCell>
                        <TableCell className="text-blue-700">http://cp.ai-guardrails.local:18400</TableCell>
                        <TableCell>http://{lanHost}:18488</TableCell>
                        <TableCell>ai-guardrails-control-plane:8080</TableCell>
                      </TableRow>
                    </TableBody>
                  </Table>

                  <Separator />

                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-800">
                      Port Internal Engine (Hanya Bind <code>127.0.0.1</code> — Terisolasi dari LAN)
                    </div>
                    <div className="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-5">
                      {[
                        { name: "PostgreSQL", port: "127.0.0.1:18432" },
                        { name: "LiteLLM", port: "127.0.0.1:18404" },
                        { name: "Guardrails DLP", port: "127.0.0.1:18401" },
                        { name: "OPA Policy", port: "127.0.0.1:18481" },
                        { name: "Mock Provider", port: "127.0.0.1:18409" },
                      ].map((i) => (
                        <div key={i.name} className="rounded-md border bg-slate-50 px-3 py-2">
                          <div className="font-medium text-slate-700">{i.name}</div>
                          <div className="font-mono text-[11px] text-slate-600">{i.port}</div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <Alert>
                    <Server className="mb-1 mr-2 inline h-4 w-4 text-blue-600" />
                    <AlertTitle className="inline">Cara Daftarkan Domain Lokal di Windows Hosts File</AlertTitle>
                    <AlertDescription className="mt-2 space-y-2 text-xs">
                      <p>
                        Jalankan PowerShell sebagai <strong>Administrator</strong> satu kali untuk mendaftarkan seluruh subdomain <code>*.ai-guardrails.local</code> ke IP LAN Anda (<code>{lanHost}</code>) dan mengosongkan DNS cache:
                      </p>
                      <CodeSnippet
                        id="hosts-setup"
                        title="PowerShell (Run as Administrator)"
                        copiedId={copiedId}
                        onCopy={handleCopy}
                        code={`cd <path-to-sivgard>\n.\\scripts\\setup-local-domains.ps1 -IpAddress ${lanHost}\n# Atau gunakan wrapper dev.ps1:\n.\\scripts\\dev.ps1 setup-domains`}
                      />
                      <p className="text-muted-foreground">
                        Jika ingin mengakses dari komputer lain di jaringan kantor/LAN yang sama, tambahkan baris berikut di file <code>hosts</code> komputer klien tersebut (atau gunakan langsung IP <code>http://{lanHost}:184xx</code> tanpa perlu edit hosts):
                      </p>
                      <CodeSnippet
                        id="hosts-raw"
                        title="C:\Windows\System32\drivers\etc\hosts"
                        copiedId={copiedId}
                        onCopy={handleCopy}
                        code={`${lanHost} ai-guardrails.local admin.ai-guardrails.local chat.ai-guardrails.local docs.ai-guardrails.local api.ai-guardrails.local cp.ai-guardrails.local`}
                      />
                    </AlertDescription>
                  </Alert>
                </CardContent>
              </Card>
            </div>
          )}

          {/* SECTION 2: ARCHITECTURE */}
          {activeSection === "architecture" && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-blue-600" />
                  2. Arsitektur 8-Tahap Security &amp; Inference Pipeline
                </CardTitle>
                <CardDescription>
                  Setiap request melalui Go Data Plane (atau End-User Chat Portal) selalu melewati inspeksi berlapis secara fail-closed sebelum menyentuh penyedia LLM eksternal.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 md:grid-cols-2">
                  {[
                    {
                      step: "Tahap 1 • Bearer Auth & Scope Check",
                      desc: "Validasi hash SHA-256 + pepper dari API key gw_* (inference) atau usr_live_* (user session). Key revoked/expired atau tenant suspended ditolak 401/403 seketika.",
                    },
                    {
                      step: "Tahap 2 • Client IP / CIDR Allowlist",
                      desc: "Memeriksa IP sumber (atau X-Forwarded-For terpercaya) terhadap allowlist per-API-key maupun allowlist global tenant.",
                    },
                    {
                      step: "Tahap 3 • HMAC-SHA256 & Anti-Replay",
                      desc: "Bila Require HMAC aktif (per key atau Enforce All Keys di tenant), memverifikasi header X-Timestamp (±300 detik) dan X-Signature HMAC-SHA256.",
                    },
                    {
                      step: "Tahap 4 • Rate Limit & Token Quota",
                      desc: "Enforce RPM, TPM, kuota token harian, serta monthly budget cap USD per aplikasi (mode warn atau hard block HTTP 429).",
                    },
                    {
                      step: "Tahap 5 • Deep File & Input Guardrails",
                      desc: "Jika ada lampiran di Chat Portal, file diekstrak/OCR/decode dulu. Semua prompt dicek oleh Presidio PII (NIK, NPWP, Email, Telepon, Rekening), Secrets, Injection, dan Custom Rules.",
                    },
                    {
                      step: "Tahap 6 • OPA Policy Engine (Default-Deny)",
                      desc: "Keputusan ALLOW, MASK, atau BLOCK dievaluasi oleh Open Policy Agent (/policies/guardrails.rego). Bila scanner wajib gagal/timeout -> fail-closed BLOCK (503/422).",
                    },
                    {
                      step: "Tahap 7 • Multi-Provider Router & Circuit Breaker",
                      desc: "Payload yang sudah ter-sanitasi diteruskan ke LiteLLM/Provider (OpenAI, Anthropic, Gemini, Alibaba DashScope, Ollama) dengan fallback model & circuit breaker.",
                    },
                    {
                      step: "Tahap 8 • Output Guardrails & SIEM Audit Trail",
                      desc: "Respons LLM dipindai ulang (mencegah kebocoran PII/credential), di-masking/blokir bila melanggar, lalu dicatat ke PostgreSQL & outbox webhook SIEM.",
                    },
                  ].map((item) => (
                    <div key={item.step} className="rounded-lg border bg-slate-50/70 p-3.5">
                      <div className="text-xs font-bold text-slate-900">{item.step}</div>
                      <p className="mt-1 text-xs leading-relaxed text-slate-600">{item.desc}</p>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {/* SECTION 3: AUTH & HMAC */}
          {activeSection === "auth-hmac" && (
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Lock className="h-4 w-4 text-blue-600" />
                    3. Pemisahan Token Plane &amp; HMAC-SHA256 Request Signing
                  </CardTitle>
                  <CardDescription>
                    Platform menerapkan pemisahan token antar plane secara ketat. Token Admin tidak bisa dipakai untuk inference LLM, dan API Key aplikasi tidak bisa mengakses Control Plane.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Prefix Token</TableHead>
                        <TableHead>Plane / Tujuan</TableHead>
                        <TableHead>Storage &amp; Crypto</TableHead>
                        <TableHead>Berlaku Di Endpoint</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className="text-xs">
                      <TableRow>
                        <TableCell className="font-mono font-semibold text-blue-700">gw_live_... / gw_...</TableCell>
                        <TableCell>Data Plane (Client Applications)</TableCell>
                        <TableCell>256-bit CSPRNG + SHA-256(token + pepper)</TableCell>
                        <TableCell className="font-mono">/v1/models, /v1/chat/completions</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-semibold text-slate-800">adm_live_... / adm_...</TableCell>
                        <TableCell>Control Plane (Admin Console)</TableCell>
                        <TableCell>256-bit CSPRNG + SHA-256(token + pepper)</TableCell>
                        <TableCell className="font-mono">/admin/v1/*</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-semibold text-indigo-700">usr_live_...</TableCell>
                        <TableCell>End-User Chat Session</TableCell>
                        <TableCell>256-bit CSPRNG + SHA-256(token + pepper), TTL 24h</TableCell>
                        <TableCell className="font-mono">/user/v1/*</TableCell>
                      </TableRow>
                    </TableBody>
                  </Table>

                  <Separator />

                  <div className="space-y-2 text-xs">
                    <h4 className="font-bold text-slate-900">Spesifikasi HMAC-SHA256 Signing (High-Security Keys)</h4>
                    <p className="text-slate-600">
                      Jika opsi <strong>Require HMAC-SHA256 Request Signature</strong> diaktifkan pada key (atau <code>enforce_hmac_all_keys</code> aktif di Tenant Settings), klien wajib menyertakan dua header tambahan berikut pada setiap request ke Gateway:
                    </p>
                    <ul className="list-disc space-y-1 pl-5 text-slate-700">
                      <li>
                        <code>X-Timestamp</code>: Unix timestamp dalam detik (UTC), toleransi anti-replay window <strong>±300 detik</strong>.
                      </li>
                      <li>
                        <code>X-Signature</code>: Hex lowercase <code>HMAC-SHA256(hmac_secret, canonical_string)</code>.
                      </li>
                      <li>
                        <code>canonical_string</code>: <code>METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + SHA256_HEX(RAW_BODY)</code>
                        <br />
                        <span className="text-muted-foreground">(Untuk request GET tanpa body, <code>RAW_BODY</code> adalah string kosong <code>""</code> sehingga <code>SHA256_HEX("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</code>).</span>
                      </li>
                    </ul>
                  </div>

                  <Tabs defaultValue="py-hmac">
                    <TabsList>
                      <TabsTrigger value="py-hmac">Python HMAC</TabsTrigger>
                      <TabsTrigger value="node-hmac">Node.js HMAC</TabsTrigger>
                      <TabsTrigger value="ps-hmac">PowerShell HMAC</TabsTrigger>
                    </TabsList>
                    <TabsContent value="py-hmac">
                      <CodeSnippet
                        id="py-hmac"
                        title="Python — HMAC-SHA256 Signed Request"
                        copiedId={copiedId}
                        onCopy={handleCopy}
                        code={`import hashlib, hmac, json, time, urllib.request

BASE = "${domainApiBase.replace(/\/v1$/, "")}"  # atau "http://${lanHost}:18480"
API_KEY = "gw_live_..."
HMAC_SECRET = "hms_..."

path = "/v1/chat/completions"
body = json.dumps({
    "model": "internal-chat",
    "messages": [{"role": "user", "content": "Ringkas kebijakan keamanan AI."}],
}).encode("utf-8")

ts = str(int(time.time()))
body_sha = hashlib.sha256(body).hexdigest()
canonical = f"POST\\n{path}\\n{ts}\\n{body_sha}"
sig = hmac.new(HMAC_SECRET.encode(), canonical.encode(), hashlib.sha256).hexdigest()

req = urllib.request.Request(
    BASE + path,
    data=body,
    headers={
        "Authorization": f"Bearer {API_KEY}",
        "Content-Type": "application/json",
        "X-Timestamp": ts,
        "X-Signature": sig,
    },
    method="POST",
)
with urllib.request.urlopen(req, timeout=20) as r:
    print(r.status, r.read().decode())`}
                      />
                    </TabsContent>
                    <TabsContent value="node-hmac">
                      <CodeSnippet
                        id="node-hmac"
                        title="Node.js — HMAC-SHA256 Signed Fetch"
                        copiedId={copiedId}
                        onCopy={handleCopy}
                        code={`import crypto from "node:crypto";

const BASE = "${domainApiBase.replace(/\/v1$/, "")}";
const API_KEY = "gw_live_...";
const HMAC_SECRET = "hms_...";

const path = "/v1/chat/completions";
const body = JSON.stringify({
  model: "internal-chat",
  messages: [{ role: "user", content: "Halo Gateway!" }],
});

const ts = Math.floor(Date.now() / 1000).toString();
const bodyHash = crypto.createHash("sha256").update(body).digest("hex");
const canonical = \`POST\\n\${path}\\n\${ts}\\n\${bodyHash}\`;
const sig = crypto.createHmac("sha256", HMAC_SECRET).update(canonical).digest("hex");

const res = await fetch(BASE + path, {
  method: "POST",
  headers: {
    Authorization: \`Bearer \${API_KEY}\`,
    "Content-Type": "application/json",
    "X-Timestamp": ts,
    "X-Signature": sig,
  },
  body,
});
console.log(res.status, await res.json());`}
                      />
                    </TabsContent>
                    <TabsContent value="ps-hmac">
                      <CodeSnippet
                        id="ps-hmac"
                        title="Windows PowerShell — HMAC-SHA256"
                        copiedId={copiedId}
                        onCopy={handleCopy}
                        code={`$Base = "http://${lanHost}:18480"
$ApiKey = "gw_live_..."
$Secret = "hms_..."
$Path = "/v1/chat/completions"
$Body = '{"model":"internal-chat","messages":[{"role":"user","content":"Test HMAC"}]}'
$Ts = [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

$sha = [System.Security.Cryptography.SHA256]::Create()
$bodyHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Body))) -replace "-", "").ToLower()
$canonical = "POST\`n$Path\`n$Ts\`n$bodyHash"

$hmac = [System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
$sig = ([BitConverter]::ToString($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))) -replace "-", "").ToLower()

Invoke-RestMethod -Method Post -Uri "$Base$Path" -ContentType "application/json" -Headers @{
  Authorization = "Bearer $ApiKey"
  "X-Timestamp" = $Ts
  "X-Signature" = $sig
} -Body $Body`}
                      />
                    </TabsContent>
                  </Tabs>
                </CardContent>
              </Card>
            </div>
          )}

          {/* SECTION 4: INFERENCE API & SDKS */}
          {activeSection === "inference-api" && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-blue-600" />
                  4. Inference API Reference (OpenAI-Compatible)
                </CardTitle>
                <CardDescription>
                  Drop-in replacement untuk OpenAI SDK. Cukup arahkan <code>base_url</code> ke <code>{domainApiBase}</code> (atau <code>{directApiBase}</code> via IP LAN) dan gunakan API Key <code>gw_*</code>.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="rounded-lg border p-3.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-blue-700">GET /v1/models</span>
                      <Badge variant="outline">Auth: gw_*</Badge>
                    </div>
                    <p className="mt-1.5 text-slate-600">
                      Mengembalikan daftar alias model yang diizinkan untuk aplikasi &amp; key terkait sesuai policy routing aktif.
                    </p>
                  </div>
                  <div className="rounded-lg border p-3.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-blue-700">POST /v1/chat/completions</span>
                      <Badge variant="outline">Auth: gw_*</Badge>
                    </div>
                    <p className="mt-1.5 text-slate-600">
                      Menjalankan inference chat lengkap melewati Input Guardrails, OPA, Multi-Provider Router, &amp; Output Guardrails. Mendukung <code>stream: true</code> bila diaktifkan di Tenant Settings.
                    </p>
                  </div>
                </div>

                <Tabs defaultValue="sdk-py">
                  <TabsList>
                    <TabsTrigger value="sdk-py">OpenAI Python SDK</TabsTrigger>
                    <TabsTrigger value="sdk-js">OpenAI Node.js SDK</TabsTrigger>
                    <TabsTrigger value="curl-win">Windows curl.exe</TabsTrigger>
                    <TabsTrigger value="ps-rest">PowerShell Invoke-RestMethod</TabsTrigger>
                  </TabsList>
                  <TabsContent value="sdk-py">
                    <CodeSnippet
                      id="sdk-py"
                      title="Python — Official openai package"
                      copiedId={copiedId}
                      onCopy={handleCopy}
                      code={`from openai import OpenAI

client = OpenAI(
    base_url="${domainApiBase}",  # atau "${directApiBase}"
    api_key="gw_dev_local_test_key_0001",
)

# 1. Lihat model yang diizinkan
print([m.id for m in client.models.list().data])

# 2. Kirim chat completion (otomatis dipindai Guardrails Input & Output)
resp = client.chat.completions.create(
    model="internal-chat",
    messages=[
        {"role": "system", "content": "Jawab ringkas dalam Bahasa Indonesia."},
        {"role": "user", "content": "Apa manfaat zero-trust AI gateway?"},
    ],
)
print(resp.choices[0].message.content)`}
                    />
                  </TabsContent>
                  <TabsContent value="sdk-js">
                    <CodeSnippet
                      id="sdk-js"
                      title="Node.js / TypeScript — Official openai package"
                      copiedId={copiedId}
                      onCopy={handleCopy}
                      code={`import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "${domainApiBase}", // atau "${directApiBase}"
  apiKey: "gw_dev_local_test_key_0001",
});

const completion = await client.chat.completions.create({
  model: "internal-chat",
  messages: [{ role: "user", content: "Ringkas kontrol keamanan API Gateway." }],
});

console.log(completion.choices[0].message.content);`}
                    />
                  </TabsContent>
                  <TabsContent value="curl-win">
                    <CodeSnippet
                      id="curl-win"
                      title="Windows Command Prompt / PowerShell (curl.exe)"
                      copiedId={copiedId}
                      onCopy={handleCopy}
                      code={`REM Cek daftar model via Domain Lokal:
curl.exe -s ${domainApiBase}/models -H "Authorization: Bearer gw_dev_local_test_key_0001"

REM Atau langsung via IP LAN + port khusus 18480:
curl.exe -s ${directApiBase}/models -H "Authorization: Bearer gw_dev_local_test_key_0001"

REM Chat completion via curl.exe:
curl.exe -s -X POST ${directApiBase}/chat/completions ^
  -H "Authorization: Bearer gw_dev_local_test_key_0001" ^
  -H "Content-Type: application/json" ^
  -d "{\\"model\\":\\"internal-chat\\",\\"messages\\":[{\\"role\\":\\"user\\",\\"content\\":\\"Halo Gateway!\\"}]}"`}
                    />
                  </TabsContent>
                  <TabsContent value="ps-rest">
                    <CodeSnippet
                      id="ps-rest"
                      title="Windows PowerShell"
                      copiedId={copiedId}
                      onCopy={handleCopy}
                      code={`$Headers = @{ Authorization = "Bearer gw_dev_local_test_key_0001" }

# List Models
Invoke-RestMethod -Uri "${directApiBase}/models" -Headers $Headers

# Chat Completion
$Payload = @{
  model = "internal-chat"
  messages = @(@{ role = "user"; content = "Jelaskan DLP Guardrails secara ringkas." })
} | ConvertTo-Json -Depth 4

Invoke-RestMethod -Method Post -Uri "${directApiBase}/chat/completions" -Headers $Headers -ContentType "application/json" -Body $Payload`}
                    />
                  </TabsContent>
                </Tabs>
              </CardContent>
            </Card>
          )}

          {/* SECTION 5: DEEP FILE & DLP GUARDRAILS */}
          {activeSection === "file-dlp" && (
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <FileSearch className="h-4 w-4 text-blue-600" />
                    5. Deep File Inspection &amp; Anti-Evasion DLP Engine
                  </CardTitle>
                  <CardDescription>
                    Service <code>guardrails</code> menjalankan inspeksi konten secara fail-closed sebelum file atau teks diteruskan ke LLM. Bila terdeteksi dokumen confidential atau teknik penyamaran, proses langsung dihentikan (<code>HTTP 422</code>) dan dicatat sebagai insiden kritikal.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Format / Teknik Evasion</TableHead>
                        <TableHead>Mekanisme Inspeksi</TableHead>
                        <TableHead>Aksi Jika Melanggar</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className="text-xs">
                      <TableRow>
                        <TableCell className="font-semibold">PDF, DOCX, XLSX, PPTX</TableCell>
                        <TableCell>Ekstraksi penuh teks, tabel spreadsheet, slide notes, serta OCR fallback pada PDF hasil scan.</TableCell>
                        <TableCell><Badge variant="destructive">BLOCK (422)</Badge> / <Badge variant="warning">MASK PII</Badge></TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-semibold">Gambar (PNG, JPG, WebP, TIFF)</TableCell>
                        <TableCell>2x BICUBIC upscale untuk gambar kecil + Tesseract OCR dual bahasa (<code>eng+ind</code>).</TableCell>
                        <TableCell><Badge variant="destructive">BLOCK (422)</Badge> / <Badge variant="warning">MASK PII</Badge></TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-semibold">Ekstensi Palsu (Spoofing)</TableCell>
                        <TableCell>Pencocokan Magic Bytes asli vs ekstensi nama file (mis. PDF/ZIP yang diubah menjadi <code>.txt</code>).</TableCell>
                        <TableCell><Badge variant="destructive">BLOCK (SPOOFED_FILE_EXTENSION)</Badge></TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-semibold">Encoding &amp; Arsip Berlapis</TableCell>
                        <TableCell>Recursive unwrapping hingga beberapa lapis: <code>Base64</code>, <code>Data-URI</code>, <code>Hex</code>, <code>URL-encode</code>, <code>Gzip</code>, <code>ZIP</code>.</TableCell>
                        <TableCell><Badge variant="destructive">BLOCK (ENCODED_SENSITIVE_PAYLOAD)</Badge></TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-semibold">File Terenkripsi &amp; Credential</TableCell>
                        <TableCell>Password-protected PDF/ZIP, serta file sensitif (<code>.env</code>, <code>.pem</code>, <code>.key</code>, <code>.p12</code>, <code>.kdbx</code>).</TableCell>
                        <TableCell><Badge variant="destructive">Fail-Closed BLOCK (422)</Badge></TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-semibold">Bulk PII Eksfiltrasi</TableCell>
                        <TableCell>Jika dalam satu file ditemukan <code>&gt;= 5</code> entitas PII (NIK, NPWP, Email, No. Rekening, HP), otomatis eskalasi dari MASK ke BLOCK.</TableCell>
                        <TableCell><Badge variant="destructive">BLOCK (BULK_PII_EXFILTRATION)</Badge></TableCell>
                      </TableRow>
                    </TableBody>
                  </Table>

                  <div className="grid gap-3 md:grid-cols-3 text-xs">
                    <div className="rounded-lg border bg-slate-50 p-3">
                      <div className="font-bold text-slate-900">Entitas PII Indonesia &amp; Global</div>
                      <p className="mt-1 text-slate-600">
                        NIK (16 digit), NPWP, No. Telepon <code>+62</code>, No. Rekening Bank, NIP, Email, Kartu Kredit, IP Address. Mendukung deteksi anti-obfuscation (zero-width space &amp; fullwidth Unicode).
                      </p>
                    </div>
                    <div className="rounded-lg border bg-slate-50 p-3">
                      <div className="font-bold text-slate-900">Confidential &amp; Secrets</div>
                      <p className="mt-1 text-slate-600">
                        Penanda klasifikasi (<code>CONFIDENTIAL</code>, <code>RAHASIA</code>, <code>STRICTLY CONFIDENTIAL</code>, <code>INTERNAL ONLY</code>, <code>DOKUMEN RAHASIA</code>), AWS Keys, Private Keys, Bearer/JWT, dan API Tokens.
                      </p>
                    </div>
                    <div className="rounded-lg border bg-slate-50 p-3">
                      <div className="font-bold text-slate-900">Security Profiles</div>
                      <p className="mt-1 text-slate-600">
                        <code>standard</code> (mask PII, block secret/confidential), <code>restricted</code> (penegakan ketat &amp; masking agresif), <code>monitor</code> (audit observasi). Dapat diatur per aplikasi di menu Applications &amp; API Keys.
                      </p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* SECTION 6: CUSTOM GUARDRAILS & SECURITY TEMPLATES */}
          {activeSection === "custom-guardrails" && (
            <div className="space-y-4">
              <Card>
                <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-3">
                  <div>
                    <CardTitle className="flex items-center gap-2">
                      <FileCode2 className="h-4 w-4 text-blue-600" />
                      6. Custom Guardrails &amp; Security Team Templates
                    </CardTitle>
                    <CardDescription>
                      Panduan lengkap bagi <strong>Tim Security</strong> untuk menambah rule baru lewat Admin Console, menyalin template <code>keyword</code> / <code>regex</code> enterprise, melakukan bulk import JSON, maupun otomasi via REST API &amp; OPA Rego.
                    </CardDescription>
                  </div>
                  {onNavigate && (
                    <Button size="sm" onClick={() => onNavigate("guardrails")}>
                      <ShieldCheck className="h-3.5 w-3.5" /> Buka Menu Guardrails
                    </Button>
                  )}
                </CardHeader>
                <CardContent className="space-y-5 text-xs">
                  <div className="rounded-lg border border-blue-200 bg-blue-50/50 p-3.5">
                    <div className="font-bold text-slate-900">Cakupan Eksekusi Real-Time Custom Guardrails</div>
                    <p className="mt-1 leading-relaxed text-slate-700">
                      Setiap custom rule yang berstatus <strong>AKTIF</strong> langsung dievaluasi secara real-time tanpa restart service pada:
                    </p>
                    <ul className="mt-1.5 list-disc space-y-1 pl-5 text-slate-700">
                      <li><strong>Chat &amp; Inference Input:</strong> Prompt user di End-User Chat Portal dan <code>POST /v1/chat/completions</code>.</li>
                      <li><strong>LLM Output Inspection:</strong> Respons dari model AI (mis. melarang jaminan return atau kebocoran kode internal pada jawaban AI).</li>
                      <li><strong>Deep File &amp; OCR Attachments:</strong> Teks hasil ekstraksi PDF, DOCX, XLSX, PPTX, CSV, source code, gambar OCR, serta payload Base64/Hex/ZIP.</li>
                      <li><strong>Anti-Obfuscation Normalization:</strong> Dijalankan di atas <code>CanonicalText</code> (kebal terhadap zero-width space dan karakter fullwidth Unicode).</li>
                    </ul>
                  </div>

                  <div className="space-y-2">
                    <h4 className="text-sm font-bold text-slate-900">A. Langkah Menambahkan Custom Rule di Admin Panel</h4>
                    <ol className="list-decimal space-y-1.5 pl-5 text-slate-700">
                      <li>Buka menu <strong>Guardrails</strong> → gulir ke panel <strong>4. Custom Guardrail Rules</strong>.</li>
                      <li>Klik salah satu chip di <strong>Quick-Add Template Tim Security</strong> (atau klik <strong>+ Add Custom Rule</strong> untuk aturan baru / <strong>Template JSON / Import</strong> untuk bulk import).</li>
                      <li>
                        Isi parameter berikut sesuai kebijakan:
                        <ul className="mt-1 list-disc space-y-1 pl-5 text-slate-600">
                          <li><code>profile_name</code>: target security profile (<code>standard</code>, <code>restricted</code>, <code>monitor</code>, atau <code>all</code> untuk semua profil).</li>
                          <li><code>direction</code>: <code>input</code> (hanya prompt &amp; file), <code>output</code> (hanya jawaban AI), atau <code>both</code> (keduanya).</li>
                          <li><code>match_type</code>: <code>keyword</code> (case-insensitive substring, otomatis di-escape) atau <code>regex</code> (Python PCRE-style, case-insensitive).</li>
                          <li><code>action</code>: <code>BLOCK</code> (hentikan proses dengan <strong>HTTP 422</strong> &amp; kirim alert ke SIEM) atau <code>MASK</code> (ganti bagian yang cocok menjadi <code>[CATEGORY_01]</code> sebelum diteruskan ke LLM).</li>
                          <li><code>category</code> &amp; <code>severity</code>: kode insiden untuk audit log &amp; SIEM webhook (mis. <code>CONFIDENTIAL_PROJECT</code>, <code>CUSTOMER_CIF</code>; severity <code>low</code>–<code>critical</code>).</li>
                        </ul>
                      </li>
                      <li>Gunakan kotak <strong>Uji Pola Secara Live (Preview Sebelum Disimpan)</strong> di dalam dialog untuk memverifikasi regex tidak error dan melihat hasil masking/blocking sebelum menekan <strong>Save Rule</strong>.</li>
                    </ol>
                  </div>

                  <Separator />

                  <div className="space-y-2">
                    <h4 className="text-sm font-bold text-slate-900">B. Katalog Template Guardrail Tim Security (Siap Pakai)</h4>
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Use Case Keamanan</TableHead>
                          <TableHead>Match / Direction</TableHead>
                          <TableHead>Pattern</TableHead>
                          <TableHead>Category &amp; Action</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody className="text-xs">
                        <TableRow>
                          <TableCell className="font-semibold">Kode Proyek / M&amp;A Rahasia</TableCell>
                          <TableCell className="font-mono">keyword · both</TableCell>
                          <TableCell className="font-mono">Project Garuda</TableCell>
                          <TableCell><Badge variant="destructive">BLOCK</Badge> <code>CONFIDENTIAL_PROJECT</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Nomor Surat / SK / Memo Internal</TableCell>
                          <TableCell className="font-mono">regex · input</TableCell>
                          <TableCell className="font-mono">\b(?:SK|MEMO|NODIN)-[A-Z]&#123;2,6&#125;/\d&#123;2,4&#125;/20\d&#123;2&#125;\b</TableCell>
                          <TableCell><Badge variant="destructive">BLOCK</Badge> <code>INTERNAL_MEMO_ID</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Nomor CIF / ID Nasabah</TableCell>
                          <TableCell className="font-mono">regex · both</TableCell>
                          <TableCell className="font-mono">\bCIF-\d&#123;8,12&#125;\b</TableCell>
                          <TableCell><Badge variant="warning">MASK</Badge> <code>CUSTOMER_CIF</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Database Connection String / DSN</TableCell>
                          <TableCell className="font-mono">regex · both</TableCell>
                          <TableCell className="font-mono">\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql)://[^\s"']+\b</TableCell>
                          <TableCell><Badge variant="destructive">BLOCK</Badge> <code>DB_CONNECTION_STRING</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Hostname / Domain Infrastruktur Internal</TableCell>
                          <TableCell className="font-mono">regex · both</TableCell>
                          <TableCell className="font-mono">\b(?:[a-z0-9-]+\.)+(?:example\.local|corp\.local|internal)\b</TableCell>
                          <TableCell><Badge variant="warning">MASK</Badge> <code>INTERNAL_INFRA_HOST</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Perintah SQL Destruktif</TableCell>
                          <TableCell className="font-mono">regex · both</TableCell>
                          <TableCell className="font-mono">\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b</TableCell>
                          <TableCell><Badge variant="destructive">BLOCK</Badge> <code>DANGEROUS_SQL_COMMAND</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Klaim Jaminan Profit (Compliance)</TableCell>
                          <TableCell className="font-mono">regex · output</TableCell>
                          <TableCell className="font-mono">\b(?:jaminan\s+profit|pasti\s+untung|guaranteed\s+return)\b</TableCell>
                          <TableCell><Badge variant="destructive">BLOCK</Badge> <code>COMPLIANCE_FINANCIAL_CLAIM</code></TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-semibold">Token / Secret Aplikasi Internal</TableCell>
                          <TableCell className="font-mono">regex · both</TableCell>
                          <TableCell className="font-mono">\b(?:acme|corp|int)_(?:live|prod|sec)_[A-Za-z0-9]&#123;16,&#125;\b</TableCell>
                          <TableCell><Badge variant="destructive">BLOCK</Badge> <code>INTERNAL_APP_SECRET</code></TableCell>
                        </TableRow>
                      </TableBody>
                    </Table>
                  </div>

                  <Separator />

                  <div className="space-y-2">
                    <h4 className="text-sm font-bold text-slate-900">C. Template JSON &amp; Otomasi API / GitOps Tim Security</h4>
                    <p className="text-slate-600">
                      Tim Security dapat mengelola aturan secara terotomatisasi dari repository Git / CI pipeline melalui Control Plane REST API (<code>/admin/v1/guardrails/rules</code>) lalu melakukan verifikasi otomatis menggunakan endpoint <code>dry-run</code>:
                    </p>
                    <Tabs defaultValue="rule-json">
                      <TabsList>
                        <TabsTrigger value="rule-json">JSON Payload Template</TabsTrigger>
                        <TabsTrigger value="rule-ps">PowerShell Provision &amp; Dry-Run</TabsTrigger>
                        <TabsTrigger value="rule-curl">curl.exe API Reference</TabsTrigger>
                        <TabsTrigger value="rule-rego">Advanced: OPA Rego Policy</TabsTrigger>
                      </TabsList>
                      <TabsContent value="rule-json">
                        <CodeSnippet
                          id="rule-json"
                          title="Template Payload JSON — POST /admin/v1/guardrails/rules"
                          copiedId={copiedId}
                          onCopy={handleCopy}
                          code={`{
  "profile_name": "standard",
  "name": "Block Customer Account & CIF Exfiltration",
  "direction": "both",
  "match_type": "regex",
  "pattern": "\\\\bCIF-\\\\d{8,12}\\\\b",
  "category": "CUSTOMER_CIF",
  "action": "MASK",
  "severity": "high",
  "enabled": true
}`}
                        />
                      </TabsContent>
                      <TabsContent value="rule-ps">
                        <CodeSnippet
                          id="rule-ps"
                          title="PowerShell — Tambah Rule & Verifikasi Otomatis via Dry-Run"
                          copiedId={copiedId}
                          onCopy={handleCopy}
                          code={`$CpBase = "http://${lanHost}:18488"
$Headers = @{ Authorization = "Bearer adm_dev_local_admin_token_0001" }

# 1. Buat Custom Guardrail Rule baru
$RuleBody = @{
  profile_name = "standard"
  name         = "Block Internal SK Number"
  direction    = "both"
  match_type   = "regex"
  pattern      = "\\b(?:SK|MEMO|NODIN)-[A-Z]{2,6}/\\d{2,4}/20\\d{2}\\b"
  category     = "INTERNAL_MEMO_ID"
  action       = "BLOCK"
  severity     = "high"
  enabled      = $true
} | ConvertTo-Json -Depth 4

$Created = Invoke-RestMethod -Method Post -Uri "$CpBase/admin/v1/guardrails/rules" \`
  -Headers $Headers -ContentType "application/json" -Body $RuleBody
Write-Host "Rule aktif ID:" $Created.id

# 2. Verifikasi via Dry-Run (tanpa menyentuh LLM)
$DryRun = Invoke-RestMethod -Method Post -Uri "$CpBase/admin/v1/guardrails/dry-run" \`
  -Headers $Headers -ContentType "application/json" \`
  -Body (@{ profile = "standard"; text = "Tolong ringkas surat SK-DIR/042/2026" } | ConvertTo-Json)
Write-Host "Decision:" $DryRun.decision "Findings:" ($DryRun.findings | ConvertTo-Json -Compress)`}
                        />
                      </TabsContent>
                      <TabsContent value="rule-curl">
                        <CodeSnippet
                          id="rule-curl"
                          title="Windows curl.exe — CRUD & Dry-Run Custom Guardrails"
                          copiedId={copiedId}
                          onCopy={handleCopy}
                          code={`REM 1. List seluruh custom rules
curl.exe -s http://${lanHost}:18488/admin/v1/guardrails/rules -H "Authorization: Bearer adm_dev_local_admin_token_0001"

REM 2. Uji teks dengan Guardrails Dry-Run
curl.exe -s -X POST http://${lanHost}:18488/admin/v1/guardrails/dry-run ^
  -H "Authorization: Bearer adm_dev_local_admin_token_0001" ^
  -H "Content-Type: application/json" ^
  -d "{\\"profile\\":\\"standard\\",\\"text\\":\\"Cek CIF-20260012345\\"}"`}
                        />
                      </TabsContent>
                      <TabsContent value="rule-rego">
                        <CodeSnippet
                          id="rule-rego"
                          title="OPA Rego Policy Template (Menu Policies — Publish Immutable Version)"
                          copiedId={copiedId}
                          onCopy={handleCopy}
                          code={`# Gunakan Custom Guardrail Rules untuk pola teks/dokumen (keyword/regex).
# Gunakan menu Policies (OPA Rego) bila butuh logika keputusan bertingkat (default-deny).
package guardrails

default decision := "BLOCK"

decision := "BLOCK" if {
    input.mandatory_ok == false
} else := "BLOCK" if {
    some f in input.findings
    f.category in {"CONFIDENTIAL_PROJECT", "INTERNAL_MEMO_ID", "INTERNAL_APP_SECRET"}
} else := "MASK" if {
    count([f | some f in input.findings; f.category == "CUSTOMER_CIF"]) > 0
} else := "ALLOW" if {
    count(input.findings) == 0
}`}
                        />
                      </TabsContent>
                    </Tabs>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* SECTION 7: USER PORTAL & LDAP */}
          {activeSection === "user-ldap" && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Users className="h-4 w-4 text-blue-600" />
                  7. End-User Chat Portal &amp; Autentikasi LDAP / Active Directory
                </CardTitle>
                <CardDescription>
                  Portal khusus pengguna akhir (<code>chat.ai-guardrails.local:18400</code> atau <code>http://{lanHost}:18431</code>) terpisah total dari Admin Console, dilengkapi langkah pemrosesan AI verbose secara real-time (SSE) dan login ganda Local + Corporate LDAP (kompatibel skema Moodle Active Directory).
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 text-xs">
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="space-y-1.5 rounded-lg border bg-slate-50 p-3.5">
                    <div className="font-bold text-slate-900">Mode Autentikasi User Portal</div>
                    <ul className="list-disc space-y-1 pl-4 text-slate-600">
                      <li><strong>Auto (Disarankan)</strong>: Memeriksa akun lokal PostgreSQL terlebih dahulu (PBKDF2-HMAC-SHA256 100.000 iterasi), lalu fallback otomatis ke server LDAP/Active Directory perusahaan.</li>
                      <li><strong>Local User</strong>: Dikelola admin melalui menu <strong>Tenant Settings → Users &amp; LDAP</strong> (contoh akun demo: <code>demo</code> / <code>DemoUser123!</code>).</li>
                      <li><strong>LDAP / Active Directory (Moodle Parity)</strong>: Mendukung URI <code>ldap://host:389</code>, multi-OU contexts dipisahkan titik koma (<code>;</code>), <code>sAMAccountName</code>, <code>Search Subcontexts</code>, serta mapping atribut <code>givenName</code>, <code>sn</code>, <code>userPrincipalName,mail</code>.</li>
                    </ul>
                  </div>
                  <div className="space-y-1.5 rounded-lg border bg-slate-50 p-3.5">
                    <div className="font-bold text-slate-900">Konektivitas Host-Network Container ke LDAP Kantor (<code>ldap.example.local:389</code>)</div>
                    <p className="text-slate-600 leading-relaxed">
                      Seluruh container berjalan dengan <code>network_mode: host</code> pada rentang port terisolasi <code>184xx</code> agar trafik keluar ke server Active Directory kantor (<code>ldap.example.local:389</code>) maupun API LLM cloud berjalan langsung melalui interface jaringan host/WSL2 tanpa hambatan NAT bridge.
                    </p>
                    <p className="text-slate-600">
                      <strong>Verifikasi cepat:</strong> buka <strong>Tenant Settings → Users &amp; LDAP → Test Connection</strong> untuk memeriksa jangkauan TCP, Service Bind, dan konteks pencarian user.
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {/* SECTION 8: MULTI-PROVIDER */}
          {activeSection === "providers" && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bot className="h-4 w-4 text-blue-600" />
                  8. Multi-Provider LLM, Auto-Discovery &amp; Circuit Breaker
                </CardTitle>
                <CardDescription>
                  Sambungkan model OpenAI, Anthropic Claude, Google Gemini, Alibaba Cloud DashScope (Token Plan), hingga vLLM/Ollama on-premise secara dinamis tanpa restart Gateway.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 text-xs">
                <ol className="list-decimal space-y-2 pl-5 text-slate-700">
                  <li>
                    Buka menu <strong>AI Models &amp; Routes</strong> → klik <strong>+ Add Provider</strong>.
                  </li>
                  <li>
                    Pilih tipe protokol (<code>openai_compatible</code>, <code>anthropic</code>, <code>gemini</code>, atau preset <strong>Alibaba Cloud DashScope</strong>), masukkan Base URL &amp; API Key (disimpan terenkripsi AES-256-GCM oleh <code>secretbox</code>).
                  </li>
                  <li>
                    Klik <strong>Discover Models</strong> untuk menarik daftar model aktif langsung dari endpoint provider (<code>/models</code>), lalu pilih model yang ingin di-import sebagai alias gateway (mis. <code>qwen-plus</code>, <code>gpt-4o</code>, <code>claude-sonnet</code>).
                  </li>
                  <li>
                    Atur <strong>Fallback Model Alias</strong> dan <strong>Application Routes</strong> agar aplikasi tertentu diizinkan mengakses alias tertentu.
                  </li>
                  <li>
                    Monitor status circuit breaker dan lakukan reset manual kapan saja di menu <strong>AI Models &amp; Routes</strong> atau <strong>Tenant Settings</strong>.
                  </li>
                </ol>
              </CardContent>
            </Card>
          )}

          {/* SECTION 8: ERRORS & SIEM */}
          {activeSection === "errors-siem" && (
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-blue-600" />
                    9. Referensi Kode Error HTTP &amp; SIEM Webhook
                  </CardTitle>
                  <CardDescription>
                    Standar respons error JSON Gateway serta format event real-time yang dikirim oleh Outbox Dispatcher ke sistem SIEM / SOAR / Slack Anda.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>HTTP</TableHead>
                        <TableHead>Error Code</TableHead>
                        <TableHead>Penyebab &amp; Tindak Lanjut</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className="text-xs">
                      <TableRow>
                        <TableCell className="font-mono font-bold">400</TableCell>
                        <TableCell className="font-mono">invalid_request</TableCell>
                        <TableCell>JSON tidak valid atau <code>stream=true</code> saat buffered streaming dimatikan di Tenant Settings.</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-bold">401</TableCell>
                        <TableCell className="font-mono">invalid_api_key / invalid_signature</TableCell>
                        <TableCell>API key salah, dicabut, kedaluwarsa, atau header HMAC <code>X-Timestamp</code> / <code>X-Signature</code> tidak valid.</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-bold">403</TableCell>
                        <TableCell className="font-mono">forbidden_model / ip_not_allowed</TableCell>
                        <TableCell>Model alias tidak masuk scope route aplikasi/key, atau IP pemanggil di luar CIDR allowlist.</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-bold">413</TableCell>
                        <TableCell className="font-mono">payload_too_large</TableCell>
                        <TableCell>Ukuran body HTTP melebihi batas <code>max_body_bytes</code> tenant.</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-bold text-red-600">422</TableCell>
                        <TableCell className="font-mono">guardrails_blocked / confidential_file_blocked</TableCell>
                        <TableCell>Prompt atau lampiran file mengandung konten Confidential, Secrets, Bulk PII, atau Prompt Injection. Request dihentikan sebelum menyentuh LLM.</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-bold">429</TableCell>
                        <TableCell className="font-mono">rate_limit_exceeded / quota_exceeded</TableCell>
                        <TableCell>Melebihi batas RPM/TPM, kuota harian token, atau batas anggaran bulanan aplikasi.</TableCell>
                      </TableRow>
                      <TableRow>
                        <TableCell className="font-mono font-bold">502 / 503 / 504</TableCell>
                        <TableCell className="font-mono">upstream_error / circuit_open</TableCell>
                        <TableCell>Provider upstream bermasalah, timeout, atau Guardrails/OPA fail-closed saat scanner mandatory tidak sehat.</TableCell>
                      </TableRow>
                    </TableBody>
                  </Table>

                  <CodeSnippet
                    id="siem-payload"
                    title="Contoh Payload SIEM Webhook (topic: security.block) + Verifikasi Header X-Webhook-Signature"
                    copiedId={copiedId}
                    onCopy={handleCopy}
                    code={`// Header dikirim oleh Control Plane Outbox Dispatcher:
// X-Webhook-Event: security.block
// X-Webhook-Signature: sha256=<HEX_HMAC_SHA256_OF_RAW_BODY>

{
  "event": "security.block",
  "request_id": "req_9f2a1d88...",
  "actor": "demo",
  "detected_file_type": "pdf",
  "categories": ["CONFIDENTIAL_DOCUMENT", "ENCODED_SENSITIVE_PAYLOAD"],
  "http_status": 422,
  "timestamp": "2026-12-14T08:30:00Z"
}`}
                  />

                  <div className="flex items-center gap-2 rounded-lg border bg-blue-50/70 px-3.5 py-2.5 text-xs text-slate-700">
                    <Activity className="h-4 w-4 shrink-0 text-blue-600" />
                    <span>
                      Semua event blokir, trace payload ter-sanitasi, dan audit perubahan konfigurasi dapat diinspeksi langsung melalui menu <strong>Request Logs &amp; Traces</strong> dan <strong>Security Events</strong>.
                    </span>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
