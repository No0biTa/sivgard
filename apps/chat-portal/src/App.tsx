import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Bot,
  Check,
  Copy,
  FileCheck,
  FileWarning,
  Loader2,
  Lock,
  LogOut,
  Menu,
  MessageSquare,
  Paperclip,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";

import { ProcessingStepsPanel } from "@/components/ProcessingStepsPanel";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/textarea";
import {
  ApiError,
  type AttachmentScanMeta,
  type AuthMethodsResponse,
  type ChatConversation,
  type ChatMessage,
  type ChatModelItem,
  type FileInspectResult,
  getUserSessionToken,
  type PipelineStep,
  type PortalUser,
  setUserSessionToken,
  userApi,
} from "@/lib/api";

interface StagedAttachment {
  id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  content_base64: string;
  scanning: boolean;
  scanResult?: FileInspectResult;
  scanError?: string;
}

const STARTER_PROMPTS = [
  {
    title: "Ringkas Kebijakan & Arsitektur",
    prompt: "Bantu saya merangkum poin utama dari arsitektur zero-trust enterprise.",
    tag: "Kebijakan",
  },
  {
    title: "Draft Kode & SQL Aman",
    prompt: "Buatkan contoh query PostgreSQL yang aman dengan parameterized statement untuk audit log.",
    tag: "Engineering",
  },
  {
    title: "Uji Deteksi File Confidential",
    prompt: "Upload dokumen PDF/DOCX/CSV atau gambar di bawah untuk melihat Deep File DLP Guardrails bekerja.",
    tag: "DLP File Check",
  },
];

const SUPPORTED_FORMATS = [
  "PDF",
  "DOCX",
  "XLSX",
  "PPTX",
  "Gambar OCR (PNG/JPG)",
  "TXT / CSV / JSON",
  "ZIP / Base64 Anti-Evasion",
];

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = typeof reader.result === "string" ? reader.result : "";
      const idx = res.indexOf(",");
      resolve(idx >= 0 ? res.slice(idx + 1) : res);
    };
    reader.onerror = () => reject(new Error(`Gagal membaca file ${file.name}`));
    reader.readAsDataURL(file);
  });
}

function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function initialsOf(name: string): string {
  const parts = (name || "U").trim().split(/\s+/);
  if (parts.length >= 2) return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  return (parts[0]?.slice(0, 2) || "U").toUpperCase();
}

function formatLdapDisplay(host: string, port: number): string {
  const cleanHost = (host || "").replace(/^ldaps?:\/\//i, "").replace(/\/+$/, "");
  return `${cleanHost}:${port}`;
}

function renderInlineFormatting(text: string) {
  const tokens = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return (
        <code
          key={i}
          className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[12px] text-slate-800"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return (
        <strong key={i} className="font-semibold text-slate-900">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    return <span key={i}>{tok}</span>;
  });
}

function MessageContent({ content, isUser }: { content: string; isUser?: boolean }) {
  const [copiedCodeIdx, setCopiedCodeIdx] = useState<number | null>(null);
  const segments = content.split(/(```[\s\S]*?```)/g);

  return (
    <div className="space-y-2.5 text-sm leading-relaxed">
      {segments.map((part, idx) => {
        if (part.startsWith("```") && part.endsWith("```")) {
          const langMatch = part.slice(3).match(/^([a-zA-Z0-9_-]+)\n/);
          const lang = langMatch ? langMatch[1] : "code";
          const inner = part.slice(3, -3).replace(/^[a-zA-Z0-9_-]+\n/, "");
          return (
            <div
              key={idx}
              className="overflow-hidden rounded-xl border border-slate-200 bg-slate-50 text-slate-900"
            >
              <div className="flex items-center justify-between border-b border-slate-200 bg-slate-100/80 px-3 py-1.5">
                <span className="font-mono text-[11px] font-medium text-slate-700">{lang}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(inner);
                    setCopiedCodeIdx(idx);
                    setTimeout(() => setCopiedCodeIdx(null), 1400);
                  }}
                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-blue-600 hover:bg-white"
                >
                  {copiedCodeIdx === idx ? (
                    <>
                      <Check className="h-3 w-3" /> Tersalin
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" /> Salin kode
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed text-slate-900">
                <code>{inner}</code>
              </pre>
            </div>
          );
        }

        if (isUser) {
          return (
            <div key={idx} className="whitespace-pre-wrap break-words">
              {part}
            </div>
          );
        }

        const lines = part.split("\n");
        return (
          <div key={idx} className="space-y-1.5 text-slate-800">
            {lines.map((line, li) => {
              const trimmed = line.trim();
              if (!trimmed) return <div key={li} className="h-1" />;
              if (trimmed.startsWith("### ")) {
                return (
                  <h4 key={li} className="pt-1 text-sm font-bold text-slate-900">
                    {renderInlineFormatting(trimmed.slice(4))}
                  </h4>
                );
              }
              if (trimmed.startsWith("## ")) {
                return (
                  <h3 key={li} className="pt-1 text-base font-bold text-slate-900">
                    {renderInlineFormatting(trimmed.slice(3))}
                  </h3>
                );
              }
              if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
                return (
                  <div key={li} className="flex items-start gap-2 pl-1">
                    <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-blue-600" />
                    <span className="break-words">{renderInlineFormatting(trimmed.slice(2))}</span>
                  </div>
                );
              }
              return (
                <p key={li} className="whitespace-pre-wrap break-words">
                  {renderInlineFormatting(line)}
                </p>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}

export default function App() {
  const [authMethods, setAuthMethods] = useState<AuthMethodsResponse | null>(null);
  const [user, setUser] = useState<PortalUser | null>(null);
  const [tenantName, setTenantName] = useState("Enterprise AI Workspace");
  const [booting, setBooting] = useState(true);

  // Login state
  const [loginMode, setLoginMode] = useState<"auto" | "local" | "ldap">("auto");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginErr, setLoginErr] = useState<string | null>(null);

  // Workspace state
  const [models, setModels] = useState<ChatModelItem[]>([]);
  const [selectedModel, setSelectedModel] = useState("");
  const [refreshingModels, setRefreshingModels] = useState(false);
  const [conversations, setConversations] = useState<ChatConversation[]>([]);
  const [convSearch, setConvSearch] = useState("");
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [loadingMsgs, setLoadingMsgs] = useState(false);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  // Composer & Live Verbose Streaming state
  const [prompt, setPrompt] = useState("");
  const [stagedFiles, setStagedFiles] = useState<StagedAttachment[]>([]);
  const [dragActive, setDragActive] = useState(false);
  const [sending, setSending] = useState(false);
  const [pendingUserTurn, setPendingUserTurn] = useState<{
    content: string;
    attachments: { filename: string }[];
  } | null>(null);
  const [liveSteps, setLiveSteps] = useState<PipelineStep[]>([]);
  const [chatErr, setChatErr] = useState<{ message: string; block?: AttachmentScanMeta } | null>(null);
  const [copiedMsgId, setCopiedMsgId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const feedEndRef = useRef<HTMLDivElement | null>(null);

  const docsUrl = useMemo(() => {
    if (typeof window === "undefined") return "http://docs.ai-guardrails.local:18400";
    const host = window.location.hostname;
    if (host.endsWith(".ai-guardrails.local") || host === "ai-guardrails.local") {
      return `${window.location.protocol}//docs.ai-guardrails.local${window.location.port ? `:${window.location.port}` : ""}`;
    }
    return `${window.location.protocol}//${host}:18430/docs`;
  }, []);

  const filteredConversations = useMemo(() => {
    const q = convSearch.trim().toLowerCase();
    if (!q) return conversations;
    return conversations.filter((c) => c.title.toLowerCase().includes(q));
  }, [convSearch, conversations]);

  const refreshModels = useCallback(async () => {
    setRefreshingModels(true);
    try {
      const modRes = await userApi.listModels();
      const availModels = Array.isArray(modRes.data) ? modRes.data : [];
      setModels(availModels);
      setSelectedModel((prev) =>
        availModels.some((m) => m.id === prev) ? prev : availModels[0]?.id || ""
      );
    } catch {
      // Keep current model state on transient network error
    } finally {
      setRefreshingModels(false);
    }
  }, []);

  const loadWorkspace = useCallback(async () => {
    const [meRes, modRes, convRes] = await Promise.all([
      userApi.me(),
      userApi.listModels().catch(() => ({ object: "list", data: [] as ChatModelItem[] })),
      userApi.listConversations(),
    ]);
    setUser(meRes.user);
    setTenantName(meRes.tenant_name || "Enterprise AI Workspace");
    const availModels = Array.isArray(modRes.data) ? modRes.data : [];
    setModels(availModels);
    setSelectedModel((prev) =>
      availModels.some((m) => m.id === prev) ? prev : availModels[0]?.id || ""
    );
    setConversations(convRes.items || []);
    if (convRes.items && convRes.items.length > 0) {
      setActiveConvId((prev) => prev || convRes.items[0].id);
    }
  }, []);

  useEffect(() => {
    if (!user) return;
    const sync = () => {
      if (document.visibilityState === "visible") {
        void refreshModels();
      }
    };
    window.addEventListener("focus", sync);
    document.addEventListener("visibilitychange", sync);
    return () => {
      window.removeEventListener("focus", sync);
      document.removeEventListener("visibilitychange", sync);
    };
  }, [user, refreshModels]);

  useEffect(() => {
    async function init() {
      try {
        const methods = await userApi.authMethods();
        setAuthMethods(methods);
        if (methods.tenant_name) setTenantName(methods.tenant_name);
      } catch {
        // Ignore if unreachable during startup
      }
      if (getUserSessionToken()) {
        try {
          await loadWorkspace();
        } catch {
          setUserSessionToken("");
          setUser(null);
        }
      }
      setBooting(false);
    }
    void init();
  }, [loadWorkspace]);

  useEffect(() => {
    if (!activeConvId || !user) {
      setMessages([]);
      return;
    }
    let cancelled = false;
    setLoadingMsgs(true);
    userApi
      .getMessages(activeConvId)
      .then((res) => {
        if (!cancelled) setMessages(res.items || []);
      })
      .catch(() => {
        if (!cancelled) setMessages([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingMsgs(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeConvId, user]);

  useEffect(() => {
    feedEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, liveSteps.length, chatErr, pendingUserTurn]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    setLoginBusy(true);
    try {
      const res = await userApi.login({
        username: username.trim(),
        password,
        mode: loginMode,
      });
      setUserSessionToken(res.session_token);
      setPassword("");
      await loadWorkspace();
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : "Login gagal");
    } finally {
      setLoginBusy(false);
    }
  }

  async function handleLogout() {
    try {
      await userApi.logout();
    } catch {
      // ignore
    }
    setUserSessionToken("");
    setUser(null);
    setConversations([]);
    setMessages([]);
    setActiveConvId(null);
  }

  async function handleNewChat() {
    setChatErr(null);
    setMobileSidebarOpen(false);
    void refreshModels();
    try {
      const conv = await userApi.createConversation("Percakapan Baru", selectedModel || "auto");
      setConversations((prev) => [conv, ...prev]);
      setActiveConvId(conv.id);
      setMessages([]);
    } catch (err) {
      setChatErr({ message: err instanceof Error ? err.message : "Gagal membuat percakapan baru" });
    }
  }

  async function handleDeleteConv(id: string) {
    try {
      await userApi.deleteConversation(id);
      setConversations((prev) => prev.filter((c) => c.id !== id));
      if (activeConvId === id) {
        setActiveConvId(null);
        setMessages([]);
      }
    } catch (err) {
      setChatErr({ message: err instanceof Error ? err.message : "Gagal menghapus percakapan" });
    }
  }

  async function attachFiles(fileList: FileList | File[]) {
    const files = Array.from(fileList).slice(0, 5 - stagedFiles.length);
    for (const f of files) {
      if (f.size > 10 * 1024 * 1024) {
        setChatErr({ message: `File ${f.name} melebihi batas maksimum 10 MB.` });
        continue;
      }
      const id = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      let b64 = "";
      try {
        b64 = await fileToBase64(f);
      } catch (err) {
        setChatErr({ message: err instanceof Error ? err.message : `Gagal membaca ${f.name}` });
        continue;
      }

      const item: StagedAttachment = {
        id,
        filename: f.name,
        mime_type: f.type || "application/octet-stream",
        size_bytes: f.size,
        content_base64: b64,
        scanning: true,
      };
      setStagedFiles((prev) => [...prev, item]);

      userApi
        .inspectFile({
          filename: f.name,
          mime_type: f.type || "application/octet-stream",
          content_base64: b64,
        })
        .then((res) => {
          setStagedFiles((prev) =>
            prev.map((s) => (s.id === id ? { ...s, scanning: false, scanResult: res } : s))
          );
        })
        .catch((err) => {
          setStagedFiles((prev) =>
            prev.map((s) =>
              s.id === id
                ? { ...s, scanning: false, scanError: err instanceof Error ? err.message : "Scan gagal" }
                : s
            )
          );
        });
    }
  }

  async function handleSend() {
    if (sending) return;
    const trimmed = prompt.trim();
    if (!trimmed && stagedFiles.length === 0) return;
    if (!selectedModel) {
      setChatErr({
        message: "Tidak ada model aktif di AI Registry. Aktifkan minimal satu model di Admin Console.",
      });
      return;
    }

    setChatErr(null);
    setSending(true);

    const payloadAttachments = stagedFiles.map((f) => ({
      filename: f.filename,
      mime_type: f.mime_type,
      content_base64: f.content_base64,
    }));

    setPendingUserTurn({
      content: trimmed,
      attachments: stagedFiles.map((f) => ({ filename: f.filename })),
    });
    setLiveSteps([
      {
        id: "init_stream",
        title: "Menghubungkan ke AI Gateway...",
        status: "running",
        duration_ms: 0,
        detail: "Menginisialisasi sesi aman dan antrean Guardrails...",
      },
    ]);
    setPrompt("");
    setStagedFiles([]);

    try {
      let targetConvId = activeConvId;
      if (!targetConvId) {
        const title = trimmed ? trimmed.slice(0, 48) : payloadAttachments[0]?.filename || "Percakapan Baru";
        const conv = await userApi.createConversation(title, selectedModel);
        setConversations((prev) => [conv, ...prev]);
        setActiveConvId(conv.id);
        targetConvId = conv.id;
      }

      await userApi.sendMessageStream(
        targetConvId,
        {
          model: selectedModel,
          content: trimmed,
          attachments: payloadAttachments,
        },
        {
          onStep: (step) => {
            setLiveSteps((prev) => {
              const filtered = prev.filter((s) => s.id !== "init_stream");
              const idx = filtered.findIndex((s) => s.id === step.id);
              if (idx >= 0) {
                const next = [...filtered];
                next[idx] = step;
                return next;
              }
              return [...filtered, step];
            });
          },
          onDone: (data) => {
            setMessages((prev) => [...prev, data.user_message, data.assistant_message]);
            setPendingUserTurn(null);
            setLiveSteps([]);
          },
          onBlocked: (data) => {
            const msg = data.error?.message || "Permintaan dihentikan oleh AI Guardrails.";
            setChatErr({ message: msg, block: data.guardrails_block });
            if (data.user_message && data.assistant_message) {
              setMessages((prev) => [...prev, data.user_message!, data.assistant_message!]);
            }
            setPendingUserTurn(null);
            setLiveSteps([]);
          },
          onError: (msg) => {
            setChatErr({ message: msg });
            setPendingUserTurn(null);
            setLiveSteps([]);
          },
        }
      );
    } catch (err) {
      if (err instanceof ApiError) {
        setChatErr({ message: err.message, block: err.guardrailsBlock });
      } else {
        setChatErr({ message: err instanceof Error ? err.message : "Gagal mengirim pesan" });
      }
      setPendingUserTurn(null);
      setLiveSteps([]);
    } finally {
      setSending(false);
    }
  }

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50">
        <div className="flex items-center gap-2.5 rounded-full border border-slate-200 bg-white px-5 py-2.5 text-sm font-medium text-slate-700 shadow-sm">
          <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
          Memuat Enterprise AI Workspace...
        </div>
      </div>
    );
  }

  /* ------------------------------------------------------------------------ */
  /* Login View (Clean Solid Blue & Slate)                                    */
  /* ------------------------------------------------------------------------ */
  if (!user) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-slate-50 px-4 py-10">
        <div className="w-full max-w-md space-y-6">
          <div className="flex flex-col items-center space-y-2 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-blue-600 text-white shadow-sm">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div className="flex items-center gap-2">
              <h1 className="text-2xl font-bold tracking-tight text-slate-900">Enterprise AI Workspace</h1>
              {authMethods?.environment && (
                <Badge variant="success" className="font-mono text-[10px] uppercase">
                  {authMethods.environment}
                </Badge>
              )}
            </div>
            <p className="text-xs leading-relaxed text-slate-500">
              {tenantName} · Asisten AI aman dengan Deep File DLP &amp; Step-by-Step Trace
            </p>
          </div>

          <Card className="border-slate-200 bg-white shadow-sm">
            <CardHeader className="pb-4">
              <CardTitle className="text-base text-slate-900">Masuk ke AI Workspace</CardTitle>
              <CardDescription className="text-slate-500">
                Gunakan akun lokal portal atau akun direktori perusahaan (LDAP).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-3 gap-1 rounded-lg bg-slate-100 p-1">
                {(
                  [
                    { key: "auto", label: "Auto" },
                    { key: "local", label: "Local User" },
                    { key: "ldap", label: "LDAP" },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.key}
                    type="button"
                    disabled={m.key === "ldap" && authMethods ? !authMethods.ldap_enabled : false}
                    onClick={() => setLoginMode(m.key)}
                    className={`rounded-md px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                      loginMode === m.key
                        ? "bg-white text-blue-700 shadow-xs"
                        : "text-slate-600 hover:text-slate-900 disabled:opacity-40"
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>

              {loginErr && (
                <Alert variant="destructive">
                  <AlertDescription className="text-xs">{loginErr}</AlertDescription>
                </Alert>
              )}

              <form onSubmit={(e) => void handleLogin(e)} className="space-y-3.5">
                <div className="space-y-1.5">
                  <Label htmlFor="login-username" className="text-slate-700">
                    Username / Email
                  </Label>
                  <Input
                    id="login-username"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={loginMode === "ldap" ? "nama.anda atau user@domain" : "demo"}
                    className="border-slate-200 bg-white text-slate-900 placeholder:text-slate-400 focus-visible:ring-blue-600"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="login-password" className="text-slate-700">
                    Password
                  </Label>
                  <Input
                    id="login-password"
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="border-slate-200 bg-white text-slate-900 placeholder:text-slate-400 focus-visible:ring-blue-600"
                    required
                  />
                </div>
                <Button
                  type="submit"
                  className="w-full bg-blue-600 font-semibold text-white hover:bg-blue-700"
                  disabled={loginBusy}
                >
                  {loginBusy ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Memverifikasi...
                    </>
                  ) : (
                    <>
                      <Lock className="h-4 w-4" />
                      Masuk ke Workspace
                    </>
                  )}
                </Button>
              </form>

              <Separator className="bg-slate-200" />

              <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600">
                <div className="flex items-center justify-between">
                  <span>Akun Demo Lokal:</span>
                  <code className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono font-medium text-blue-700">
                    demo / DemoUser123!
                  </code>
                </div>
                <div className="flex items-center justify-between">
                  <span>Server LDAP Korporat:</span>
                  <code className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono font-medium text-slate-800">
                    {authMethods?.ldap_enabled
                      ? formatLdapDisplay(authMethods.ldap_host, authMethods.ldap_port)
                      : "Disabled"}
                  </code>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    );
  }

  /* ------------------------------------------------------------------------ */
  /* Chat Workspace View (Clean Solid Blue & White/Slate)                     */
  /* ------------------------------------------------------------------------ */
  return (
    <div className="flex h-screen overflow-hidden bg-white text-slate-900">
      {/* Mobile Sidebar Backdrop */}
      {mobileSidebarOpen && (
        <div
          className="fixed inset-0 z-20 bg-slate-900/20 backdrop-blur-[1px] lg:hidden"
          onClick={() => setMobileSidebarOpen(false)}
        />
      )}

      {/* Left Conversations Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-30 flex w-72 shrink-0 flex-col border-r border-slate-200 bg-slate-50 transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileSidebarOpen ? "translate-x-0 shadow-xl" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between gap-2.5 px-4 py-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-blue-600 text-white shadow-xs">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-sm font-bold tracking-tight text-slate-900">AI Workspace</div>
              <div className="truncate text-[11px] text-slate-500">{tenantName}</div>
            </div>
          </div>
          <Button
            size="icon"
            variant="ghost"
            className="lg:hidden"
            onClick={() => setMobileSidebarOpen(false)}
          >
            <X className="h-4 w-4" />
          </Button>
        </div>

        <div className="space-y-2.5 px-3 pb-3">
          <Button
            className="w-full justify-start rounded-lg bg-blue-600 font-semibold text-white shadow-xs hover:bg-blue-700"
            onClick={() => void handleNewChat()}
          >
            <Plus className="h-4 w-4" />
            Percakapan Baru
          </Button>

          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <Input
              value={convSearch}
              onChange={(e) => setConvSearch(e.target.value)}
              placeholder="Cari riwayat chat..."
              className="h-8 rounded-lg border-slate-200 bg-white pl-8 text-xs text-slate-900 placeholder:text-slate-400"
            />
          </div>
        </div>

        <Separator className="bg-slate-200" />

        <div className="flex-1 space-y-1 overflow-y-auto p-2.5">
          {filteredConversations.length === 0 ? (
            <div className="px-2 py-8 text-center text-xs text-slate-500">
              {convSearch.trim()
                ? "Percakapan tidak ditemukan."
                : "Belum ada percakapan. Klik Percakapan Baru atau ketik pesan di bawah."}
            </div>
          ) : (
            filteredConversations.map((c) => {
              const active = c.id === activeConvId;
              return (
                <div
                  key={c.id}
                  onClick={() => {
                    setChatErr(null);
                    setActiveConvId(c.id);
                    setMobileSidebarOpen(false);
                  }}
                  className={`group flex cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs transition-colors ${
                    active
                      ? "border border-blue-200 bg-blue-50 font-semibold text-blue-700"
                      : "text-slate-700 hover:bg-slate-100 hover:text-slate-900"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <MessageSquare
                      className={`h-3.5 w-3.5 shrink-0 ${active ? "text-blue-600" : "text-slate-400"}`}
                    />
                    <span className="truncate">{c.title}</span>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleDeleteConv(c.id);
                    }}
                    className="rounded-md p-1 text-slate-400 opacity-0 transition-opacity hover:bg-red-50 hover:text-red-600 group-hover:opacity-100"
                    title="Hapus percakapan"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
              );
            })
          )}
        </div>

        <Separator className="bg-slate-200" />

        <div className="space-y-2.5 p-3">
          <a
            href={docsUrl}
            target="_blank"
            rel="noreferrer"
            className="flex w-full items-center justify-between rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100"
          >
            <span className="flex items-center gap-2">
              <BookOpen className="h-3.5 w-3.5 text-blue-600" />
              Docs &amp; Panduan API
            </span>
            <span className="font-mono text-[10px] text-blue-600">Guide ↗</span>
          </a>

          <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white p-2">
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-blue-600 text-xs font-bold text-white">
                {initialsOf(user.display_name || user.username)}
              </div>
              <div className="min-w-0">
                <div className="truncate text-xs font-semibold text-slate-900">{user.display_name}</div>
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-mono text-[10px] text-slate-500">{user.username}</span>
                  <Badge variant="success" className="px-1.5 py-0 text-[9px] uppercase">
                    {user.auth_source}
                  </Badge>
                </div>
              </div>
            </div>
            <Button
              size="icon"
              variant="ghost"
              className="h-8 w-8 text-slate-500 hover:bg-red-50 hover:text-red-600"
              onClick={() => void handleLogout()}
              title="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        </div>
      </aside>

      {/* Main Chat Panel */}
      <div className="flex min-w-0 flex-1 flex-col bg-white">
        {/* Top Bar */}
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-slate-200 bg-white px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <Button
              size="icon"
              variant="ghost"
              className="lg:hidden"
              onClick={() => setMobileSidebarOpen(true)}
            >
              <Menu className="h-5 w-5 text-slate-700" />
            </Button>
            <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1">
              <Sparkles className="h-3.5 w-3.5 text-blue-600" />
              <Label className="hidden text-xs font-medium text-slate-600 sm:inline">Model:</Label>
              <Select
                wrapperClassName="w-48"
                className="h-7 border-0 bg-transparent px-1 text-xs font-semibold text-slate-900 shadow-none focus-visible:ring-0"
                value={selectedModel}
                onChange={(e) => setSelectedModel(e.target.value)}
              >
                {models.length === 0 ? (
                  <option value="">Tidak ada model aktif</option>
                ) : (
                  models.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.id}
                    </option>
                  ))
                )}
              </Select>
              <button
                type="button"
                onClick={() => void refreshModels()}
                disabled={refreshingModels}
                title="Sinkronkan daftar model aktif dari AI Registry"
                className="inline-flex h-6 w-6 items-center justify-center rounded text-slate-500 transition-colors hover:bg-white hover:text-blue-600 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${refreshingModels ? "animate-spin text-blue-600" : ""}`} />
              </button>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Badge variant="success" className="gap-1.5 rounded-full px-3 py-1 font-medium">
              <ShieldCheck className="h-3.5 w-3.5 text-blue-600" />
              <span className="hidden md:inline">AI Guardrails • Deep File DLP Aktif</span>
              <span className="md:hidden">DLP Aktif</span>
            </Badge>
          </div>
        </header>

        {/* Scrollable Message Feed */}
        <main className="flex-1 overflow-y-auto px-4 py-6 sm:px-8">
          <div className="mx-auto max-w-3xl space-y-5">
            {loadingMsgs ? (
              <div className="flex items-center justify-center py-14 text-xs text-slate-500">
                <Loader2 className="mr-2 h-4 w-4 animate-spin text-blue-600" /> Memuat riwayat percakapan...
              </div>
            ) : messages.length === 0 && !pendingUserTurn ? (
              <div className="space-y-6 py-8">
                <div className="space-y-3 text-center">
                  <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-blue-600 text-white shadow-sm">
                    <Sparkles className="h-6 w-6" />
                  </div>
                  <h2 className="text-2xl font-bold tracking-tight text-slate-900">
                    Halo, {user.display_name}! Ada yang bisa dibantu?
                  </h2>
                  <p className="mx-auto max-w-xl text-xs leading-relaxed text-slate-600">
                    Setiap percakapan menampilkan <strong>langkah proses AI secara real-time</strong> (pemeriksaan file, masking PII, evaluasi OPA, inferensi LLM, dan verifikasi anti-kebocoran output).
                  </p>
                  <div className="flex flex-wrap items-center justify-center gap-1.5 pt-1">
                    {SUPPORTED_FORMATS.map((fmt) => (
                      <span
                        key={fmt}
                        className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-[10px] font-medium text-slate-700"
                      >
                        {fmt}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-3">
                  {STARTER_PROMPTS.map((sp) => (
                    <button
                      key={sp.title}
                      type="button"
                      onClick={() => setPrompt(sp.prompt)}
                      className="group rounded-xl border border-slate-200 bg-white p-4 text-left shadow-xs transition-all hover:border-blue-300 hover:bg-blue-50/40 hover:shadow-sm"
                    >
                      <span className="inline-block rounded-full bg-blue-50 px-2 py-0.5 text-[10px] font-semibold text-blue-700">
                        {sp.tag}
                      </span>
                      <div className="mt-2 text-xs font-bold text-slate-900 group-hover:text-blue-700">
                        {sp.title}
                      </div>
                      <div className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-slate-600">
                        {sp.prompt}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((m) => {
                const isUser = m.role === "user";
                const isBlocked = m.guardrails_status === "BLOCK";
                const isMasked = m.guardrails_status === "MASK";
                const savedSteps = m.guardrails_detail?.processing_steps;

                return (
                  <div
                    key={m.id}
                    className={`flex gap-3 ${isUser ? "justify-end" : "justify-start"}`}
                  >
                    {!isUser && (
                      <div
                        className={`mt-1 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl shadow-2xs ${
                          isBlocked
                            ? "border border-red-200 bg-red-50 text-red-600"
                            : "bg-blue-600 text-white"
                        }`}
                      >
                        {isBlocked ? <ShieldAlert className="h-4 w-4" /> : <Bot className="h-4 w-4" />}
                      </div>
                    )}

                    <div
                      className={`max-w-[85%] space-y-2.5 rounded-2xl border px-4 py-3 shadow-xs ${
                        isBlocked && !isUser
                          ? "border-red-200 bg-red-50/60 text-slate-900"
                          : isUser
                          ? isBlocked
                            ? "border-red-300 bg-red-50 text-red-900"
                            : "border-transparent bg-blue-600 text-white"
                          : "border-slate-200 bg-white text-slate-800"
                      }`}
                    >
                      {!isUser && savedSteps && savedSteps.length > 0 && (
                        <ProcessingStepsPanel steps={savedSteps} totalLatencyMs={m.latency_ms} />
                      )}

                      {m.attachments && m.attachments.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pb-0.5">
                          {m.attachments.map((att, i) => (
                            <span
                              key={i}
                              className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-0.5 font-mono text-[10px] ${
                                att.decision === "BLOCK"
                                  ? "border-red-300 bg-red-100 text-red-800"
                                  : isUser
                                  ? "border-white/30 bg-white/15 text-white"
                                  : "border-slate-200 bg-slate-50 text-slate-700"
                              }`}
                            >
                              {att.decision === "BLOCK" ? (
                                <FileWarning className="h-3 w-3" />
                              ) : (
                                <FileCheck className="h-3 w-3" />
                              )}
                              <span>{att.filename}</span>
                              <span className="opacity-80">[{att.detected_file_type}]</span>
                              {att.decoding_layers?.length > 0 && (
                                <span className="opacity-80">({att.decoding_layers.join("→")})</span>
                              )}
                            </span>
                          ))}
                        </div>
                      )}

                      {m.content && <MessageContent content={m.content} isUser={isUser && !isBlocked} />}

                      {!isUser && (
                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2 text-[10px] text-slate-500">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {isBlocked && (
                              <Badge variant="destructive" className="text-[9px]">
                                BLOCKED — Dihentikan Sebelum LLM
                              </Badge>
                            )}
                            {isMasked && (
                              <Badge variant="warning" className="text-[9px]">
                                PII Masked Otomatis
                              </Badge>
                            )}
                            {!isBlocked && !isMasked && (
                              <Badge variant="success" className="text-[9px]">
                                Guardrails Clean
                              </Badge>
                            )}
                            {m.latency_ms > 0 && <span>{m.latency_ms} ms</span>}
                            {m.total_tokens > 0 && <span>· {m.total_tokens} tokens</span>}
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard.writeText(m.content);
                              setCopiedMsgId(m.id);
                              setTimeout(() => setCopiedMsgId(null), 1500);
                            }}
                            className="inline-flex items-center gap-1 font-medium text-blue-600 hover:text-blue-700"
                          >
                            {copiedMsgId === m.id ? (
                              <>
                                <Check className="h-3 w-3" /> Tersalin
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3" /> Salin
                              </>
                            )}
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })
            )}

            {/* Optimistic In-Flight Turn + Live Verbose AI Thinking Steps */}
            {pendingUserTurn && (
              <>
                <div className="flex justify-end gap-3">
                  <div className="max-w-[85%] space-y-2 rounded-2xl bg-blue-600 px-4 py-3 text-white shadow-xs">
                    {pendingUserTurn.attachments.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {pendingUserTurn.attachments.map((a, i) => (
                          <span
                            key={i}
                            className="inline-flex items-center gap-1 rounded-lg border border-white/30 bg-white/15 px-2 py-0.5 font-mono text-[10px]"
                          >
                            <FileCheck className="h-3 w-3" /> {a.filename}
                          </span>
                        ))}
                      </div>
                    )}
                    {pendingUserTurn.content && (
                      <div className="whitespace-pre-wrap text-sm">{pendingUserTurn.content}</div>
                    )}
                  </div>
                </div>

                <div className="flex justify-start gap-3">
                  <div className="mt-1 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-blue-600 text-white shadow-2xs">
                    <Bot className="h-4 w-4 animate-pulse" />
                  </div>
                  <div className="w-full max-w-[85%] space-y-2">
                    <ProcessingStepsPanel steps={liveSteps} isLive />
                  </div>
                </div>
              </>
            )}

            {chatErr && (
              <Alert variant="destructive" className="rounded-xl border-red-200 bg-red-50">
                <AlertTriangle className="mb-1 mr-2 inline h-4 w-4 text-red-600" />
                <AlertTitle className="inline text-red-900">
                  {chatErr.block ? "Konten Confidential / Restricted Terdeteksi — Proses Dihentikan" : "Permintaan Gagal"}
                </AlertTitle>
                <AlertDescription className="mt-1.5 space-y-1.5 text-xs text-red-800">
                  <div>{chatErr.message}</div>
                  {chatErr.block && (
                    <div className="flex flex-wrap gap-1.5 pt-1 font-mono text-[11px]">
                      <Badge variant="outline">File: {chatErr.block.filename}</Badge>
                      <Badge variant="outline">Detected: {chatErr.block.detected_file_type}</Badge>
                      {chatErr.block.spoofed_extension && (
                        <Badge variant="destructive">Spoofed Extension</Badge>
                      )}
                      {chatErr.block.decoding_layers?.length > 0 && (
                        <Badge variant="outline">
                          Decoded: {chatErr.block.decoding_layers.join(" → ")}
                        </Badge>
                      )}
                      {chatErr.block.categories?.map((cat) => (
                        <Badge key={cat} variant="destructive">
                          {cat}
                        </Badge>
                      ))}
                    </div>
                  )}
                </AlertDescription>
              </Alert>
            )}
            <div ref={feedEndRef} />
          </div>
        </main>

        {/* Bottom Composer + Drag-and-Drop File Guard */}
        <footer
          className={`shrink-0 border-t border-slate-200 bg-white px-4 py-3 sm:px-8 ${
            dragActive ? "bg-blue-50/70 ring-2 ring-inset ring-blue-500" : ""
          }`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            if (e.dataTransfer.files?.length) {
              void attachFiles(e.dataTransfer.files);
            }
          }}
        >
          <div className="mx-auto max-w-3xl space-y-2.5">
            {stagedFiles.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {stagedFiles.map((f) => {
                  const res = f.scanResult;
                  const blocked = res?.decision === "BLOCK";
                  const masked = res?.decision === "MASK";
                  return (
                    <div
                      key={f.id}
                      className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs ${
                        blocked
                          ? "border-red-300 bg-red-50 text-red-800"
                          : masked
                          ? "border-amber-300 bg-amber-50 text-amber-900"
                          : "border-blue-200 bg-blue-50/60 text-blue-900"
                      }`}
                    >
                      {f.scanning ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin text-blue-600" />
                      ) : blocked ? (
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-red-600" />
                      ) : (
                        <FileCheck className="h-3.5 w-3.5 shrink-0 text-blue-600" />
                      )}
                      <div className="min-w-0">
                        <div className="max-w-[180px] truncate font-medium">{f.filename}</div>
                        <div className="font-mono text-[10px] opacity-85">
                          {f.scanning
                            ? "Memeriksa file..."
                            : f.scanError
                            ? f.scanError
                            : blocked
                            ? `BLOCKED (${res?.detected_file_type}: ${res?.findings.map((x) => x.category).join(", ")})`
                            : `${res?.decision} · ${res?.detected_file_type}${
                                res?.decoding_layers?.length ? ` (${res.decoding_layers.join("→")})` : ""
                              } · ${fmtSize(f.size_bytes)}`}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setStagedFiles((prev) => prev.filter((x) => x.id !== f.id))}
                        className="rounded-md p-0.5 hover:bg-slate-200/70"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            <div className="flex items-end gap-2 rounded-xl border border-slate-300 bg-white p-1.5 shadow-2xs focus-within:border-blue-500 focus-within:ring-2 focus-within:ring-blue-100">
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  if (e.target.files?.length) {
                    void attachFiles(e.target.files);
                    e.target.value = "";
                  }
                }}
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="h-10 w-10 shrink-0 rounded-lg text-slate-500 hover:bg-blue-50 hover:text-blue-600"
                onClick={() => fileInputRef.current?.click()}
                disabled={stagedFiles.length >= 5 || sending}
                title="Upload atau drop file apa pun (maks. 10 MB)"
              >
                <Paperclip className="h-4 w-4" />
              </Button>
              <Textarea
                rows={2}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void handleSend();
                  }
                }}
                placeholder="Tanyakan apa saja atau drag & drop dokumen/gambar/kode di sini (Enter untuk kirim)..."
                className="min-h-[42px] max-h-40 resize-none border-0 bg-transparent px-1 py-2 text-slate-900 shadow-none placeholder:text-slate-400 focus-visible:ring-0"
              />
              <Button
                type="button"
                className="h-10 shrink-0 rounded-lg bg-blue-600 px-4 text-white shadow-2xs hover:bg-blue-700"
                disabled={sending || !selectedModel || (!prompt.trim() && stagedFiles.length === 0)}
                onClick={() => void handleSend()}
              >
                {sending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
              </Button>
            </div>
            <div className="flex items-center justify-between px-1 text-[11px] text-slate-500">
              <span>
                Lampiran dipindai otomatis oleh Deep File DLP (termasuk Base64, Hex, ZIP, dan OCR gambar).
              </span>
              <span className="hidden font-mono sm:inline">Maks. 10 MB / file</span>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
