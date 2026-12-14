const SESSION_KEY = "ai_workspace_user_session";

export function getUserSessionToken(): string {
  return localStorage.getItem(SESSION_KEY) || "";
}

export function setUserSessionToken(token: string): void {
  if (!token) {
    localStorage.removeItem(SESSION_KEY);
  } else {
    localStorage.setItem(SESSION_KEY, token);
  }
}

export interface AuthMethodsResponse {
  tenant_name: string;
  environment: string;
  local_enabled: boolean;
  ldap_enabled: boolean;
  ldap_host: string;
  ldap_port: number;
}

export interface PortalUser {
  id: string;
  tenant_id: string;
  username: string;
  email: string;
  display_name: string;
  auth_source: "local" | "ldap";
  role: string;
  status: string;
}

export interface ChatModelItem {
  id: string;
  owned_by: string;
}

export interface ChatConversation {
  id: string;
  title: string;
  model_alias: string;
  created_at: string;
  updated_at: string;
}

export interface AttachmentScanMeta {
  filename: string;
  detected_file_type: string;
  spoofed_extension: boolean;
  decoding_layers: string[];
  decision: "ALLOW" | "MASK" | "BLOCK";
  categories: string[];
  extracted_chars: number;
}

export interface PipelineStep {
  id: string;
  title: string;
  status: "running" | "done" | "warning" | "blocked" | "error";
  duration_ms: number;
  detail: string;
  meta?: Record<string, unknown>;
}

export interface ChatMessage {
  id: string;
  conversation_id: string;
  role: "user" | "assistant" | "system";
  content: string;
  attachments?: AttachmentScanMeta[];
  guardrails_status: string;
  guardrails_detail?: Record<string, unknown> & {
    processing_steps?: PipelineStep[];
    model?: string;
    provider_slug?: string;
    upstream_model?: string;
    input_decision?: string;
    output_decision?: string;
  };
  request_id?: string;
  latency_ms: number;
  total_tokens: number;
  created_at: string;
}

export interface FileInspectResult {
  decision: "ALLOW" | "MASK" | "BLOCK";
  detected_file_type: string;
  declared_extension: string;
  spoofed_extension: boolean;
  decoding_layers: string[];
  findings: { category: string; severity: string; scanner: string; confidence: number }[];
  extracted_chars: number;
  duration_ms: number;
}

export class ApiError extends Error {
  status: number;
  code: string;
  guardrailsBlock?: AttachmentScanMeta;

  constructor(status: number, code: string, message: string, guardrailsBlock?: AttachmentScanMeta) {
    super(message);
    this.status = status;
    this.code = code;
    this.guardrailsBlock = guardrailsBlock;
  }
}

async function userFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getUserSessionToken();
  const res = await fetch(`/api${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && path !== "/auth/login") {
      setUserSessionToken("");
    }
    throw new ApiError(
      res.status,
      data?.error?.code || "request_failed",
      data?.error?.message || `HTTP ${res.status}`,
      data?.guardrails_block
    );
  }
  return data as T;
}

export const userApi = {
  authMethods: () => userFetch<AuthMethodsResponse>("/auth/methods"),
  login: (payload: { username: string; password: string; mode: "auto" | "local" | "ldap" }) =>
    userFetch<{ session_token: string; expires_at: string; user: PortalUser }>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  logout: () => userFetch<{ status: string }>("/auth/logout", { method: "POST" }),
  me: () => userFetch<{ user: PortalUser; tenant_name: string }>("/auth/me"),
  listModels: () => userFetch<{ object: string; data: ChatModelItem[] }>("/models"),
  listConversations: () => userFetch<{ items: ChatConversation[] }>("/conversations"),
  createConversation: (title: string, model_alias: string) =>
    userFetch<ChatConversation>("/conversations", {
      method: "POST",
      body: JSON.stringify({ title, model_alias }),
    }),
  getMessages: (conversationId: string) =>
    userFetch<{ items: ChatMessage[] }>(`/conversations/${conversationId}/messages`),
  deleteConversation: (conversationId: string) =>
    userFetch<{ status: string }>(`/conversations/${conversationId}`, { method: "DELETE" }),
  inspectFile: (payload: { filename: string; mime_type: string; content_base64: string }) =>
    userFetch<FileInspectResult>("/files/inspect", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  sendMessage: (
    conversationId: string,
    payload: {
      model: string;
      content: string;
      attachments: { filename: string; mime_type: string; content_base64: string }[];
    }
  ) =>
    userFetch<{
      user_message: ChatMessage;
      assistant_message: ChatMessage;
      attachments: AttachmentScanMeta[];
      processing_steps?: PipelineStep[];
    }>(`/conversations/${conversationId}/messages`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  sendMessageStream: async (
    conversationId: string,
    payload: {
      model: string;
      content: string;
      attachments: { filename: string; mime_type: string; content_base64: string }[];
    },
    callbacks: {
      onStep: (step: PipelineStep) => void;
      onDone: (data: {
        user_message: ChatMessage;
        assistant_message: ChatMessage;
        attachments: AttachmentScanMeta[];
        processing_steps?: PipelineStep[];
        request_id?: string;
      }) => void;
      onBlocked: (data: {
        error?: { code?: string; message?: string };
        guardrails_block?: AttachmentScanMeta;
        processing_steps?: PipelineStep[];
        user_message?: ChatMessage;
        assistant_message?: ChatMessage;
        request_id?: string;
      }) => void;
      onError: (message: string, steps?: PipelineStep[]) => void;
    }
  ): Promise<void> => {
    const token = getUserSessionToken();
    const res = await fetch(`/api/conversations/${conversationId}/messages/stream`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(payload),
    });

    if (!res.ok || !res.body) {
      const data = await res.json().catch(() => ({}));
      if (res.status === 401) {
        setUserSessionToken("");
      }
      throw new ApiError(
        res.status,
        data?.error?.code || "request_failed",
        data?.error?.message || `HTTP ${res.status}`,
        data?.guardrails_block
      );
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let terminalHandled = false;

    const dispatchEvent = (rawBlock: string) => {
      const lines = rawBlock.replace(/\r\n/g, "\n").split("\n");
      let eventName = "message";
      const dataLines: string[] = [];
      for (const line of lines) {
        if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }
      if (dataLines.length === 0) return;
      const jsonStr = dataLines.join("\n");
      let parsed: any;
      try {
        parsed = JSON.parse(jsonStr);
      } catch {
        return;
      }

      if (eventName === "step") {
        callbacks.onStep(parsed as PipelineStep);
      } else if (eventName === "done") {
        terminalHandled = true;
        callbacks.onDone(parsed);
      } else if (eventName === "blocked") {
        terminalHandled = true;
        callbacks.onBlocked(parsed);
      } else if (eventName === "error") {
        terminalHandled = true;
        callbacks.onError(parsed?.error?.message || "Pemrosesan AI gagal", parsed?.processing_steps);
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (value) {
        buffer += decoder.decode(value, { stream: !done });
        const normalized = buffer.replace(/\r\n/g, "\n");
        const parts = normalized.split("\n\n");
        buffer = parts.pop() || "";
        for (const block of parts) {
          if (block.trim()) dispatchEvent(block);
        }
      }
      if (done) {
        if (buffer.trim()) dispatchEvent(buffer);
        break;
      }
    }

    if (!terminalHandled) {
      callbacks.onError("Koneksi streaming terputus sebelum respons selesai.");
    }
  },
};
