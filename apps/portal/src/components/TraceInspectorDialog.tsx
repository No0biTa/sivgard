import { useEffect, useState } from "react";
import { AlertTriangle, Check, Copy, Loader2 } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type RequestTraceDetail } from "@/lib/api";

interface TraceInspectorDialogProps {
  requestId: string | null;
  onClose: () => void;
}

function decisionVariant(decision?: string): "success" | "warning" | "destructive" | "secondary" {
  if (!decision) return "secondary";
  if (decision === "ALLOW") return "success";
  if (decision === "MASK") return "warning";
  if (decision === "BLOCK" || decision.startsWith("ERROR")) return "destructive";
  return "secondary";
}

function CopyJsonButton({ value }: { value: unknown }) {
  const [copied, setCopied] = useState(false);
  if (value === undefined || value === null) return null;
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      onClick={() => {
        void navigator.clipboard.writeText(JSON.stringify(value, null, 2));
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }}
    >
      {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "Copied" : "Copy JSON"}
    </Button>
  );
}

export function TraceInspectorDialog({ requestId, onClose }: TraceInspectorDialogProps) {
  const [trace, setTrace] = useState<RequestTraceDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!requestId) {
      setTrace(null);
      setError(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .getRequestTrace(requestId)
      .then((res) => {
        if (!cancelled) setTrace(res);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed loading request trace");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [requestId]);

  return (
    <Dialog open={Boolean(requestId)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-5xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2">
            <span>Request Trace Inspector</span>
            {requestId && (
              <code className="rounded bg-muted px-2 py-0.5 font-mono text-xs">{requestId}</code>
            )}
          </DialogTitle>
          <DialogDescription>
            Timeline eksekusi, sanitized payload ke provider, dan sanitized feedback dari provider (zero raw PII/secrets).
          </DialogDescription>
        </DialogHeader>

        {loading && (
          <div className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" />
            Memuat trace detail...
          </div>
        )}

        {error && (
          <Alert variant="destructive">
            <AlertTriangle className="mb-1 mr-2 inline h-4 w-4" />
            <AlertTitle className="inline">Gagal memuat trace</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {trace && !loading && (
          <div className="space-y-4">
            {/* Summary strip */}
            <div className="grid gap-3 rounded-lg border bg-muted/30 p-3 text-xs md:grid-cols-4">
              <div>
                <div className="text-muted-foreground">App / Model</div>
                <div className="mt-0.5 font-medium">
                  {trace.request.app_slug || "-"} →{" "}
                  <span className="font-mono">{trace.request.model_alias}</span>
                </div>
                <div className="font-mono text-[11px] text-muted-foreground">
                  {trace.provider_slug ? `${trace.provider_slug} / ${trace.upstream_model || "-"}` : "Not routed to provider"}
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">Gateway Status</div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5">
                  <Badge
                    variant={
                      trace.request.http_status === 200
                        ? "success"
                        : trace.request.http_status === 422
                          ? "destructive"
                          : "warning"
                    }
                  >
                    HTTP {trace.request.http_status}
                  </Badge>
                  <Badge variant="outline">{trace.request.status}</Badge>
                  <Badge variant="outline">{trace.request.duration_ms} ms</Badge>
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">Guardrails & Policy</div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5">
                  <Badge variant={decisionVariant(trace.input_decision)}>
                    In: {trace.input_decision || "-"}
                  </Badge>
                  <Badge variant={decisionVariant(trace.output_decision)}>
                    Out: {trace.output_decision || "-"}
                  </Badge>
                  <Badge variant="outline">{trace.request.policy_version}</Badge>
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">Tokens & Provider HTTP</div>
                <div className="mt-0.5 font-medium">
                  {trace.total_tokens} tok ({trace.prompt_tokens} in / {trace.completion_tokens} out)
                </div>
                <div className="text-[11px] text-muted-foreground">
                  Provider HTTP: {trace.provider_http_status || "-"} · {trace.provider_ms} ms
                </div>
              </div>
            </div>

            {(trace.error_code || trace.error_message) && (
              <Alert variant="destructive">
                <AlertTriangle className="mb-1 mr-2 inline h-4 w-4" />
                <AlertTitle className="inline">{trace.error_code || "Error"}</AlertTitle>
                <AlertDescription>{trace.error_message}</AlertDescription>
              </Alert>
            )}

            <Tabs defaultValue="payloads">
              <TabsList>
                <TabsTrigger value="payloads">Provider Payloads (Sanitized)</TabsTrigger>
                <TabsTrigger value="timeline">Stage Timeline ({trace.timeline.length})</TabsTrigger>
                <TabsTrigger value="events">Security Events ({trace.security_events.length})</TabsTrigger>
              </TabsList>

              <TabsContent value="payloads" className="space-y-4">
                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="space-y-2 rounded-lg border p-3">
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="text-sm font-semibold">Sent to Provider (Sanitized)</div>
                        <div className="text-xs text-muted-foreground">
                          Payload setelah Input Guardrails & OPA sebelum dikirim ke upstream LLM
                        </div>
                      </div>
                      <CopyJsonButton value={trace.provider_request_json} />
                    </div>
                    {trace.provider_request_json ? (
                      <pre className="max-h-96 overflow-auto rounded-md bg-slate-950 p-3 text-xs text-slate-100">
                        {JSON.stringify(trace.provider_request_json, null, 2)}
                      </pre>
                    ) : (
                      <div className="rounded-md border border-dashed p-4 text-xs text-muted-foreground">
                        Tidak ada payload dikirim ke provider (request diblok sebelum provider atau capture dimatikan di Settings).
                      </div>
                    )}
                  </div>

                  <div className="space-y-2 rounded-lg border p-3">
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="text-sm font-semibold">Feedback from Provider (Sanitized)</div>
                        <div className="text-xs text-muted-foreground">
                          Respons provider setelah Output Guardrails & OPA redaction
                        </div>
                      </div>
                      <CopyJsonButton value={trace.provider_response_json} />
                    </div>
                    {trace.provider_response_json ? (
                      <pre className="max-h-96 overflow-auto rounded-md bg-slate-950 p-3 text-xs text-slate-100">
                        {JSON.stringify(trace.provider_response_json, null, 2)}
                      </pre>
                    ) : (
                      <div className="rounded-md border border-dashed p-4 text-xs text-muted-foreground">
                        Tidak ada respons dari provider untuk request ini.
                      </div>
                    )}
                  </div>
                </div>
              </TabsContent>

              <TabsContent value="timeline" className="space-y-3">
                <div className="flex flex-wrap gap-2 text-xs">
                  <Badge variant="outline">Input Guardrails: {trace.input_guardrails_ms} ms</Badge>
                  <Badge variant="outline">OPA Input: {trace.opa_input_ms} ms</Badge>
                  <Badge variant="outline">Provider: {trace.provider_ms} ms</Badge>
                  <Badge variant="outline">Output Guardrails: {trace.output_guardrails_ms} ms</Badge>
                  <Badge variant="outline">OPA Output: {trace.opa_output_ms} ms</Badge>
                </div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Stage</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Duration</TableHead>
                      <TableHead>Detail</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {trace.timeline.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="text-center text-xs text-muted-foreground">
                          Belum ada stage timeline tercatat untuk request ini.
                        </TableCell>
                      </TableRow>
                    ) : (
                      trace.timeline.map((step, i) => (
                        <TableRow key={`${step.step}-${i}`}>
                          <TableCell className="font-mono text-xs">{step.step}</TableCell>
                          <TableCell>
                            <Badge variant={decisionVariant(step.status)}>{step.status}</Badge>
                          </TableCell>
                          <TableCell className="text-xs">{step.duration_ms} ms</TableCell>
                          <TableCell className="text-xs text-muted-foreground">{step.detail || "-"}</TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </TabsContent>

              <TabsContent value="events">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Direction</TableHead>
                      <TableHead>Category</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Scanner</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {trace.security_events.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="text-center text-xs text-muted-foreground">
                          Tidak ada security findings pada request ini.
                        </TableCell>
                      </TableRow>
                    ) : (
                      trace.security_events.map((ev) => (
                        <TableRow key={ev.id}>
                          <TableCell>
                            <Badge variant="outline">{ev.direction}</Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{ev.category}</TableCell>
                          <TableCell>
                            <Badge variant={ev.severity === "critical" || ev.severity === "high" ? "destructive" : "warning"}>
                              {ev.severity}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge variant={ev.action === "BLOCK" ? "destructive" : "warning"}>{ev.action}</Badge>
                          </TableCell>
                          <TableCell className="text-xs">
                            {ev.scanner_id} ({ev.scanner_version})
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </TabsContent>
            </Tabs>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
