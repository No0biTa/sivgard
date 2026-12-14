import { useEffect, useState } from "react";
import { Loader2, Search, Sparkles } from "lucide-react";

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
import { api, type DiscoveredModel, type ProviderItem } from "@/lib/api";

interface DiscoverModelsDialogProps {
  provider: ProviderItem | null;
  onClose: () => void;
  onImported: (msg: string) => Promise<void>;
}

export function DiscoverModelsDialog({
  provider,
  onClose,
  onImported,
}: DiscoverModelsDialogProps) {
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [models, setModels] = useState<DiscoveredModel[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [aliasPrefix, setAliasPrefix] = useState("");
  const [bindDefaultApp, setBindDefaultApp] = useState(true);

  useEffect(() => {
    if (!provider) {
      setModels([]);
      setSelected([]);
      setError(null);
      setInfo(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setInfo(null);
    api
      .discoverModels({ provider_id: provider.id })
      .then((res) => {
        if (cancelled) return;
        if (!res.ok) {
          setError(`${res.message} (${res.target_url})`);
          setModels([]);
          return;
        }
        setModels(res.models || []);
        setSelected((res.models || []).slice(0, 10).map((m) => m.id));
        setInfo(`Ditemukan ${res.models?.length || 0} model dari ${res.target_url} (${res.latency_ms} ms).`);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Failed discovering models");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [provider]);

  const filtered = models.filter((m) => m.id.toLowerCase().includes(search.toLowerCase()));

  function toggleModel(id: string) {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function handleImport() {
    if (!provider || selected.length === 0) return;
    setImporting(true);
    setError(null);
    try {
      const prefix = aliasPrefix.trim();
      const payload = selected.map((id) => ({
        model_alias: prefix ? `${prefix}${id}` : id,
        upstream_model: id,
        residency: provider.residency || "global",
      }));
      const res = await api.importProviderModels(provider.id, {
        bind_default_app: bindDefaultApp,
        models: payload,
      });
      await onImported(
        `Berhasil import ${res.imported} model dari ${provider.slug} (${res.skipped} dilewati karena sudah ada).`
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Import models failed");
    } finally {
      setImporting(false);
    }
  }

  return (
    <Dialog open={Boolean(provider)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-primary" />
            Auto-Discover Models: {provider?.slug}
          </DialogTitle>
          <DialogDescription>
            Mengambil daftar model langsung dari endpoint provider untuk di-import sekali klik ke AI Models &amp; App Routes.
          </DialogDescription>
        </DialogHeader>

        {loading && (
          <div className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" />
            Menghubungi endpoint /models provider...
          </div>
        )}

        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {info && !loading && (
          <div className="text-xs text-muted-foreground">{info}</div>
        )}

        {!loading && models.length > 0 && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1">
                <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
                <Input
                  className="h-8 pl-8 text-xs"
                  placeholder="Cari model (mis. qwen, coder, max, flash)..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setSelected(filtered.map((m) => m.id))}
              >
                Select All ({filtered.length})
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={() => setSelected([])}>
                Clear
              </Button>
            </div>

            <div className="max-h-60 space-y-1 overflow-y-auto rounded-md border p-2">
              {filtered.map((m) => (
                <div
                  key={m.id}
                  onClick={() => toggleModel(m.id)}
                  className="flex cursor-pointer items-center justify-between rounded px-2 py-1.5 text-xs hover:bg-muted/50"
                >
                  <span className="flex items-center gap-2">
                    <Checkbox
                      checked={selected.includes(m.id)}
                      onCheckedChange={() => toggleModel(m.id)}
                      onClick={(e) => e.stopPropagation()}
                    />
                    <span className="font-mono">{m.id}</span>
                  </span>
                  {m.owned_by && <Badge variant="outline">{m.owned_by}</Badge>}
                </div>
              ))}
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <Input
                className="h-9 text-xs"
                value={aliasPrefix}
                onChange={(e) => setAliasPrefix(e.target.value)}
                placeholder="Optional alias prefix (e.g. alibaba/)"
              />
              <div
                onClick={() => setBindDefaultApp(!bindDefaultApp)}
                className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground"
              >
                <Checkbox
                  checked={bindDefaultApp}
                  onCheckedChange={setBindDefaultApp}
                  onClick={(e) => e.stopPropagation()}
                />
                <span>Otomatis izinkan aplikasi utama mengakses model terpilih</span>
              </div>
            </div>
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            Close
          </Button>
          {models.length > 0 && (
            <Button
              type="button"
              disabled={importing || selected.length === 0}
              onClick={() => void handleImport()}
            >
              {importing ? "Importing..." : `Import ${selected.length} Selected Model(s)`}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
