"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw, Upload } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import WebAntivirus from "@/components/WebAntivirus";
import { Alerts, PageHeader } from "@/components/crud";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

type Status = { settings: { enabled: boolean; max_file_mb: number }; engine: { engine_reachable: boolean; version: string | null; detail?: string }; max_scan_bytes: number };
type Item = { time: string; name: string; size: number; result: "clean" | "infected" | "error"; signature: string | null };
const kb = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

export default function AntivirusPage() {
  const { t } = useI18n();
  const [st, setSt] = useState<Status | null>(null);
  const [hist, setHist] = useState<Item[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [maxMb, setMaxMb] = useState("25");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [result, setResult] = useState<Item | null>(null);
  const [scanning, setScanning] = useState(false);
  const file = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const s = await http<Status>("/antivirus/status");
      setSt(s); setEnabled(s.settings.enabled); setMaxMb(String(s.settings.max_file_mb));
      setHist(await http<Item[]>("/antivirus/history")); setError("");
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const save = async () => {
    setError(""); setNotice("");
    try { await http("/antivirus/settings", { method: "POST", body: JSON.stringify({ enabled, max_file_mb: Number(maxMb) }) }); setNotice(t("Settings saved")); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };

  const scan = async () => {
    const f = file.current?.files?.[0];
    if (!f) return;
    setScanning(true); setResult(null); setError("");
    try {
      const res = await fetch(`/api/antivirus/scan?name=${encodeURIComponent(f.name)}`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: await f.arrayBuffer() });
      const data = await res.json().catch(() => null);
      if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
      setResult(data); await load();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setScanning(false); }
  };

  const badge = (r: Item["result"]) => r === "clean" ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400" : r === "infected" ? "bg-rose-500/15 text-rose-600 dark:text-rose-400" : "bg-amber-500/15 text-amber-700 dark:text-amber-400";
  const label = (r: Item["result"]) => (r === "clean" ? t("Clean") : r === "infected" ? t("Infected") : t("Error"));

  return (
    <div className="space-y-6">
      <PageHeader title={t("Antivirus")} subtitle={t("File scanning with ClamAV.")}>
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="mr-2 h-3.5 w-3.5" />{t("Refresh")}</Button>
      </PageHeader>
      <Alerts error={error} notice={notice} />

      <WebAntivirus />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        {[
          [t("Engine (ClamAV)"), st ? (st.engine.engine_reachable ? t("Reachable") : t("Unreachable")) : "—"],
          [t("Version"), st?.engine.version || "—"],
          [t("Size limit"), st ? `${st.settings.max_file_mb} MB` : "—"],
        ].map(([k, v]) => <Card key={k}><CardContent className="p-5"><p className="text-sm text-muted-foreground">{k}</p><p className="mt-1 truncate text-lg font-semibold" title={v}>{v}</p></CardContent></Card>)}
      </div>
      {st && !st.engine.engine_reachable && <div role="alert" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-300">{t("ClamAV is not reachable from this service, so scans will fail until clamd is running on the gateway.")}</div>}

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Scan a file")}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <div className="flex min-w-0 flex-wrap items-center gap-3">
            <Input ref={file} type="file" className="w-full min-w-0 max-w-sm" aria-label={t("File to scan")} />
            <Button onClick={scan} disabled={scanning || !enabled}><Upload className="mr-2 h-3.5 w-3.5" />{scanning ? t("Scanning…") : t("Scan")}</Button>
          </div>
          {result && <p role="status" className={`text-sm ${result.result === "clean" ? "text-emerald-700 dark:text-emerald-400" : "text-rose-600 dark:text-rose-400"}`}>{result.name || t("File")}: {label(result.result)}{result.signature ? ` (${result.signature})` : ""}</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Settings")}</CardTitle></CardHeader>
        <CardContent className="flex flex-wrap items-end gap-6">
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />{t("Antivirus enabled")}</label>
          <div className="grid gap-1.5"><Label htmlFor="av-mb">{t("Maximum file size (MB, up to 25)")}</Label><Input id="av-mb" className="w-28" inputMode="numeric" value={maxMb} onChange={(e) => setMaxMb(e.target.value.replace(/\D/g, ""))} /></div>
          <Button onClick={save}>{t("Save")}</Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Scan history")}</CardTitle></CardHeader>
        <CardContent className="p-0">
          <div className="relative overflow-x-auto">
            <table className="w-full min-w-[560px] text-sm">
              <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="px-4 py-2.5 font-medium">{t("Time")}</th><th className="px-3 py-2.5 font-medium">{t("File")}</th><th className="px-3 py-2.5 font-medium">{t("Size")}</th><th className="px-3 py-2.5 font-medium">{t("Result")}</th><th className="px-4 py-2.5 font-medium">{t("Signature")}</th></tr></thead>
              <tbody className="divide-y divide-border">
                {hist.map((h, i) => (
                  <tr key={i}><td className="whitespace-nowrap px-4 py-2.5 text-muted-foreground">{h.time.replace("T", " ").slice(0, 19)}</td><td className="max-w-[260px] truncate px-3 py-2.5">{h.name || "—"}</td><td className="px-3 py-2.5 tabular-nums">{kb(h.size)}</td>
                    <td className="px-3 py-2.5"><Badge variant="outline" className={`border-transparent ${badge(h.result)}`}>{label(h.result)}</Badge></td><td className="px-4 py-2.5">{h.signature || "—"}</td></tr>
                ))}
              </tbody>
            </table>
            {hist.length === 0 && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("No scans yet.")}</p>}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
