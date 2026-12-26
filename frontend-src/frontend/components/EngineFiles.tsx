"use client";

import { useState } from "react";
import { FileCode } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { http } from "@/lib/http";
import { useI18n } from "@/lib/i18n";

// Gera os arquivos de configuração dos motores (Suricata/Unbound) e mostra o início de cada um.
// Aplicar no gateway é feito pelo auxiliar privilegiado, nunca por esta tela.
export default function EngineFiles({ files }: { files: { name: string; label: string }[] }) {
  const { t } = useI18n();
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState<{ name: string; content: string; total_lines: number; truncated: boolean } | null>(null);

  const generate = async () => {
    setBusy(true); setError(""); setMsg("");
    try {
      const r = await http<{ files: { name: string; bytes: number }[] }>("/engines/generate", { method: "POST" });
      setMsg(t("Files generated: {n}", { n: r.files.length }));
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const preview = async (name: string) => {
    setError("");
    try { setShown(await http(`/engines/preview?name=${encodeURIComponent(name)}`)); } catch (e) { setShown(null); setError(e instanceof Error ? e.message : String(e)); }
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{t("Engine configuration files")}</CardTitle>
        <p className="text-xs text-muted-foreground">{t("Generated from the settings above. The gateway helper installs and reloads them; this page never restarts a service.")}</p>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={generate} disabled={busy}><FileCode className="mr-2 h-3.5 w-3.5" />{busy ? t("Generating…") : t("Generate files")}</Button>
          {files.map((f) => <Button key={f.name} size="sm" variant="outline" onClick={() => preview(f.name)}>{f.label}</Button>)}
        </div>
        {msg && <p role="status" className="text-sm text-emerald-700 dark:text-emerald-400">{msg}</p>}
        {error && <p role="alert" className="text-sm text-rose-600 dark:text-rose-400">{error}</p>}
        {shown && (
          <div>
            <p className="mb-1 text-xs text-muted-foreground">{shown.name} · {t("{n} lines", { n: shown.total_lines })}{shown.truncated ? ` · ${t("showing the first 80")}` : ""}</p>
            <pre className="max-h-80 overflow-auto rounded-md bg-muted p-3 text-xs leading-relaxed">{shown.content}</pre>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
