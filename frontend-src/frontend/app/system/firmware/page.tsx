"use client";

import { useEffect, useState } from "react";
import { Card, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/crud";
import { useI18n } from "@/lib/i18n";

type V = { os: string | null; kernel: string; hostname: string; components: { name: string; version: string | null; data: { label: string; at: string } | null }[] };

// Versões instaladas no gateway (lidas no servidor). Atualizações do sistema são feitas pelo apt do Ubuntu.
export default function VersionsPage() {
  const { t, locale } = useI18n();
  const [v, setV] = useState<V | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => { fetch("/intel/versions", { cache: "no-store" }).then((r) => (r.ok ? r.json() : Promise.reject())).then(setV).catch(() => setErr(true)); }, []);
  return (
    <div className="space-y-6">
      <PageHeader title={t("Versions")} subtitle={t("What is installed on this gateway and how fresh the signature databases are.")} />
      {err && <p role="alert" className="text-sm text-rose-600">{t("Could not read the versions.")}</p>}
      <Card><CardContent className="p-0">
        <div className="relative overflow-x-auto"><table className="w-full text-sm">
          <thead><tr className="border-b border-border text-left text-xs text-muted-foreground"><th className="px-6 py-2.5 font-medium">{t("Component")}</th><th className="px-3 py-2.5 font-medium">{t("Version")}</th><th className="px-6 py-2.5 font-medium">{t("Data")}</th></tr></thead>
          <tbody className="divide-y divide-border">
            {v && <tr><td className="px-6 py-2.5 font-medium">{t("Operating system")}</td><td className="px-3 py-2.5">{v.os ?? "—"}</td><td className="px-6 py-2.5 text-muted-foreground">{t("kernel")} {v.kernel}</td></tr>}
            {v?.components.map((c) => (
              <tr key={c.name}><td className="px-6 py-2.5 font-medium">{t(c.name)}</td><td className="px-3 py-2.5 font-mono text-xs">{c.version ?? <span className="text-muted-foreground">{t("not installed")}</span>}</td>
                <td className="px-6 py-2.5 text-muted-foreground">{c.data ? `${t(c.data.label)}: ${new Date(c.data.at).toLocaleString(locale)}` : "—"}</td></tr>
            ))}
          </tbody>
        </table></div>
        {!v && !err && <p className="px-6 py-10 text-center text-sm text-muted-foreground">{t("Loading…")}</p>}
      </CardContent></Card>
      <p className="text-sm text-muted-foreground">{t("System packages (Suricata, Unbound, ClamAV, kernel) are updated with apt, as root. ClamAV signatures are updated by freshclam; ET Open rules by suricata-update.")}</p>
    </div>
  );
}
