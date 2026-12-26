"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ClipboardCheck, Download, Loader2, Play, Power } from "lucide-react";
import { Button } from "@/components/ui/button";
import { http } from "@/lib/http";
import { errText } from "@/lib/engines";
import { runAction, useFirewall } from "@/lib/firewall";
import { useI18n } from "@/lib/i18n";

// Situação das regras no gateway: aplicar (com confirmação em 5 min), validar, exportar e desligar.
export default function PolicyBar() {
  const { t, locale } = useI18n();
  const { fw, reload } = useFirewall();
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState("");
  const [off, setOff] = useState(false);
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(i); }, []);
  const act = async (id: string) => {
    setBusy(id); setMsg(null); setOff(false);
    const r = await runAction(id).catch(() => null);
    setMsg(r ? { ok: r.ok, text: r.summary } : { ok: false, text: t("The gateway did not answer in time. Check the state again in a moment.") });
    await reload(); setBusy("");
  };
  const save = async () => {
    try {
      const d = await http<{ ruleset: string }>("/firewall/export-ruleset");
      const url = URL.createObjectURL(new Blob([d.ruleset], { type: "text/plain" }));
      const a = document.createElement("a"); a.href = url; a.download = "gatekeeper.nft"; a.click(); URL.revokeObjectURL(url);
    } catch (e) { setMsg({ ok: false, text: errText(e) }); }
  };
  if (!fw) return null;
  const left = fw.pending ? Math.max(0, Math.round(fw.pending.deadline - now / 1000)) : 0;
  const good = fw.applied && !fw.changed && !fw.pending;
  const text = fw.pending ? t("Rules applied, waiting for confirmation. Check that the network works; without confirmation in {s} s everything goes back to how it was.", { s: left })
    : !fw.applied ? t("These rules are registered but not applied to the gateway yet: today they neither allow nor block traffic.")
    : fw.changed ? t("There are changes that are not on the gateway yet. The rules applied on {when} are still in effect.", { when: new Date(fw.at ?? 0).toLocaleString(locale) })
    : t("Rules in effect and routing on since {when}.", { when: new Date(fw.at ?? 0).toLocaleString(locale) });
  const spin = (id: string, icon: React.ReactNode) => (busy === id ? <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin motion-reduce:animate-none" /> : icon);
  return (
    <div role={fw.pending ? "alert" : undefined} className={`flex flex-col gap-3 rounded-md border px-4 py-3 text-sm lg:flex-row lg:items-center ${good ? "border-emerald-600/30 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200" : "border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200"}`}>
      <p className="flex-1">{text}{msg && <span role="status" className={`mt-1 block break-words font-medium ${msg.ok ? "text-emerald-800 dark:text-emerald-300" : "text-rose-700 dark:text-rose-300"}`}>{msg.text}</span>}</p>
      <div className="flex flex-wrap gap-2 text-foreground">
        {fw.pending ? (
          <><Button size="sm" disabled={!!busy} onClick={() => act("fw-confirm")}>{spin("fw-confirm", null)}{t("Confirm")}</Button><Button size="sm" variant="outline" disabled={!!busy} onClick={() => act("fw-rollback")}>{t("Undo now")}</Button></>
        ) : (
          <>
            {!good && <Button size="sm" disabled={!!busy} onClick={() => act("fw-apply")}>{spin("fw-apply", <Play className="mr-2 h-3.5 w-3.5" />)}{t("Apply to the gateway")}</Button>}
            <Button size="sm" variant="outline" disabled={!!busy} onClick={() => act("fw-check")}>{spin("fw-check", <ClipboardCheck className="mr-2 h-3.5 w-3.5" />)}{t("Validate")}</Button>
            <Button size="sm" variant="outline" onClick={save}><Download className="mr-2 h-3.5 w-3.5" />{t("Export")}</Button>
            {fw.applied && (off ? <><Button size="sm" variant="destructive" disabled={!!busy} onClick={() => act("fw-off")}>{t("Stop routing now")}</Button><Button size="sm" variant="outline" onClick={() => setOff(false)}>{t("Cancel")}</Button></>
              : <Button size="sm" variant="outline" disabled={!!busy} onClick={() => setOff(true)}><Power className="mr-2 h-3.5 w-3.5" />{t("Turn off gateway")}</Button>)}
          </>
        )}
      </div>
    </div>
  );
}

// Aviso curto para as páginas cujo efeito depende das regras aplicadas. Some quando está tudo em vigor.
export function FirewallNote() {
  const { t } = useI18n();
  const { fw } = useFirewall(30_000);
  if (!fw || (fw.applied && !fw.changed)) return null;
  return <div role="note" className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200">{fw.applied ? t("There are changes here or in the rules that are not on the gateway yet.") : t("This only takes effect after the firewall rules are applied to the gateway.")} <Link href="/firewall/rules" className="underline underline-offset-2">{t("Open rules")}</Link></div>;
}
