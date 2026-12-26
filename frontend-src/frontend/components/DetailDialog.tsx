"use client";

import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { IntelDetails } from "@/components/IpIntel";
import { useI18n } from "@/lib/i18n";

export type Fact = [label: string, value: React.ReactNode, wide?: boolean];
export type End = { ip?: string | null; port?: number | null; action?: React.ReactNode };

// Janela de detalhe de um registro: os campos lado a lado no alto e, abaixo, origem e destino em duas colunas.
export default function DetailDialog({ title, tone = "", facts, source, destination, actions, children, onClose }: {
  title: React.ReactNode; tone?: string; facts: Fact[]; source?: End; destination?: End; actions?: React.ReactNode; children?: React.ReactNode; onClose: () => void;
}) {
  const { t } = useI18n();
  const ends = ([["Source", source], ["Destination", destination]] as [string, End | undefined][]).filter((x): x is [string, End] => !!x[1]?.ip && x[1].ip !== "-");
  const rows = facts.filter(([, v]) => v !== "" && v !== null && v !== undefined);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="max-h-[92vh] w-[calc(100vw-2rem)] max-w-5xl gap-5 overflow-y-auto rounded-lg p-5 sm:p-7">
        <DialogHeader><DialogTitle className={`pr-8 text-left text-lg leading-snug ${tone}`}>{title}</DialogTitle></DialogHeader>
        <dl className="grid grid-cols-2 gap-x-8 gap-y-4 md:grid-cols-4">
          {rows.map(([k, v, wide]) => <div key={k} className={`min-w-0 ${wide ? "col-span-2 md:col-span-4" : ""}`}><dt className="text-xs text-muted-foreground">{t(k)}</dt><dd className="mt-0.5 break-words text-sm font-medium [overflow-wrap:anywhere]">{v}</dd></div>)}
        </dl>
        {ends.length > 0 && <div className={`grid items-start gap-4 ${ends.length > 1 ? "md:grid-cols-2" : ""}`}>{ends.map(([k, e]) => <IntelDetails key={k} ip={e.ip as string} port={e.port} title={k} action={e.action} />)}</div>}
        {children}
        {actions && <div className="flex flex-wrap items-center justify-end gap-2">{actions}</div>}
      </DialogContent>
    </Dialog>
  );
}
