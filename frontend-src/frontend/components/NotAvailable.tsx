"use client";

import { Card, CardContent } from "@/components/ui/card";
import { useI18n } from "@/lib/i18n";

// Tela de módulos que o Open-NGFW não implementa: diz isso claramente em vez de mostrar dados de exemplo.
export default function NotAvailable({ title, reason }: { title: string; reason: string }) {
  const { t } = useI18n();
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">{t(title)}</h1>
      <Card><CardContent className="p-8 text-center">
        <p className="text-base font-medium">{t("Not implemented")}</p>
        <p className="mx-auto mt-2 max-w-xl text-sm text-muted-foreground">{t(reason)}</p>
      </CardContent></Card>
    </div>
  );
}
