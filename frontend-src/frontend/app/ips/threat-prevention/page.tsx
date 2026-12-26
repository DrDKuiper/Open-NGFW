"use client";
import IpsGroup from "@/components/IpsGroup";

// Todas as categorias de regras ET Open do Suricata, com os alertas recentes de cada uma.
export default function Page() {
  return <IpsGroup title="Threat Prevention" subtitle="All Suricata rule categories (ET Open) and the recent alerts of each one." categories={null} />;
}
