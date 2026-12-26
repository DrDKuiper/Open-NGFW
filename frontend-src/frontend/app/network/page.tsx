import { redirect } from "next/navigation";

// A antiga visão geral de rede era maquete; a entrada do menu leva direto às interfaces reais.
export default function NetworkPage() {
  redirect("/network/interfaces");
}
