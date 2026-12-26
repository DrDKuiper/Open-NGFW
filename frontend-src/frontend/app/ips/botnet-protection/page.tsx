"use client";
import IpsGroup from "@/components/IpsGroup";

// Comando e controle: servidores de botnet conhecidos, impressões JA3 de malware e uso suspeito de DNS.
const CATS = ["emerging-botcc", "emerging-ja3", "emerging-dns", "emerging-hunting"];
export default function Page() {
  return <IpsGroup title="Botnet Protection" subtitle="Rules that detect infected hosts talking to botnet command-and-control servers." categories={CATS} />;
}
