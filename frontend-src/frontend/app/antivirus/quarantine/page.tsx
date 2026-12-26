"use client";
import AvHistory from "@/components/AvHistory";

// O Open-NGFW não guarda arquivos em quarentena (o arquivo enviado não é armazenado): esta visão lista as detecções.
export default function Page() {
  return <AvHistory title="Detections" subtitle="Files in which ClamAV found malware. The files themselves are not stored by the panel." onlyInfected />;
}
