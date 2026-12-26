import { redirect } from "next/navigation";

// A configuração e os alertas ficam na tela única de IPS.
export default function Page() {
  redirect("/ips");
}
