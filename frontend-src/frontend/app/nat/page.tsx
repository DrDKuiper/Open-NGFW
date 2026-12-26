import { redirect } from "next/navigation";

// Duplicata antiga (outra maquete): a tela única de NAT fica em /firewall/nat.
export default function Page() {
  redirect("/firewall/nat");
}
