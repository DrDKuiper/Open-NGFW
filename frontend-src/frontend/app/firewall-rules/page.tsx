import { redirect } from "next/navigation";

// Duplicata antiga (outra maquete): a tela única de regras fica em /firewall/rules.
export default function Page() {
  redirect("/firewall/rules");
}
