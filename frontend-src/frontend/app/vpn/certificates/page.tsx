import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="Certificates" reason="Open-NGFW has no certificate authority or certificate store. This page is not in the menu." />;
}
