import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="SSL VPN" reason="Open-NGFW has no VPN engine: tunnels are only recorded on the VPN page. This page is not in the menu." />;
}
