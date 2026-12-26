import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="VPN clients" reason="Open-NGFW has no VPN engine, so there are no connected clients to show. This page is not in the menu." />;
}
