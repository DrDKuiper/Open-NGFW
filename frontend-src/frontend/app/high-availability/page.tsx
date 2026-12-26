import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="High Availability" reason="Open-NGFW 0.1.0 has no cluster or state synchronization between two gateways. This page is not in the menu." />;
}
