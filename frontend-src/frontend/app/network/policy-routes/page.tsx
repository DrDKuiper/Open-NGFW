import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="Policy Routes" reason="Open-NGFW has no policy-based routing (routing by source, port or application). Use static routes and SD-WAN gateway groups. This page is not in the menu." />;
}
