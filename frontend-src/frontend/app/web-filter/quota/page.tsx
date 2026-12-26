import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="Quota & Time" reason="The gateway filters by DNS and has no per-user identity, so it cannot count time or traffic per user. This page is not in the menu." />;
}
