import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="User groups" reason="The panel has a single administrator account; Open-NGFW 0.1.0 has no groups or roles. This page is not in the menu." />;
}
