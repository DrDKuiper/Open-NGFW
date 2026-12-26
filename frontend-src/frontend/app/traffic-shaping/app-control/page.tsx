import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="Application control" reason="Open-NGFW has no layer-7 inspection engine, so it cannot recognize applications. The profiles in the backend would have no effect. This page is not in the menu." />;
}
