import NotAvailable from "@/components/NotAvailable";

export default function Page() {
  return <NotAvailable title="Authentication" reason="The panel uses its own local login (user and password on the gateway). There is no LDAP, RADIUS or SSO. This page is not in the menu." />;
}
