"use client";

import { BASE } from "@/lib/base";
import { useEffect, useState } from "react";
import { ShieldCheck, UserRound } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/crud";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";

type Tls = { custom: boolean; names: string[]; valid_to: string; ca_fingerprint: string };
type Me = { user: string | null; via: string; expires_at?: string | null };

// A conta real do painel (login próprio do frontend). A lista de administradores do backend é fixa no código
// (admin/operator de exemplo) e não controla nenhum acesso, por isso não é mostrada.
export default function AdminsPage() {
  const { t, locale } = useI18n();
  const [me, setMe] = useState<Me | null>(null);
  const [tls, setTls] = useState<Tls | null>(null);
  useEffect(() => { fetch("/intel/tls", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then(setTls).catch(() => {}); }, []);
  useEffect(() => { fetch("/auth/me", { cache: "no-store" }).then((r) => r.json()).then(setMe).catch(() => {}); }, []);
  return (
    <div className="space-y-6">
      <PageHeader title={t("User Management")} subtitle={t("Who can open this panel.")} />
      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">{t("Administrator account")}</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-full bg-primary/10 text-primary"><UserRound className="h-5 w-5" /></span>
            <div><p className="font-medium">{me?.user ?? "—"}</p><p className="text-sm text-muted-foreground">{t("Full access")} · {me?.via === "session" && me.expires_at ? t("this session ends {when}", { when: new Date(me.expires_at).toLocaleString(locale) }) : t("signed in")}</p></div>
          </div>
          <p className="text-sm text-muted-foreground">{t("The panel has one local account. To change the user or password, edit OPEN_NGFW_UI_USER and OPEN_NGFW_UI_PASSWORD in /opt/open-ngfw/run/frontend.env on the gateway (as root) and restart ngfw-frontend. All open sessions end when the password changes.")}</p>
        </CardContent>
      </Card>
      {tls && (
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">{t("HTTPS certificate")}</CardTitle></CardHeader>
          <CardContent className="space-y-3 text-sm">
            <p>{t("Valid for {names} until {when}.", { names: tls.names.join(", "), when: new Date(tls.valid_to).toLocaleDateString(locale) })} {tls.custom ? t("Certificate supplied by you; renew it before the end.") : t("Renewed automatically.")}</p>
            {!tls.custom && <>
              <p className="text-muted-foreground">{t("To remove the browser warning, install the gateway's authority as a trusted root authority on the machines of the administrators. It can only sign internal addresses and names of the domain.")}</p>
              <p className="break-all text-muted-foreground">SHA-256: <span className="font-mono text-xs">{tls.ca_fingerprint}</span></p>
              <Button size="sm" variant="outline" asChild><a href={`${BASE}/intel/tls?ca=1`} download>{t("Download authority (.crt)")}</a></Button>
            </>}
          </CardContent>
        </Card>
      )}
      <Card>
        <CardHeader className="pb-2"><CardTitle className="flex items-center gap-2 text-base"><ShieldCheck className="h-4 w-4" />{t("Access protection")}</CardTitle></CardHeader>
        <CardContent>
          <ul className="list-disc space-y-1.5 pl-5 text-sm text-muted-foreground">
            <li>{t("The panel only answers on the management network (gateway firewall).")}</li>
            <li>{t("Repeated wrong passwords temporarily block new logins.")}</li>
            <li>{t("The backend token never reaches the browser: the panel server adds it to each request.")}</li>
            <li>{t("Actions that need root (start the engine, apply DNS, update GeoIP) go through a fixed list in gk-ngfw-fix; the panel cannot run anything else.")}</li>
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}
