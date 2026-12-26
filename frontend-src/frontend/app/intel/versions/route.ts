import { NextResponse } from "next/server";
import { execFile } from "child_process";
import { promises as fsp } from "fs";
import os from "os";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// Versões instaladas dos componentes do gateway. Só programas fixos, sem argumentos vindos do cliente.
const run = (cmd: string, args: string[]) => new Promise<string>((res) => {
  execFile(cmd, args, { timeout: 5000, maxBuffer: 256 * 1024, env: { PATH: "/usr/sbin:/usr/bin:/sbin:/bin", LANG: "C" } as unknown as NodeJS.ProcessEnv }, (_e, out, err) => res(`${out || ""}${err || ""}`.trim()));
});
const first = (s: string, re: RegExp) => s.match(re)?.[1] ?? null;
const mtime = async (p: string) => { try { return (await fsp.stat(p)).mtime.toISOString(); } catch { return null; } };
const dpkg = async (pkg: string) => first(await run("dpkg-query", ["-W", "-f=${Version}", pkg]), /^(\S+)$/);

export async function GET() {
  const [suricata, unbound, clamav, nft, rsyslog, osr] = await Promise.all([
    run("suricata", ["-V"]), dpkg("unbound"), dpkg("clamav-daemon"), run("nft", ["--version"]), dpkg("rsyslog"),
    fsp.readFile("/etc/os-release", "utf8").catch(() => ""),
  ]);
  const [rules, ut1, geo, nextPkg] = await Promise.all([
    mtime("/var/lib/suricata/rules/suricata.rules"), mtime("/var/lib/open-ngfw/lists/ut1"),
    fsp.readFile("/var/lib/gk-ngfw-geoip/info.json", "utf8").then((s) => JSON.parse(s) as { edition?: string; updated_at?: string }).catch(() => null),
    fsp.readFile(process.cwd() + "/node_modules/next/package.json", "utf8").then((s) => (JSON.parse(s) as { version?: string }).version ?? null).catch(() => null),
  ]);
  return NextResponse.json({
    os: first(osr, /^PRETTY_NAME="?([^"\n]+)"?/m), kernel: os.release(), hostname: os.hostname(),
    components: [
      { name: "Suricata (IPS/IDS)", version: first(suricata, /version\s+(\S+)/i), data: rules ? { label: "ET Open rules", at: rules } : null },
      { name: "Unbound (DNS / web filter)", version: unbound, data: ut1 ? { label: "UT1 category lists", at: ut1 } : null },
      { name: "ClamAV (antivirus)", version: clamav, data: null },
      { name: "nftables (firewall)", version: first(nft, /v(\d[\d.]*)/), data: null },
      { name: "rsyslog (SIEM forwarding)", version: rsyslog, data: null },
      { name: "GeoIP (DB-IP Lite)", version: geo?.edition ?? null, data: geo?.updated_at ? { label: "downloaded", at: geo.updated_at } : null },
      { name: "Node.js (panel)", version: process.versions.node, data: null },
      { name: "Next.js (panel)", version: nextPkg, data: null },
    ],
  }, { headers: { "Cache-Control": "no-store" } });
}
