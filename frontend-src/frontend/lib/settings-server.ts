import { randomBytes } from "crypto";
import { promises as fs } from "fs";
import path from "path";

// Configurações que o painel grava e o gk-ngfw-fix (root) valida e aplica.
export const STATE = process.env.GK_FIX_STATE || "/var/lib/gk-ngfw-fix";
const SAFE_NAME = /^[a-z0-9_-]{1,64}$/;
const locks = new Map<string, Promise<unknown>>();

function assertName(n: string) {
  if (!SAFE_NAME.test(n)) throw new Error(`invalid settings name: ${n}`);
  return n;
}
const file = (n: string) => path.join(STATE, "settings", `${assertName(n)}.json`);
const stateFile = (n: string) => path.join(STATE, `${assertName(n)}.json`);

export const readSettings = async <T,>(n: string, dflt: T): Promise<T> => {
  try { return JSON.parse(await fs.readFile(file(n), "utf8")) as T; } catch { return dflt; }
};
export const readStateFile = async <T,>(n: string, dflt: T): Promise<T> => {
  try { return JSON.parse(await fs.readFile(stateFile(n), "utf8")) as T; } catch { return dflt; }
};
export async function withSettingsLock<T>(n: string, fn: () => Promise<T>): Promise<T> {
  const key = assertName(n);
  const prev = locks.get(key) ?? Promise.resolve();
  const next = prev.catch(() => undefined).then(fn);
  locks.set(key, next);
  try { return await next; } finally { if (locks.get(key) === next) locks.delete(key); }
}
export async function writeSettings(n: string, v: unknown) {
  const target = file(n);
  const tmp = `${target}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(v), { mode: 0o640 });
  try {
    await fs.rename(tmp, target);
  } catch (e) {
    await fs.unlink(tmp).catch(() => undefined);
    throw e;
  }
}
