import type { Ev, Mod } from "./logs";
export type Source = { file: string; tail: number; mods: Mod[]; pre?: (l: string) => boolean; parse: (l: string) => Ev | null };
export const SOURCES: Source[];
export function backend(e: { id: number; timestamp: string; message: string; user: string | null }): Ev;
export function local(ip: string): boolean;
