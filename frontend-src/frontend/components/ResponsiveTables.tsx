"use client";

import { useEffect } from "react";

// Toda tabela do painel que não cabe no espaço vira cartões (CSS em globals.css, table[data-stack]): uma linha por cartão,
// com o título da coluna em cada campo. Mede de verdade, então funciona com menu aberto, zoom e textos longos.
// data-nostack no elemento table deixa de fora quem já cuida disso sozinho (visualizador de log).
export default function ResponsiveTables() {
  useEffect(() => {
    const seen = new Map<HTMLTableElement, number>(); let frame = 0;
    const label = (tb: HTMLTableElement) => {
      const heads = Array.from(tb.tHead?.rows[tb.tHead.rows.length - 1]?.cells ?? []).map((h) => (h.querySelector(".sr-only") ? "" : h.textContent?.trim() ?? ""));
      for (const body of Array.from(tb.tBodies)) for (const tr of Array.from(body.rows)) Array.from(tr.cells).forEach((td, i) => { const v = td.colSpan > 1 ? "" : heads[i] ?? ""; if (td.dataset.label !== v) td.dataset.label = v; });
    };
    const check = (tb: HTMLTableElement, box: HTMLElement) => {
      const w = box.clientWidth; if (!w) return;
      const stacked = tb.hasAttribute("data-stack");
      if (stacked && seen.get(tb) === w) return label(tb);            // só volta a ser tabela se a largura mudar
      if (stacked) tb.removeAttribute("data-stack");
      if (tb.scrollWidth > w + 1 || tb.offsetWidth > w + 1) { label(tb); tb.setAttribute("data-stack", ""); }
      seen.set(tb, w);
    };
    const sizes = new ResizeObserver(() => plan());
    const run = () => {
      frame = 0;
      seen.forEach((_, tb) => { if (!tb.isConnected) seen.delete(tb); });
      document.querySelectorAll<HTMLTableElement>("table:not([data-nostack])").forEach((tb) => {
        const box = tb.parentElement; if (!box || !tb.tHead) return;
        if (!seen.has(tb)) { sizes.observe(box); seen.set(tb, -1); }
        check(tb, box);
      });
    };
    const plan = () => { if (!frame) frame = requestAnimationFrame(run); };
    const dom = new MutationObserver(plan);
    dom.observe(document.body, { childList: true, subtree: true, characterData: true });
    plan();
    return () => { dom.disconnect(); sizes.disconnect(); cancelAnimationFrame(frame); };
  }, []);
  return null;
}
