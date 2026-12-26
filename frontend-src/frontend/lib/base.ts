// Caminho em que o painel é servido (basePath do Next). Link, router e redirect() já o acrescentam sozinhos; fetch, EventSource,
// <a> e <form> não: os dois primeiros são tratados por SHIM (layout), os outros usam BASE.
export const BASE = process.env.GK_BASE as string;

// Roda antes de qualquer código da página: fetch("/intel/x") vira fetch("/gateway/intel/x").
export const SHIM = `(function(){var b=${JSON.stringify(process.env.GK_BASE)};function p(u){return typeof u==="string"&&u[0]==="/"&&u[1]!=="/"&&u!==b&&u.indexOf(b+"/")!==0&&u.indexOf(b+"?")!==0?b+u:u}var f=window.fetch;window.fetch=function(u,o){return f.call(window,p(u),o)};var E=window.EventSource;if(E){window.EventSource=function(u,o){return new E(p(u),o)};window.EventSource.prototype=E.prototype;["CONNECTING","OPEN","CLOSED"].forEach(function(k){window.EventSource[k]=E[k]})}})()`;

// Pelo WAF o painel divide o domínio com outro sistema: o cookie fica restrito ao caminho. Direto, continua em "/".
export const cookiePath = (h: Headers) => (h.get("x-forwarded-prefix") ? BASE : "/");
