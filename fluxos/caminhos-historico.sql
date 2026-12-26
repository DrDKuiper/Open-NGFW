-- Uma vez, na instalação: aprende com o que já está guardado.
INSERT INTO gk.paths
WITH (x -> startsWith(x,'10.') OR startsWith(x,'192.168.') OR match(x,'^172\\.(1[6-9]|2[0-9]|3[01])\\.')) AS pr,
 (x -> startsWith(x,'10.0.3.') OR startsWith(x,'198.51.100.')) AS srv,
 (x -> multiIf(NOT pr(x),'internet', srv(x), x, concat(arrayStringConcat(arraySlice(splitByChar('.',x),1,3),'.'),'.0/24'))) AS k
SELECT k(src) AS a, k(if(pr(ndst),ndst,dst)) AS b, if(b='internet' AND dport>=1024 AND dport NOT IN (1194,1433,1521,3128,3306,3333,3389,4444,5222,5432,5900,6667,8080,8443,8883,9001,51820,51821),0,dport) AS port, proto, 'borda' AS seen, min(t) AS first, max(t) AS last, count() AS n, sum(bytes) AS bytes, anyLast(src) AS ex_a, anyLast(if(pr(ndst),ndst,dst)) AS ex_b
FROM gk.flows
WHERE proto IN ('TCP','UDP') AND dport>0 AND dport<32768 AND dport<=sport AND ((pr(src) AND pr(if(pr(ndst),ndst,dst))) OR (srv(src) AND NOT pr(dst)) OR (NOT pr(src) AND srv(ndst) AND ndst!=dst))
  AND NOT (sport IN (80,443,8080,8443,7071,993,465) OR sport BETWEEN 18100 AND 18199)
GROUP BY a, b, port, proto, seen;
INSERT INTO gk.paths
WITH (x -> startsWith(x,'10.') OR startsWith(x,'192.168.') OR match(x,'^172\\.(1[6-9]|2[0-9]|3[01])\\.')) AS pr,
 (x -> startsWith(x,'10.0.3.') OR startsWith(x,'198.51.100.')) AS srv,
 (x -> multiIf(NOT pr(x),'internet', srv(x), x, concat(arrayStringConcat(arraySlice(splitByChar('.',x),1,3),'.'),'.0/24'))) AS k
SELECT k(src) AS a, k(dst) AS b, if(b='internet' AND dport>=1024 AND dport NOT IN (1194,1433,1521,3128,3306,3333,3389,4444,5222,5432,5900,6667,8080,8443,8883,9001,51820,51821),0,dport) AS port, proto, 'gateway' AS seen, min(t) AS first, max(t) AS last, count() AS n, sum(bytes) AS bytes, anyLast(src) AS ex_a, anyLast(dst) AS ex_b
FROM gk.events
WHERE proto IN ('TCP','UDP') AND dport>0 AND mod='firewall' AND sub='allowed' AND ((pr(src) AND pr(dst)) OR (srv(src) AND NOT pr(dst)) OR (NOT pr(src) AND srv(dst)))
GROUP BY a, b, port, proto, seen;
