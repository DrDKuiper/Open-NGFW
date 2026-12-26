import { useState, useEffect } from "react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

const complianceTypes = ["PCI-DSS", "HIPAA", "GDPR", "SOX", "NIST"];
const mappingFields = [
  { compliance: "User ID", system: "user", note: "Maps to system user field" },
  { compliance: "Event Time", system: "time", note: "Maps to event timestamp" },
  { compliance: "Source IP", system: "source_ip", note: "Maps to source IP address" },
];

type MappingField = { compliance: string; system: string; note: string };

export default function ComplianceMapping() {
  const [type, setType] = useState(complianceTypes[0]);
  const [mapping, setMapping] = useState<MappingField[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    setLoading(true);
    setError("");
    const token = ""; // o token é acrescentado pelo proxy do servidor
    fetch(`/api/reports/compliance?type=${encodeURIComponent(type)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => setMapping(Array.isArray(data) ? data : []))
      .catch((err) => setError("Failed to load mapping: " + err.message))
      .finally(() => setLoading(false));
  }, [type]);

  const handleExportCsv = async () => {
    setError("");
    try {
      const token = ""; // o token é acrescentado pelo proxy do servidor
      const res = await fetch("/api/reports/export-compliance", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ type_: type }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `compliance-${type.toLowerCase()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError("Failed to export compliance report: " + (err instanceof Error ? err.message : String(err)));
    }
  };

  const rowsToDisplay = mapping.length > 0 ? mapping : mappingFields;

  return (
    <Card>
      <CardHeader><CardTitle>Compliance Report Mapping</CardTitle></CardHeader>
      <CardContent>
        <div className="mb-4">
          <label className="block font-medium mb-1">Compliance Type</label>
          <select value={type} onChange={e => setType(e.target.value)} className="border rounded px-2 py-1">
            {complianceTypes.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        {loading && <p className="text-sm text-gray-500 mb-2">Loading mapping...</p>}
        {error && <p className="text-sm text-red-600 mb-2">{error}</p>}
        <div className="mb-4">
          <label className="block font-medium mb-1">Field Mapping</label>
          <table className="min-w-full text-sm">
            <thead>
              <tr>
                <th className="px-2 py-1 text-left">Compliance Field</th>
                <th className="px-2 py-1 text-left">System Field</th>
                <th className="px-2 py-1 text-left">Note</th>
              </tr>
            </thead>
            <tbody>
              {rowsToDisplay.map((f, i) => (
                <tr key={i}>
                  <td className="px-2 py-1">{f.compliance}</td>
                  <td className="px-2 py-1">{f.system}</td>
                  <td className="px-2 py-1">{f.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mb-4 text-sm text-gray-600">Hướng dẫn: Đảm bảo các trường hệ thống đã được mapping đúng với yêu cầu của chuẩn compliance.</div>
        <div className="mb-4">
          <Button className="mr-2" onClick={handleExportCsv}>Export CSV</Button>
          <Button className="mr-2" disabled title="Não implementado">Export PDF</Button>
          <Button disabled title="Não implementado">Export XLSX</Button>
        </div>
      </CardContent>
    </Card>
  );
} 