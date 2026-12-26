"use client";

import { useState, useEffect } from "react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Trash2, Plus } from "lucide-react";

interface ScheduleItem {
  id: string;
  name: string;
  type: string;
  schedule: string;
  recipients: string;
  nextRun: string;
  status: boolean;
}

function authHeaders(): Record<string, string> {
  return {}; // o token é acrescentado pelo proxy do servidor (app/api/[...path]/route.ts)
}

export default function ScheduleManager() {
  const [schedules, setSchedules] = useState<ScheduleItem[]>([]);
  const [name, setName] = useState("");
  const [type, setType] = useState("Compliance");
  const [frequency, setFrequency] = useState("Monthly");
  const [recipients, setRecipients] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const loadSchedules = async () => {
    setError("");
    try {
      const res = await fetch("/api/reports/schedules", {
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setSchedules(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load schedules");
    }
  };

  useEffect(() => {
    loadSchedules();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    setError("");
    try {
      const payload: ScheduleItem = {
        id: Date.now().toString(),
        name: name.trim(),
        type,
        schedule: frequency,
        recipients: recipients.trim() || "admin@open-ngfw.local",
        nextRun: new Date().toISOString().slice(0, 10),
        status: true,
      };
      const res = await fetch("/api/reports/schedules", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setSchedules((prev) => [...prev, payload]);
      setName("");
      setRecipients("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save schedule");
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = (id: string) => {
    setSchedules((prev) =>
      prev.map((item) =>
        item.id === id ? { ...item, status: !item.status } : item
      )
    );
  };

  const handleDelete = async (id: string) => {
    setError("");
    try {
      const res = await fetch(`/api/reports/schedules/${encodeURIComponent(id)}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setSchedules((prev) => prev.filter((item) => item.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete schedule");
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Scheduled Reports</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-5 gap-2">
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Schedule name"
          />
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="border rounded px-2 py-1 text-sm"
          >
            <option value="Compliance">Compliance</option>
            <option value="Traffic">Traffic</option>
            <option value="Security">Security</option>
          </select>
          <select
            value={frequency}
            onChange={(e) => setFrequency(e.target.value)}
            className="border rounded px-2 py-1 text-sm"
          >
            <option value="Daily">Daily</option>
            <option value="Weekly">Weekly</option>
            <option value="Monthly">Monthly</option>
          </select>
          <Input
            value={recipients}
            onChange={(e) => setRecipients(e.target.value)}
            placeholder="admin@corp.com"
          />
          <Button type="submit" disabled={saving}>
            <Plus className="w-4 h-4 mr-1" />
            {saving ? "Saving..." : "Add Schedule"}
          </Button>
        </form>

        {error && <p className="text-sm text-red-600">{error}</p>}

        <div className="overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead>
              <tr className="border-b">
                <th className="px-2 py-2 text-left">Name</th>
                <th className="px-2 py-2 text-left">Type</th>
                <th className="px-2 py-2 text-left">Schedule</th>
                <th className="px-2 py-2 text-left">Recipients</th>
                <th className="px-2 py-2 text-left">Next Run</th>
                <th className="px-2 py-2 text-left">Enabled</th>
                <th className="px-2 py-2 text-left">Actions</th>
              </tr>
            </thead>
            <tbody>
              {schedules.map((s) => (
                <tr key={s.id} className="border-b">
                  <td className="px-2 py-2 font-medium">{s.name}</td>
                  <td className="px-2 py-2">{s.type}</td>
                  <td className="px-2 py-2">{s.schedule}</td>
                  <td className="px-2 py-2">{s.recipients}</td>
                  <td className="px-2 py-2">{s.nextRun}</td>
                  <td className="px-2 py-2">
                    <Switch
                      checked={s.status}
                      onCheckedChange={() => handleToggle(s.id)}
                    />
                  </td>
                  <td className="px-2 py-2">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleDelete(s.id)}
                    >
                      <Trash2 className="w-4 h-4" />
                    </Button>
                  </td>
                </tr>
              ))}
              {schedules.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-2 py-4 text-center text-gray-500">
                    No schedules configured.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}
