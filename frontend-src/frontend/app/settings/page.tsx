"use client";

import { useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Settings,
  Shield,
  Lock,
  Users,
  CreditCard,
  Database,
  Wifi,
  HardHat,
  RefreshCw,
  Upload,
  Download,
  Eye,
  EyeOff,
  Save,
  AlertTriangle,
  CheckCircle,
} from "lucide-react";
import { cn } from "@/lib/utils";

const settingGroups = [
  {
    title: "System Configuration",
    desc: "Hostname, timezone, DNS, and global settings",
    icon: Settings,
    items: [
      { label: "Hostname", value: "open-ngfw-hq" },
      { label: "Timezone", value: "UTC" },
      { label: "Primary DNS", value: "8.8.8.8" },
      { label: "Secondary DNS", value: "8.8.4.4" },
      { label: "NTP Server", value: "pool.ntp.org" },
    ],
  },
  {
    title: "Administration",
    desc: "Admin accounts, roles, and authentication",
    icon: Shield,
    items: [
      { label: "Administrators", value: "4 accounts" },
      { label: "User Groups", value: "6 groups" },
      { label: "Auth Methods", value: "Local, LDAP, RADIUS" },
      { label: "Session Timeout", value: "30 min" },
      { label: "MFA Enforced", value: "Yes" },
    ],
  },
  {
    title: "Licenses",
    desc: "Feature entitlements and expiry",
    icon: CreditCard,
    items: [
      { label: "Feature Pack", value: "Enterprise", expiry: "2027-06-15" },
      { label: "IPS Signatures", value: "Active", expiry: "2027-06-15" },
      { label: "Antivirus", value: "Active", expiry: "2027-06-15" },
      { label: "Web Filter DB", value: "Active", expiry: "2027-06-15" },
      { label: "VPN Clients", value: "100 / 100 used", expiry: "2027-06-15" },
    ],
  },
  {
    title: "Firmware & Updates",
    desc: "Firmware management and rollback",
    icon: HardHat,
    items: [
      { label: "Current Version", value: "2.1.0 (build 1812)" },
      { label: "Available Update", value: "2.1.1" },
      { label: "Auto-Update", value: "Disabled" },
      { label: "Last Update Check", value: "4h ago" },
      { label: "Rollback Point", value: "2.0.9" },
    ],
  },
  {
    title: "Backup & Restore",
    desc: "Configuration backup and disaster recovery",
    icon: Database,
    items: [
      { label: "Last Backup", value: "2026-12-18 22:00" },
      { label: "Backup Location", value: "Encrypted local + SFTP" },
      { label: "Auto-Backup", value: "Daily at 22:00" },
      { label: "Retention", value: "30 days" },
      { label: "Config Hash", value: "a1b2c3d4..." },
    ],
  },
  {
    title: "SIEM Integration",
    desc: "Syslog, Elasticsearch, Splunk, and webhook",
    icon: Wifi,
    items: [
      { label: "Syslog", value: "Enabled · 192.168.10.50:514" },
      { label: "Elasticsearch", value: "Disabled" },
      { label: "Splunk", value: "Disabled" },
      { label: "Webhook", value: "Disabled" },
      { label: "Log Retention", value: "90 days" },
    ],
  },
];

export default function SettingsPage() {
  const [showPassword, setShowPassword] = useState(false);

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground tracking-tight">System Settings</h1>
          <p className="text-muted-foreground">Global configuration, licenses, and maintenance</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="flex items-center gap-2">
            <Download className="w-4 h-4" /> Export Config
          </Button>
          <Button size="sm" className="flex items-center gap-2">
            <Save className="w-4 h-4" /> Save Changes
          </Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-3 lg:grid-cols-4">
        {settingGroups.map((group, i) => (
          <Card key={i} className="shadow-card border border-border overflow-hidden group hover:shadow-card transition-shadow">
            <CardContent className="p-5">
              <div className="flex items-center gap-3 mb-4">
                <div className="w-10 h-10 rounded-lg bg-blue-50 flex items-center justify-center">
                  <group.icon className="w-5 h-5 text-blue-600" />
                </div>
                <div>
                  <h3 className="text-sm font-medium text-foreground">{group.title}</h3>
                  <p className="text-xs text-muted-foreground">{group.desc}</p>
                </div>
              </div>
              <div className="space-y-2">
                {group.items.map((item, j) => (
                  <div key={j} className="flex items-center justify-between px-2 py-1.5 rounded hover:bg-accent/50 transition-colors cursor-pointer">
                    <div className="flex-1">
                      <div className="text-xs font-medium text-foreground truncate">{item.label}</div>
                      <div className="text-[10px] text-muted-foreground">
                        {"expiry" in item && item.expiry ? `Expires: ${item.expiry}` : item.value}
                      </div>
                    </div>
                    <ChevronRightIcon className="w-3 h-3 text-muted-foreground group-hover:text-primary transition-colors" />
                  </div>
                ))}
              </div>
              <Button size="sm" className="w-full mt-4 opacity-0 group-hover:opacity-100 transition-opacity">
                Manage
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Quick actions row */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card className="shadow-card border border-border p-4">
          <CardHeader>
            <CardTitle className="text-sm font-medium">Firmware Update</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-center justify-between text-sm">
              <span className="text-foreground">Available: v2.1.1</span>
              <Badge variant="outline" className="px-2 py-1 text-xs text-blue-600 bg-blue-50 border-blue-100">
                Recommended
              </Badge>
            </div>
            <Button size="sm" className="w-full flex items-center justify-center gap-2">
              <Download className="w-3 h-3" /> Download
            </Button>
          </CardContent>
        </Card>
        <Card className="shadow-card border border-border p-4">
          <CardHeader>
            <CardTitle className="text-sm font-medium">Config Backup</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="text-sm text-muted-foreground">Last: 22:00 today</div>
            <Button size="sm" className="w-full flex items-center justify-center gap-2">
              <RefreshCw className="w-3 h-3" /> Backup Now
            </Button>
          </CardContent>
        </Card>
        <Card className="shadow-card border border-border p-4">
          <CardHeader>
            <CardTitle className="text-sm font-medium">Change Password</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="relative">
              <input
                type={showPassword ? "text" : "password"}
                placeholder="New password"
                className="w-full bg-background border border-input rounded-md text-sm px-3 py-2 focus:outline-none focus:ring-1 focus:ring-ring pr-10"
              />
              <button
                onClick={() => setShowPassword(!showPassword)}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground"
              >
                {showPassword ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
              </button>
            </div>
            <Button size="sm" className="w-full flex items-center justify-center gap-2">
              <Save className="w-3 h-3" /> Save
            </Button>
          </CardContent>
        </Card>
        <Card className="shadow-card border border-border p-4">
          <CardHeader>
            <CardTitle className="text-sm font-medium">Factory Reset</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="text-sm text-muted-foreground">Reset to defaults</div>
            <Button size="sm" variant="destructive" className="w-full flex items-center justify-center gap-2">
              <AlertTriangle className="w-3 h-3" /> Reset
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function ChevronRightIcon({ className }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
    >
      <polyline points="9 18 15 12 9 6" />
    </svg>
  );
}
