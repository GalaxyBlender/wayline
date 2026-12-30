/** Control protocol shared by desktop IPC and mobile VPN hosts. */
import type { Key, Translate } from "./locale";

export const failures = {
  action_failed: "actionFailed", capture_failed: "captureFailed", cancelled: "captureDenied",
  capture_missing: "captureFailed", capture_outdated: "captureOutdated",
  conflict: "conflict", content_too_large: "contentTooLarge",
  download_failed: "downloadFailed", download_proxy_unavailable: "downloadProxyUnavailable", export_failed: "exportFailed",
  invalid_dns: "invalidDns", invalid_name: "invalidName", invalid_ports: "invalidPorts", invalid_proxy: "invalidProxy",
  invalid_target: "invalidTarget", list_invalid: "listInvalid", list_pending: "listPending", malformed_link: "malformedLink",
  profile_full: "profileFull", proxy_in_use: "proxyInUse", proxy_tcp_only: "proxyTcpOnly",
  subscription_preview_expired: "subscriptionPreviewExpired", unsupported_content: "unsupportedContent",
  unsupported_proxy: "unsupportedProxy", offline: "offline",
} as const satisfies Record<string, Key>;

export const failureKey = (code: string) => failures[code as keyof typeof failures] ?? "actionFailed";
export type Named = { id: string; name: string };
export type Core = "sing_box" | "concord";
export type Selection = { core: Core; reason: "global" | "node" | "baseline" | "xhttp" };
export const coreName = (core: Core) => core === "concord" ? "Concord" : "sing-box";
export function describeSelection(selected: Selection, t: Translate) {
  const reason = selected.reason === "xhttp" ? "XHTTP" : t(selected.reason === "node" ? "nodeCore" : selected.reason === "global" ? "globalCore" : "baselineCore");
  return `${coreName(selected.core)} · ${reason}`;
}
export type CoreConflict = { tag: string; core: Core; field: string };
export function describeConflicts(issues: CoreConflict[], config?: Config | null) {
  const rows = issues.slice(0, 3).map(({ tag, core, field }) => {
    const [profile, id] = tag.split("/");
    const node = config?.profile.id === profile && config.profile.proxies.find(node => node.id === id);
    return `${node ? node.name : tag} · ${coreName(core)} · ${field}`;
  });
  if (issues.length > rows.length) rows.push(`+${issues.length - rows.length}`);
  return rows.join("\n");
}
export type ProxyRef = { profile: string; proxy: string };
export type Usage = { kind: "rule" | "list" | "subscription"; name: string } | { kind: "default_route" | "dns" };
export type Proxy = Named & {
  core: Core | null; selection: Selection | null;
  protocol: string; host: string; port: number;
  udp: boolean; remote_dns: boolean;
  traits: { version: string | null; transport: string | null; security: "tls" | "reality" | null };
  incomplete: boolean; subscribed: boolean; usage: Usage[];
};
export type Remote = UpdateSettings & { updated: number; failed: boolean };
export type UpdateSettings = { refresh_minutes: number; download_proxy: ProxyRef | null };
export type ParsedProxy = { name: string; remote_dns: boolean; options: Record<string, unknown> };
export type ProxyDetails = { options: Record<string, unknown>; withheld: string[] };
export type Imported = Config & {
  imported: { added: number; skipped: { unsupported: number; malformed: number; duplicate: number } };
};
export type ProfileCard = Named & { subscription: Remote | null };
export type ProfileUpdate = {
  revision: number; ticket: number;
  conflicts: (Named & { usage: Usage[]; allow_route: boolean; choices: (Named & { host: string; port: number })[] })[];
};
export type Rule = Named & { enabled: boolean; process: string; target: string; ports: string; protocol: string; action: string };
export type Route = { action: "direct" | "block" } | { action: "proxy"; id: string; name: string };
export type Decision = {
  profile_id: string; revision: number; rule_id: string | null; rule_name: string | null;
  route: Route; dns: "unknown" | "provided" | "system" | "proxy_query" | "remote" | "ambiguous";
  hostname: string | null; requires_ip?: boolean;
};
export type RoutingPreview = Decision & { bypassed_loopback?: boolean; requires_identity?: boolean; selection?: Selection };
export type Connection = {
  selection: Selection | null;
  id: number; process: string; executable: string | null; pid: number; target: string;
  decision: Decision; status: "connecting" | "open" | "closed" | "blocked" | "failed" | "cancelled";
  protocol: "tcp" | "udp"; sent: number; received: number; error: string | null;
};
export type Report = { accepted: number; exceptions: number; skipped: number; unsupported_exceptions: number; unresolved_exceptions: number };
export type Source = Named & { format: string; report: Report; remote: Remote | null };
export type Summary = {
  engine: "running" | "paused" | "stopped" | "disconnected";
  capture_backend?: "linux" | "windows" | "macos" | "tun";
  capture_selectable?: boolean;
  app_rules?: boolean;
  managed_dns?: boolean;
  native_dns?: boolean;
  helper_present: boolean; helper_bundled?: boolean; pid: number; session?: string; revision: number; profiles: Named[]; profile: Named;
  traffic: { active_connections: number; active_proxied: number; proxy_bytes: number; uncorrelated: number };
};
export type Config = {
  tun?: boolean | null;
  default_core: Core | null;
  revision: number; profiles: ProfileCard[];
  profile: Named & { proxies: Proxy[]; rules: Rule[]; default_action: string; dns: DnsSettings };
  sources: Source[]; language: string; theme: string; bypass_loopback: boolean;
};
export type DnsSettings = { mode: string; proxy: string; url: string; url_withheld?: boolean; include: string[]; exclude: string[] };
export type Snapshot = { summary: Summary; config: Config; connections: Connection[] };
