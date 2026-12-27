import { appInfo, platform } from "nsh";
import process, { type ChildProcess, type SpawnOptions } from "process";
import type { Obstacle } from "wayline-native";
import type { Key } from "./locale";

export type Named = { id: string; name: string };
export type ProxyRef = { profile: string; proxy: string };
/** Something that depends on a proxy. */
export type Usage = { kind: "rule" | "list" | "subscription"; name: string } | { kind: "default_route" | "dns" };
export type Proxy = Named & {
  /** The sing-box outbound type. */
  protocol: string; host: string; port: number;
  udp: boolean; remote_dns: boolean;
  traits: { version: string | null; transport: string | null; security: "tls" | "reality" | null };
  /** The credentials were left out by an export. */
  incomplete: boolean;
  subscribed: boolean; usage: Usage[];
};
/** Content that is downloaded from a link, which clients don't see. */
export type Remote = UpdateSettings & { updated: number; failed: boolean };
export type UpdateSettings = { refresh_minutes: number; download_proxy: ProxyRef | null };
/** What an address describes, with its credentials. */
export type ParsedProxy = { name: string; remote_dns: boolean; options: Record<string, unknown> };
/** A saved proxy to edit. `withheld` names the options that are set but not shown, such as credentials. */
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
export type RoutingPreview = Decision & { bypassed_loopback?: boolean };
export type Connection = {
  id: number; process: string; executable: string | null; pid: number; target: string;
  decision: Decision; status: "connecting" | "open" | "closed" | "blocked" | "failed" | "cancelled";
  protocol: "tcp" | "udp"; sent: number; received: number; error: string | null;
};
export type Report = { accepted: number; exceptions: number; skipped: number; unsupported_exceptions: number; unresolved_exceptions: number };
export type Source = Named & { format: string; report: Report; remote: Remote | null };
export type Summary = {
  engine: "running" | "paused" | "stopped" | "disconnected";
  capture_backend?: "linux" | "windows" | "macos";
  managed_dns?: boolean;
  helper_present: boolean; helper_bundled?: boolean; pid: number; session?: string; revision: number; profiles: Named[]; profile: Named;
  traffic: { active_connections: number; active_proxied: number; proxy_bytes: number; uncorrelated: number };
};
export type Config = {
  revision: number; profiles: ProfileCard[];
  profile: Named & { proxies: Proxy[]; rules: Rule[]; default_action: string; dns: DnsSettings };
  sources: Source[]; language: string; theme: string; bypass_loopback: boolean;
};
export type DnsSettings = { mode: string; proxy: string; url: string; include: string[]; exclude: string[] };
export type Snapshot = { summary: Summary; config: Config; connections: Connection[] };

type Reply<T> = { v: number; ok: true; data: T } | { v: number; ok: false; error: string; code: string };

/** What went wrong. The keys of the service's codes, which name a message each. */
export type Failure = (typeof failures)[keyof typeof failures] | (typeof obstacles)[Obstacle];
const failures = {
  action_failed: "actionFailed", capture_failed: "captureFailed", cancelled: "captureDenied",
  capture_missing: platform.os === "linux" ? "helperMissing" : "captureFailed", capture_outdated: "captureOutdated",
  conflict: "conflict", content_too_large: "contentTooLarge",
  download_failed: "downloadFailed", download_proxy_unavailable: "downloadProxyUnavailable", export_failed: "exportFailed",
  invalid_dns: "invalidDns", invalid_name: "invalidName", invalid_ports: "invalidPorts", invalid_proxy: "invalidProxy",
  invalid_target: "invalidTarget", list_invalid: "listInvalid", list_pending: "listPending", malformed_link: "malformedLink",
  profile_full: "profileFull", proxy_in_use: "proxyInUse", proxy_tcp_only: "proxyTcpOnly",
  subscription_preview_expired: "subscriptionPreviewExpired", unsupported_content: "unsupportedContent",
  unsupported_proxy: "unsupportedProxy", offline: "offline",
} as const satisfies Record<string, Key>;

/** What stands in the way of the part of the app that captures connections. */
export const obstacles = {
  location: "extensionLocation", denied: "captureDenied", restart: "captureRestart", system: "extensionSystem", failed: "captureFailed",
} as const satisfies Record<Obstacle, Key>;

export class RequestError extends Error {
  readonly failure: Failure;
  constructor(message: string, readonly code: string) {
    super(message);
    this.failure = failures[code as keyof typeof failures] ?? "actionFailed";
  }
}

// The apps for macOS and Windows carry the service, which runs as long as they do.
const bundled = platform.os !== "linux" && !appInfo().development;
export const systemServices = platform.os === "linux" && !process.env.WAYLINE_INSTANCE;
const children = new Set<ChildProcess>();
let service: ChildProcess | null = null;
let held = false;

function run(program: "wayline-ctl" | "waylined", args: string[], options: SpawnOptions) {
  const instance = process.env.WAYLINE_INSTANCE;
  return spawn(program, instance ? ["--instance", instance, ...args] : args, options);
}

function spawn(program: string, args: string[], options: SpawnOptions) {
  const command = bundled ? `asset:/bin/${platform.os}/${program}${platform.os === "windows" ? ".exe" : ""}` : program;
  const child = process.spawn(command, args, options);
  children.add(child);
  child.on("exit", () => children.delete(child));
  return child;
}

function startService() {
  if (service) return;
  const child = run("waylined", ["--attached"], { stdin: "pipe", lines: true });
  service = child;
  child.on("stderr", (line) => console.log(line));
  child.on("exit", () => { service = null; });
}

/** Runs `work` with none of the app's programs running, so that it can replace them. */
export async function withoutService(work: () => Promise<void>) {
  held = true;
  try {
    await Promise.all([...children].map((child) => new Promise<void>((resolve) => {
      child.on("exit", () => resolve());
      child.kill();
    })));
    await work();
  } finally {
    held = false;
  }
}

function decode<T>(stdout: string, stderr: string): T {
  if (!stdout) throw new RequestError(stderr.trim() || "WayLine service unavailable", "offline");
  const reply: Reply<T> = JSON.parse(stdout);
  if (reply.v !== 1) throw new Error("Unsupported WayLine control protocol");
  if (!reply.ok) throw new RequestError(reply.error, reply.code);
  return reply.data;
}

export async function snapshot(activate: boolean): Promise<Snapshot> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await request("desktop_snapshot");
    } catch (error) {
      const offline = error instanceof RequestError && error.code === "offline";
      if (held || !offline) throw error;
      if (systemServices && activate) return reply(run("wayline-ctl", ["open"], { timeoutMs: 30000 }));
      if (!bundled || attempt === 20) throw error;
      if (attempt === 0) startService();
      // The service needs a moment to listen.
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

export type Autostart = "off" | "services" | "routing" | "partial";

export function autostart(mode?: Exclude<Autostart, "partial">) {
  return reply<Autostart>(run("wayline-ctl", mode ? ["autostart", mode] : ["autostart"], {}));
}

/** Installs or updates the driver, for which Windows asks the user. Does nothing if it is up to date. */
export function installDriver() {
  const child = spawn("wayline-windows-helper", ["install"], { lines: true });
  child.on("stderr", (line) => console.log(line));
  return new Promise<Obstacle | null>((resolve) => child.on("exit", ({ code }) => {
    // ERROR_CANCELLED and ERROR_SUCCESS_REBOOT_REQUIRED
    resolve(code === 0 ? null : code === 1223 ? "denied" : code === 3010 ? "restart" : "failed");
  }));
}

/** Installs the latest release over the installed Linux package. It opens once this app quits. */
export function updatePackage() {
  return reply<{ version: string | null }>(run("wayline-ctl", ["update", "--reopen"], {}));
}

export function request<T>(op: string, fields: Record<string, unknown> = {}): Promise<T> {
  if (held) return Promise.reject(new RequestError("WayLine is being updated", "offline"));
  // The Linux helper may need interactive authorization, outside the control timeout.
  if (op === "start" && systemServices) return reply(run("wayline-ctl", ["start"], {}));
  return reply(run("wayline-ctl", ["request"], { stdin: "pipe", timeoutMs: 23000 }), JSON.stringify({ v: 1, op, ...fields }));
}

function reply<T>(child: ChildProcess, input?: string): Promise<T> {
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    child.on("stdout", (text) => { stdout += text; });
    child.on("stderr", (text) => { stderr += text; });
    child.on("exit", () => {
      try { resolve(decode<T>(stdout, stderr)); }
      catch (error) { reject(error); }
    });
    if (input === undefined) return;
    try {
      child.write(input);
      child.end();
    } catch (error) {
      child.kill();
      reject(error);
    }
  });
}
