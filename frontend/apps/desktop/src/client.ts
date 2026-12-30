import { appInfo, platform } from "nsh";
import process, { type ChildProcess, type SpawnOptions } from "process";
import type { Obstacle } from "wayline-native";
import type { Key } from "./locale";

import { failureKey, type CoreConflict, type Snapshot } from "../../shared/model";
export * from "../../shared/model";

type Reply<T> = { v: number; ok: true; data: T } | { v: number; ok: false; error: string; code: string; conflicts?: CoreConflict[] };

/** What went wrong. The keys of the service's codes, which name a message each. */
export type Failure = ReturnType<typeof failureKey> | "helperMissing" | (typeof obstacles)[Obstacle];

/** What stands in the way of the part of the app that captures connections. */
export const obstacles = {
  location: "extensionLocation", denied: "captureDenied", restart: "captureRestart", system: "extensionSystem", failed: "captureFailed",
} as const satisfies Record<Obstacle, Key>;

export class RequestError extends Error {
  readonly failure: Failure;
  constructor(message: string, readonly code: string, readonly conflicts?: CoreConflict[]) {
    super(message);
    this.failure = code === "capture_missing" && platform.os === "linux" ? "helperMissing" : failureKey(code);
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
  if (!reply.ok) throw new RequestError(reply.error, reply.code, reply.conflicts);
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
  return reply(run("wayline-ctl", ["request"], { stdin: "pipe", timeoutMs: op === "start" ? 115000 : 23000 }), JSON.stringify({ v: 1, op, ...fields }));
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
