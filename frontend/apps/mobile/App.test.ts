import { expect, open, test } from "nsh/test";

async function launch(platform: "ios" | "android", connected: boolean, rejectCore = false) {
  const changes: object[] = [];
  const app = await open("./App.tsx", {
    platform, locale: "en-US", width: 390, height: 844,
    host: { handlers: {
      "wayline.vpn": (message: unknown) => {
        if (message === "connected") return String(connected);
        if (message === "start" || message === "stop") {
          connected = message === "start";
          return "ok";
        }
        const command = JSON.parse(String(message));
        if (!connected || command.v !== 1) throw new Error("Invalid session");
        if (command.op === "apply") {
          expect(command.revision).toBe(7);
          if (rejectCore && command.change.type === "default_core") {
            return JSON.stringify({ ok: false, code: "unsupported_proxy",
              conflicts: [{ tag: "work/edge", core: "concord", field: "version" }] });
          }
          changes.push(command.change);
          return JSON.stringify({ ok: true });
        }
        if (command.op !== "snapshot") throw new Error("Unexpected request");
        return JSON.stringify({ ok: true, data: {
          summary: { app_rules: platform === "android", traffic: { active_connections: 0 } },
          connections: [],
          config: { revision: 7, default_core: null, profile: {
            id: "work", name: "Work", default_action: "direct", rules: [],
            proxies: [{ id: "edge", name: "Edge", core: null, udp: true, selection: { core: "sing_box" } }],
          } },
        } });
      },
    } },
  });
  return { app, changes };
}

test("a rejected global choice identifies the incompatible node and field", async () => {
  const { app } = await launch("android", true, true);
  await app.waitFor("Work");
  await app.press("Settings");
  await app.press("Automatic");
  await app.press("Concord");
  expect(app.texts().join(" ")).toContain("Edge · Concord · version");
  expect(app.texts()).toContain("Automatic");
});

test("Android consent, package rule and stop", async () => {
  const { app, changes } = await launch("android", false);
  await app.press("Start");
  await app.waitFor("No connections to display");
  await app.press("Rules");
  await app.type("Application package", "org.example.work");
  await app.type("Destination", "*.example");
  await app.press("Direct");
  await app.press("Edge");
  await app.press("Add rule");
  expect(changes[0]).toMatchObject({ type: "rule", rule: {
    process: "org.example.work", target: "*.example", protocol: "both", action: "edge",
  } });
  await app.press("Stop");
  await app.waitFor("Start");
});

test("iOS reconnects with device-wide rules and independent core choices", async () => {
  const { app, changes } = await launch("ios", true);
  await app.waitFor("Work");
  await app.press("Rules");
  expect(app.count("Application package")).toBe(0);
  await app.press("Add rule");
  expect(changes[0]).toMatchObject({ type: "rule", rule: { process: "*" } });
  await app.press("Settings");
  await app.press("Automatic");
  await app.press("Concord");
  await app.press("Proxies");
  await app.press("Use global setting");
  await app.press("Concord");
  expect(changes.slice(1)).toEqual([
    { type: "default_core", core: "concord" },
    { type: "proxy_core", id: "edge", core: "concord" },
  ]);
});
