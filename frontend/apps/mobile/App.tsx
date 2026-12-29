import { cleanup, host, locale, mount, safeArea, Scroll, signal, Text, View } from "nsh";
import { Button, Input, Select, type SelectProps } from "nsh/base";
import { coreName, describeConflicts, describeSelection, failureKey, type Snapshot } from "../shared/model";
import { translate, type Key } from "../shared/locale";

function Choice(props: SelectProps) {
  return <Select items={props.items} value={props.value} accessibilityLabel={props.accessibilityLabel}
    disabled={props.disabled} onChange={props.onChange}
    popupClass="bg-card border border-border rounded-xl p-2"
    itemClass="rounded-lg px-4 py-3 text-foreground selected:bg-accent focus:bg-accent"
    trigger={<View class="flex-row items-center rounded-xl border border-border bg-card px-4 py-3">
      <Text class="flex-1 text-foreground">{props.items?.find(item => item.value === props.value)?.title}</Text>
      <Text class="text-muted-foreground">▾</Text>
    </View>} />;
}

const pages = ["connections", "proxies", "rules", "settings"] as const;
const button = "items-center rounded-xl bg-primary px-5 py-3 active:opacity-80 disabled:opacity-50";
const input = "rounded-xl border border-border bg-card px-4 py-3 text-foreground";

function Mobile() {
  const snapshot = signal<Snapshot | null>(null);
  const busy = signal(false);
  const failure = signal("");
  const page = signal<typeof pages[number]>("connections");
  const link = signal("");
  const application = signal("");
  const target = signal("");
  const action = signal("direct");
  const protocol = signal("both");
  const profile = () => snapshot()?.config.profile;
  const t = (key: Key) => translate(key, locale());
  const cores = () => [{ value: "sing_box", title: "sing-box" }, { value: "concord", title: "Concord" }];
  const routes = (tcp = false) => [
    { value: "direct", title: t("direct") }, { value: "block", title: t("block") },
    ...(profile()?.proxies ?? []).filter(p => tcp || p.udp).map(p => ({ value: p.id, title: p.name })),
  ];
  async function request(op: string, args: object = {}) {
    const reply = JSON.parse(await call(JSON.stringify({ v: 1, op, ...args })));
    if (!reply.ok) throw new Error(reply.conflicts
      ? `${t("coreConflict")}\n${describeConflicts(reply.conflicts, snapshot()?.config)}` : t(failureKey(reply.code)));
    return reply.data;
  }
  async function refresh(operation?: () => Promise<void>) {
    if (busy()) return;
    busy.set(true);
    try {
      if (operation) { failure.set(""); await operation(); }
      snapshot.set(await call("connected") === "true" ? await request("snapshot") : null);
    } catch (error) {
      failure.set(error instanceof Error ? error.message : t("actionFailed"));
    } finally { busy.set(false); }
  }
  const apply = (change: object) => refresh(async () => {
    await request("apply", { revision: snapshot()!.config.revision, change });
  });
  void refresh();
  const timer = setInterval(() => void refresh(), 2500);
  cleanup(() => clearInterval(timer));
  return <View class="flex-1 bg-background" style={{ paddingTop: safeArea().top, paddingBottom: safeArea().bottom }}>
    <View class="flex-row items-center gap-4 px-5 py-4">
      <View class="flex-1 gap-1">
        <Text class="text-xl font-semibold text-foreground">WayLine</Text>
        <Text class="text-sm text-muted-foreground">{profile()?.name ?? t("stopped")}</Text>
      </View>
      <Button class={button} disabled={busy()}
        onPress={() => void refresh(async () => { await call(snapshot() ? "stop" : "start"); })}>
        <Text class="font-semibold text-primary-foreground">{t(snapshot() ? "stop" : "start")}</Text>
      </Button>
    </View>
    <If when={failure()}><Text class="px-5 text-sm text-destructive">{failure()}</Text></If>
    <Scroll class="flex-1"><View class="gap-4 p-5">
      <If when={snapshot()} else={<View class="gap-3 rounded-xl border border-border bg-card p-5">
        <Text class="text-lg font-semibold text-foreground">{t("vpnSetup")}</Text>
        <Text class="text-muted-foreground">{t("vpnIntro")}</Text>
      </View>}>
        <Text class="text-lg font-semibold text-foreground">{t(page())}</Text>
        <If when={page() === "connections"}>
          <Text class="text-muted-foreground">{`${t("active")} · ${snapshot()?.summary.traffic.active_connections}`}</Text>
          <If when={!snapshot()?.connections.length}><Text class="text-muted-foreground">{t("noConnections")}</Text></If>
          <Each of={snapshot()?.connections ?? []} key={row => row.id}>{row =>
            <View class="gap-1 border-b border-border py-3">
              <Text class="font-medium text-foreground">{row().process || t("unknown")}</Text>
              <Text class="text-sm text-muted-foreground">{row().decision.hostname ?? row().target}</Text>
              <Text class="text-xs text-muted-foreground">{row().selection ? describeSelection(row().selection!, t) : row().status}</Text>
            </View>
          }</Each>
        </If>
        <If when={page() === "proxies"}>
          <Input class={input} masked autoCorrect={false} autoCapitalize="none" autoComplete="off" accessibilityLabel={t("addProxy")} value={link()} placeholder="vless://…" onChange={e => link.set(e.value)} />
          <Button class={button} disabled={busy() || !link().trim()} onPress={() => void refresh(async () => {
            await request("import_proxies", { revision: snapshot()!.config.revision, content: link().trim() });
            link.set("");
          })}><Text class="font-semibold text-primary-foreground">{t("addProxy")}</Text></Button>
          <Each of={profile()?.proxies ?? []} key={p => p.id}>{p =>
            <View class="gap-2 border-b border-border py-3">
              <Text class="font-medium text-foreground">{p().name}</Text>
              <Text class="text-xs text-muted-foreground">{p().selection ? coreName(p().selection!.core) : t("proxyIncomplete")}</Text>
              <Choice accessibilityLabel={t("outboundCore")} disabled={busy()} value={p().core ?? "inherit"}
                items={[{ value: "inherit", title: t("inheritCore") }, ...cores()]}
                onChange={({ value }) => { if (value) void apply({ type: "proxy_core", id: p().id, core: value === "inherit" ? null : value }); }} />
            </View>
          }</Each>
        </If>
        <If when={page() === "rules"}>
          <If when={snapshot()?.summary.app_rules}>
            <Input class={input} autoCorrect={false} autoCapitalize="none" accessibilityLabel={t("packageName")} placeholder={t("packageName")} value={application()} onChange={e => application.set(e.value)} />
          </If>
          <Input class={input} autoCorrect={false} autoCapitalize="none" accessibilityLabel={t("target")} placeholder={t("target")} value={target()} onChange={e => target.set(e.value)} />
          <Choice accessibilityLabel={t("protocol")} value={protocol()} items={[
            {value: "both", title: "TCP + UDP"}, {value: "tcp", title: "TCP"}, {value: "udp", title: "UDP"}
          ]} onChange={({value}) => {
            if (!value) return;
            protocol.set(value);
            if (!routes(value === "tcp").some(item => item.value === action())) action.set("direct");
          }} />
          <Choice accessibilityLabel={t("route")} items={routes(protocol() === "tcp")} value={action()} onChange={({ value }) => { if (value) action.set(value); }} />
          <Button class={button} disabled={busy()} onPress={() => {
            const process = snapshot()?.summary.app_rules ? application().trim() || "*" : "*";
            void apply({ type: "rule", rule: { id: `rule-${Date.now()}`, name: (process === "*" ? target().trim() || t("allApps") : process).slice(0, 60),
              process, enabled: true, protocol: protocol(), target: target().trim() || "*", ports: "*", action: action() } });
          }}><Text class="font-semibold text-primary-foreground">{t("addRule")}</Text></Button>
          <Each of={profile()?.rules ?? []} key={r => r.id}>{r =>
            <View class="gap-1 border-b border-border py-3">
              <Text class="text-foreground">{r().name}</Text>
              <Text class="text-sm text-muted-foreground">{`${r().target} → ${routes(true).find(o => o.value === r().action)?.title}`}</Text>
              <Button class="py-3" disabled={busy()} onPress={() => void apply({ type: "remove_rule", id: r().id })}>
                <Text class="text-destructive">{t("remove")}</Text>
              </Button>
            </View>
          }</Each>
        </If>
        <If when={page() === "settings"}>
          <Text class="text-foreground">{t("outboundCore")}</Text>
          <Choice accessibilityLabel={t("outboundCore")} disabled={busy()} items={[{ value: "auto", title: t("automaticCore") }, ...cores()]}
            value={snapshot()?.config.default_core ?? "auto"}
            onChange={({ value }) => { if (value) void apply({ type: "default_core", core: value === "auto" ? null : value }); }} />
          <Text class="text-foreground">{t("defaultRoute")}</Text>
          <Choice accessibilityLabel={t("defaultRoute")} disabled={busy()} value={profile()?.default_action} items={routes()}
            onChange={({ value }) => { if (value) void apply({ type: "default_action", action: value }); }} />
        </If>
      </If>
    </View></Scroll>
    <If when={snapshot()}><View class="flex-row border-t border-border p-2">
      <Each of={pages}>{key => <View role="button" class="flex-1 items-center py-3" onPress={() => page.set(key())}>
        <Text class={key() === page() ? "text-sm font-semibold text-primary" : "text-sm text-muted-foreground"}>{t(key())}</Text>
      </View>}</Each>
    </View></If>
  </View>;
}

async function call(message: string) {
  if (!host.available()) {
    if (message === "connected") return "false";
    throw new Error(translate("offline", locale()));
  }
  const reply = await host.call<string | null>("wayline.vpn", message, {timeout: 65000});
  if (reply == null) throw new Error(translate("actionFailed", locale()));
  return reply;
}

mount(Mobile);
