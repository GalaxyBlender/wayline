import { appInfo, Clipboard, effect, Image, signal, Text, View } from "nsh";
import { Icon } from "nsh-icon";
import {
  Activity, Check, ChevronRight, CircleArrowUp, Globe, GlobeLock, History as HistoryIcon, Languages,
  Monitor, Moon, Palette, Power, Server, Sun, Waypoints, Wifi, Wrench,
} from "nsh-icon-lucide";
import { Badge, Button, Select, Switch, toast } from "nsh-shadcn";
import appIcon from "../wayline.png";
import { captureUnavailable } from "./capture";
import { autostart, RequestError, systemServices, type Autostart, type Connection, type DnsSettings } from "./client";
import { size } from "./connections";
import { ProxyEditor, proxyOption } from "./proxy-editor";
import { routeName } from "./rules";
import { openRelease, type Updates } from "./updates";
import { Confirm, Editor, Empty, Entry, invalidLink, Page, pageWidth, PickerField, Surface, type Model } from "./ui";
import { AppMark, Choices, Disclosure, Mark, RouteBadge } from "./visuals";

const providers = [
  { name: "Cloudflare", url: "https://cloudflare-dns.com/dns-query" },
  { name: "Google Public DNS", url: "https://dns.google/dns-query" },
  { name: "Quad9", url: "https://dns.quad9.net/dns-query" },
  { name: "Alibaba Public DNS", url: "https://dns.alidns.com/dns-query" },
  { name: "DNSPod", url: "https://doh.pub/dns-query" },
];

function ThemePreview(props: { theme: string }) {
  const dark = () => props.theme === "dark" || props.theme === "omarchy";
  const accent = () => props.theme === "omarchy" ? "bg-[#b29bf2]" : "bg-[#45cabc]";
  return <View class={`h-[56px] overflow-hidden rounded-md border border-border ${dark() ? "bg-[#11141a]" : "bg-[#f3f5f9]"}`}>
    <View class={`h-3 flex-row items-center gap-1 pl-2 ${dark() ? "bg-[#292f38]" : "bg-[#e0e6f0]"}`}>
      <View class={`h-1 w-1 rounded-full ${accent()}`} />
      <View class="h-1 w-1 rounded-full bg-[#98a5b9]" />
      <View class="h-1 w-1 rounded-full bg-[#98a5b9]" />
    </View>
    <View class="flex-1 flex-row">
      <View class={`w-[30%] gap-1.5 p-1.5 ${dark() ? "bg-[#1d222c]" : "bg-white"}`}>
        <View class={`h-1 rounded-full ${accent()}`} />
        <View class="h-1 w-[75%] rounded-full bg-[#8995aa]/40" />
        <View class="h-1 w-[60%] rounded-full bg-[#8995aa]/40" />
      </View>
      <View class={`flex-1 gap-1.5 p-2 ${props.theme === "system" ? "bg-[#202731]" : ""}`}>
        <View class="h-1 w-[70%] rounded-full bg-[#8995aa]/70" />
        <View class="h-1 rounded-full bg-[#8995aa]/35" />
        <View class={`h-1 w-[40%] rounded-full ${accent()}`} />
      </View>
    </View>
  </View>;
}

function UpdatesRow(props: { model: Model; updates: Updates; class: string }) {
  const { updates } = props;
  const { t } = props.model;
  const percent = () => updates.progress() === null ? "" : ` ${Math.round(updates.progress()! * 100)}%`;
  const detail = () => {
    switch (updates.state()) {
      case "checking": return t("checkingUpdates");
      case "checkFailed": return t("updateCheckFailed");
      case "installing": return t("updating") + percent();
      case "installFailed": return t("updateFailed");
    }
    return updates.available() ? t("updateRestarts") : updates.state() === "current" ? t("upToDate") : `WayLine ${appInfo().version}`;
  };
  return <View class={props.class}>
    <Mark icon={CircleArrowUp} tone="teal" />
    <View class="min-w-[180px] flex-1 gap-1">
      <Text class="text-sm font-medium text-foreground">{updates.available() ? `${t("updateAvailable")} · ${updates.available()!.version}` : t("updates")}</Text>
      <Text class={`text-xs ${/Failed$/.test(updates.state()) ? "text-destructive" : "text-muted-foreground"}`}>{detail()}</Text>
    </View>
    <If when={updates.available()} else={
      <Button label={t("checkUpdates")} variant="outline" size="sm" disabled={updates.working()} onPress={() => void updates.check()} />
    }>
      <Button label={t("whatsNew")} variant="ghost" size="sm" onPress={openRelease} />
      <Button label={t("updateNow")} size="sm" disabled={updates.working()} onPress={() => void updates.install()} />
    </If>
  </View>;
}

function LoginSettings(props: { model: Model; class: string }) {
  const { t } = props.model;
  const mode = signal<Autostart | null>(null);
  const pending = signal(false);
  const enabled = () => mode() === "services" || mode() === "routing";
  const change = async (next?: Exclude<Autostart, "partial">) => {
    if (pending()) return;
    pending.set(true);
    try {
      mode.set(await autostart(next));
    } catch (error) {
      if (next && !(error instanceof RequestError && error.code === "cancelled")) toast.error(t("autostartFailed"));
      mode.set(next ? await autostart().catch(() => null) : null);
    } finally {
      pending.set(false);
    }
  };
  let loaded: string | undefined;
  effect(() => {
    const backend = props.model.current()?.summary.capture_backend;
    if (backend && loaded !== backend && !pending()) {
      loaded = backend;
      void change();
    }
  });
  return <>
    <View class={props.class}>
      <Mark icon={Power} tone="teal" />
      <View class="min-w-0 flex-1 gap-1">
        <Text class="text-sm font-medium text-foreground">{t("autostart")}</Text>
        <Text class="text-xs text-muted-foreground">{t(pending() ? "working" : mode() === null ? "autostartFailed"
          : mode() === "partial" ? "autostartPartial" : "autostartHelp")}</Text>
      </View>
      <If when={mode() === null && !pending()} else={
        <Switch checked={enabled()} accessibilityLabel={t("autostart")} disabled={pending() || props.model.busy()}
          onCheckedChange={({ checked }) => void change(checked ? "services" : "off")} />
      }>
        <Button label={t("buttonRetry")} variant="outline" size="sm" onPress={() => void change()} />
      </If>
    </View>
    <If when={enabled()}>
      <View class={props.class}>
        <Mark icon={Waypoints} tone="violet" />
        <View class="min-w-0 flex-1 gap-1">
          <Text class="text-sm font-medium text-foreground">{t("routeAtLogin")}</Text>
          <Text class="text-xs text-muted-foreground">{t("routeAtLoginHelp")}</Text>
        </View>
        <Switch checked={mode() === "routing"} accessibilityLabel={t("routeAtLogin")} disabled={pending() || props.model.busy()}
          onCheckedChange={({ checked }) => void change(checked ? "routing" : "services")} />
      </View>
    </If>
  </>;
}

export function Settings(props: { model: Model; updates: Updates; omarchy: boolean }) {
  const { model } = props;
  const { t } = model;
  const config = model.config;
  const preferences = (key: "theme" | "language", value: string) =>
    void model.apply({ type: "preferences", theme: config()?.theme, language: config()?.language, [key]: value });
  const summary = () => model.current()?.summary;
  const canChangeCapture = () => summary()?.engine === "stopped" || summary()?.engine === "disconnected";
  const themes = () => [
    { id: "system", title: t("system"), icon: Monitor }, { id: "light", title: t("light"), icon: Sun },
    { id: "dark", title: t("dark"), icon: Moon }, ...(props.omarchy ? [{ id: "omarchy", title: "Omarchy", icon: Palette }] : []),
  ];
  const row = "min-h-[66px] flex-row items-center gap-3 px-4 py-3";
  const link = `${row} hover:bg-muted focus-visible:bg-accent disabled:opacity-60`;
  return <Page title={t("settings")}>
    <View class="gap-3">
      <Text class="text-[15px] font-semibold text-foreground">{t("appearance")}</Text>
      <View role="radiogroup" accessibilityLabel={t("appearance")} class="flex-row flex-wrap gap-3">
        <Each of={themes()} key={(item) => item.id}>{(item) => {
          const active = () => config()?.theme === item().id;
          return <View role="radio" focusable disabled={!model.ready()} testID={`theme-${item().id}`} accessibilityLabel={item().title}
            accessibilityState={{ checked: active() }} onPress={() => { if (!active()) preferences("theme", item().id); }}
            class={`grow gap-2.5 rounded-xl border p-2.5 focus-visible:bg-accent ${pageWidth() < 680 ? "w-[44%]" : "flex-1"} ${active() ? "border-primary bg-accent" : "border-border bg-card hover:bg-muted"}`}>
            <ThemePreview theme={item().id} />
            <View class="flex-row items-center gap-1.5 px-0.5">
              <Icon icon={item().icon} size={15} class="text-muted-foreground" />
              <Text class="min-w-0 flex-1 text-[13px] font-medium text-foreground">{item().title}</Text>
              <If when={active()}><Icon icon={Check} size={15} class="text-accent-foreground" /></If>
            </View>
          </View>;
        }}</Each>
      </View>
    </View>
    <View class="gap-3">
      <Text class="text-[15px] font-semibold text-foreground">{t("general")}</Text>
      <Surface>
        <View class={row}>
          <Mark icon={Languages} tone="violet" />
          <Text class="flex-1 text-sm font-medium text-foreground">{t("language")}</Text>
          <Select class="w-[165px]" accessibilityLabel={t("language")} value={config()?.language} disabled={!model.ready()}
            onValueChange={({ value }) => { if (value) preferences("language", value); }} items={[
              { value: "system", title: t("system") }, { value: "en", title: "English" }, { value: "zh-CN", title: "简体中文" }, { value: "zh-TW", title: "繁體中文" },
            ]} />
        </View>
        <If when={systemServices}><LoginSettings model={model} class={`${row} border-t border-border`} /></If>
        <If when={summary()?.capture_selectable}>
          <View class={`${row} border-t border-border`}>
            <Mark icon={Waypoints} tone="teal" />
            <View class="min-w-0 flex-1 gap-1">
              <Text class="text-sm font-medium text-foreground">{t("systemTun")}</Text>
              <Text class="text-xs text-muted-foreground">{t(canChangeCapture() ? "systemTunHelp" : "stopToChange")}</Text>
            </View>
            <Switch testID="system-tun" accessibilityLabel={t("systemTun")} checked={summary()?.capture_backend === "tun"}
              disabled={!model.ready() || !canChangeCapture()}
              onCheckedChange={({ checked }) => void model.apply({ type: "capture_mode", tun: checked })} />
          </View>
        </If>
        <View class={`${row} border-t border-border`}>
          <Mark icon={Server} tone="blue" />
          <Text class="flex-1 text-sm font-medium text-foreground">{t("outboundCore")}</Text>
          <Select class="w-[165px]" accessibilityLabel={t("outboundCore")} testID="default-core"
            value={config()?.default_core ?? "auto"} disabled={!model.ready()}
            onValueChange={({ value }) => { if (value) void model.apply({ type: "default_core", core: value === "auto" ? null : value }); }}
            items={[{ value: "auto", title: t("automaticCore") }, { value: "sing_box", title: "sing-box" }, { value: "concord", title: "Concord" }]} />
        </View>
        <View class={`${link} border-t border-border`} role="button" focusable accessibilityLabel={t("domainResolution")} testID="edit-dns"
          disabled={!model.ready() || !config() || summary()?.managed_dns === false}
          onPress={() => model.show((close) => <DnsEditor model={model} values={config()!.profile.dns} close={close} />)}>
          <Mark icon={Globe} tone="blue" />
          <View class="min-w-0 flex-1 gap-1">
            <Text class="text-sm font-medium text-foreground">{t("domainResolution")}</Text>
            <Text class="truncate text-xs text-muted-foreground">{config()?.profile.name ?? t("profile")}</Text>
          </View>
          <Text class="max-w-[52%] text-[13px] text-muted-foreground">{summary()?.managed_dns === false ? t("dnsUnsupported") :
            t(config()?.profile.dns.mode === "auto" ? "autoDns" : config()?.profile.dns.mode === "proxy_query" ? "proxy_query" : "system")}</Text>
          <Icon icon={ChevronRight} size={16} class="text-muted-foreground" />
        </View>
        <View class={`${row} border-t border-border`}>
          <Mark icon={Monitor} tone="blue" />
          <View class="min-w-0 flex-1 gap-1">
            <Text class="text-sm font-medium text-foreground">{t("bypassLoopback")}</Text>
            <Text class="text-xs text-muted-foreground">{t("bypassLoopbackHelp")}</Text>
          </View>
          <Switch checked={summary()?.capture_backend === "tun" || (config()?.bypass_loopback ?? false)} accessibilityLabel={t("bypassLoopback")}
            disabled={!model.ready() || summary()?.capture_backend === "tun"} onCheckedChange={({ checked }) =>
              void model.apply({ type: "bypass_loopback", enabled: checked })} />
        </View>
        <UpdatesRow model={model} updates={props.updates} class={`${row} flex-wrap border-t border-border`} />
      </Surface>
    </View>
    <View class="gap-3">
      <Text class="text-[15px] font-semibold text-foreground">{t("diagnostics")}</Text>
      <Surface>
        <View class={link} role="button" focusable accessibilityLabel={t("recentRecords")} disabled={!model.ready()}
          onPress={() => model.show((close) => <History model={model} close={close} />)}>
          <Mark icon={HistoryIcon} tone="orange" />
          <Text class="flex-1 text-sm font-medium text-foreground">{t("recentRecords")}</Text>
          <Icon icon={ChevronRight} size={16} class="text-muted-foreground" />
        </View>
        <View class={`${link} border-t border-border`} role="button" focusable accessibilityLabel={t("technical")}
          onPress={() => model.show((close) => <Diagnostics model={model} close={close} />)}>
          <Mark icon={Activity} />
          <Text class="flex-1 text-sm font-medium text-foreground">{t("technical")}</Text>
          <Badge label={t(model.online() ? summary()?.engine ?? "stopped" : "offline")} variant="secondary" />
          <Icon icon={ChevronRight} size={16} class="text-muted-foreground" />
        </View>
      </Surface>
    </View>
    <View class="flex-row items-center justify-center gap-2">
      <Image src={appIcon} class="h-5 w-5" />
      <Text class="text-[13px] text-muted-foreground">{`WayLine ${appInfo().version} · GPL-3.0`}</Text>
    </View>
  </Page>;
}

function DnsEditor(props: { model: Model; values: DnsSettings; close: () => void }) {
  const { model, values, close } = props;
  const { t } = model;
  const initialProfile = model.config()?.profile.id;
  let revision = model.config()?.revision;
  const mode = signal(values.mode);
  const proxy = signal(values.proxy || model.config()?.profile.proxies[0]?.id || "");
  const url = signal(values.url);
  const provider = signal(providers.find((item) => item.url === values.url)?.url ?? (values.url || values.url_withheld ? "custom" : providers[0].url));
  const include = signal(values.include);
  const exclude = signal(values.exclude);
  const expanded = signal(Boolean(values.include.length || values.exclude.length));
  const addingProxy = signal(false);
  const needsProxy = () => mode() !== "system";
  const save = async () => {
    const settings = { mode: mode(), proxy: proxy(), url: needsProxy() ? (provider() === "custom" ? url().trim() : provider()) : values.url, include: include(), exclude: exclude() };
    if (!await model.apply({ type: "dns", settings, keep_url: Boolean(values.url_withheld && !settings.url) }, revision)) return false;
    toast.success(t("saved"));
    return true;
  };
  const badUrl = () => invalidLink(url());
  return <Editor model={model} icon={Globe} title={t("domainResolution")} close={close}
    dirty={mode() !== values.mode || url() !== values.url || (needsProxy() && (proxy() !== values.proxy || provider() !== (values.url || providers[0].url) && provider() !== "custom"))
      || include() !== values.include || exclude() !== values.exclude}
    profileMenu save={save} canSave={initialProfile === model.config()?.profile.id &&
      (!needsProxy() || Boolean(proxy()) && (provider() !== "custom" || (url().trim() ? !badUrl() : Boolean(values.url_withheld))))}>
    <Choices label={t("dnsMethod")} testID="dns-mode" layout="list" value={mode()} set={mode.set} options={[
      { value: "system", title: t("system"), icon: Wifi, hint: t("systemDnsHelp") },
      { value: "auto", title: t("autoDns"), icon: Waypoints, hint: t("autoDnsHelp") },
      { value: "proxy_query", title: t("proxy_query"), icon: GlobeLock, hint: t("viaDnsHelp") },
    ]} />
    <If when={needsProxy() && model.current()?.summary.capture_backend === "windows"}>
      <Text class="text-sm text-muted-foreground">{t("windowsDnsHelp")}</Text>
    </If>
    <If when={needsProxy()}>
      <If when={model.config()?.profile.proxies.length} else={<Button label={t("addProxy")} icon="plus" variant="outline" onPress={() => addingProxy.set(true)} />}>
        <PickerField label={t("proxies")} value={proxy()} set={proxy.set} options={(model.config()?.profile.proxies ?? []).map(proxyOption)} />
      </If>
      <PickerField label={t("dnsProvider")} value={provider()} set={provider.set} options={[
        ...providers.map((item) => ({ value: item.url, title: item.name })), { value: "custom", title: t("custom") },
      ]} />
      <If when={provider() === "custom"}><Entry label={t("dnsEndpoint")} value={url()} set={url.set} type="url" placeholder={values.url_withheld ? t("keepSecret") : "https://…"}
        error={badUrl() ? t("malformedLink") : undefined} /></If>
      <Disclosure label={t("advanced")} expanded={expanded()} toggle={() => expanded.update((value) => !value)} />
      <If when={expanded()}>
        <DomainTags model={model} label={t("dnsInclude")} values={include()} set={include.set} />
        <DomainTags model={model} label={t("dnsExclude")} values={exclude()} set={exclude.set} hint={t("dnsExceptionHelp")} />
      </If>
    </If>
    <If when={addingProxy()}><ProxyEditor model={model} nested close={() => addingProxy.set(false)} onSaved={(id) => {
      revision = model.config()?.revision;
      proxy.set(id);
    }} /></If>
  </Editor>;
}

function DomainTags(props: { model: Model; label: string; hint?: string; values: string[]; set: (values: string[]) => void }) {
  const { model } = props;
  const draft = signal("");
  const add = () => {
    const values = draft().split(/[,\s]+/).map((value) => value.toLowerCase().replace(/\.$/, "")).filter(Boolean);
    props.set([...new Set([...props.values, ...values])]);
    draft.set("");
  };
  return <View class="gap-2">
    <View class="flex-row flex-wrap gap-1">
      <Each of={props.values} key={(value) => value}>{(value) => <Button size="sm" variant="secondary" icon="x"
        label={value()} accessibilityLabel={`${model.t("remove")} ${value()}`} onPress={() => props.set(props.values.filter((item) => item !== value()))} />}</Each>
    </View>
    <Entry label={props.label} value={draft()} set={draft.set} placeholder="example.com" hint={props.hint} />
    <Button label={model.t("addDomain")} size="sm" variant="outline" icon="plus" disabled={!draft().trim()} onPress={add} />
  </View>;
}

function History(props: { model: Model; close: () => void }) {
  const { model, close } = props;
  const { t } = model;
  const rows = signal<Connection[]>([]);
  const load = async () => rows.set(await model.run<Connection[]>("history") ?? []);
  void load();
  return <Editor model={model} icon={HistoryIcon} title={t("recentRecords")} close={close} footer={<>
    <Button label={t("refresh")} icon="refresh-cw" variant="outline" size="sm" disabled={!model.ready()} onPress={() => void load()} />
    <Confirm model={model} title={t("clear")} label={t("clear")} detail={t("confirmDeleteHelp")} action={async () => {
      await model.run("clear");
      if (!model.error()) { rows.set([]); return true; }
      return false;
    }} />
  </>}>
    <If when={rows().length === 0}><Empty title={t("noConnections")} /></If>
    <Each of={rows()} key={(row) => row.id}>{(row) => <View class="gap-2 border-b border-border pb-3">
      <View class="flex-row items-center gap-2.5">
        <AppMark name={row().process || t("unknown")} />
        <View class="min-w-0 flex-1 gap-1">
          <Text class="truncate text-sm font-semibold text-foreground">{row().process || t("unknown")}</Text>
          <Text class="truncate text-xs text-muted-foreground">{row().decision.hostname ?? row().target}</Text>
        </View>
        <View class="max-w-[145px]"><RouteBadge action={row().decision.route.action} name={routeName(model, row().decision.route)} /></View>
      </View>
      <View class="flex-row justify-between pl-10">
        <Text class="text-xs text-muted-foreground">{t(row().status)}</Text>
        <Text class="text-xs tabular-nums text-muted-foreground">{`↓ ${size(row().received)}  ↑ ${size(row().sent)}`}</Text>
      </View>
      <If when={row().error}><Text class="text-sm text-destructive">{t("proxyFailed")}</Text></If>
    </View>}</Each>
  </Editor>;
}

function Diagnostics(props: { model: Model; close: () => void }) {
  const { model, close } = props;
  const { t } = model;
  const summary = () => model.current()?.summary;
  const guidance = () => !model.online() ? "serviceHelp" : captureUnavailable(summary()) ? "captureUnavailable"
    : summary()?.engine === "disconnected" ? "routingDisconnectedHelp" : summary()?.engine === "paused" ? "pausedHelp"
      : summary()?.engine === "stopped" ? "notStartedHelp" : null;
  return <Editor model={model} icon={Wrench} title={t("technical")} close={close} footer={<Button label={t("copy")} icon="copy" onPress={async () => {
    if (await Clipboard.writeText(JSON.stringify(summary(), null, 2)) !== "failed") toast.success(t("copied"));
  }} />}>
    <View class="flex-row items-center gap-2">
      <Mark icon={Server} small />
      <Text class="flex-1 font-semibold text-foreground">{t("service")}</Text>
      <Badge label={t(model.online() ? summary()?.engine ?? "stopped" : "offline")} variant="secondary" />
    </View>
    <If when={guidance()}><Text class="text-sm text-muted-foreground">{t(guidance()!)}</Text></If>
    <Text class="text-sm text-muted-foreground">{`${t("active")} · ${summary()?.traffic.active_connections ?? "—"}`}</Text>
    <Text class="text-sm text-muted-foreground">{`${t("activeProxied")} · ${summary()?.traffic.active_proxied ?? "—"}`}</Text>
    <Text class="text-sm text-muted-foreground">{`${t("uncorrelated")} · ${summary()?.traffic.uncorrelated ?? "—"}`}</Text>
  </Editor>;
}
