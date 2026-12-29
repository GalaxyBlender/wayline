import { signal, Text, View } from "nsh";
import { Icon } from "nsh-icon";
import { ArrowDownNarrowWide, Gauge, Globe, Rocket, Search, Server, ShieldCheck, Zap } from "nsh-icon-lucide";
import {
  Badge, Button, DropdownMenuItem, DropdownMenuSeparator, Spinner,
} from "nsh-shadcn";
import { coreName, describeSelection, request, type Proxy } from "./client";
import { protocolName, protocols, transports } from "./protocols";
import { editProxy, ProxyEditor } from "./proxy-editor";
import {
  Confirm, Editor, Empty, Entry, Page, pageWidth, rowClass, RowDetail, RowMain, RowMenu, RowTitle, SearchField, Surface, usageText, type Model,
} from "./ui";
import { Hint, Mark } from "./visuals";

/** A latency in milliseconds, or why there is none. */
type Result = number | "testing" | "failed";
// Kept outside the page, so that results survive a visit to another one.
const results = signal<Record<string, Result>>({});
const parallelTests = 4;

function details(proxy: Proxy) {
  const transport = transports.find((item) => item.value === proxy.traits.transport)?.title;
  const quic = protocols.find((item) => item.id === proxy.protocol)?.quic;
  return [transport, quic ? undefined : proxy.traits.security?.toUpperCase(), proxy.udp ? undefined : "TCP",
    proxy.selection && coreName(proxy.selection.core)].filter(Boolean).join(" · ");
}

function ProxyMark(props: { proxy: Proxy }) {
  const look = () => protocols.find((item) => item.id === props.proxy.protocol)?.quic ? { icon: Rocket, tone: "violet" } as const
    : props.proxy.protocol === "http" ? { icon: Globe, tone: "blue" } as const
      : props.proxy.protocol === "socks" ? { icon: Server, tone: "neutral" } as const : { icon: ShieldCheck, tone: "teal" } as const;
  return <Mark icon={look().icon} tone={look().tone} />;
}

export function Proxies(props: { model: Model }) {
  const { model } = props;
  const { t } = model;
  const filter = signal("");
  const sorted = signal(false);
  const list = () => model.config()?.profile.proxies ?? [];
  const key = (proxy: Proxy) => `${model.config()?.profile.id}/${proxy.id}/${proxy.selection?.core}/${proxy.protocol}/${proxy.host}:${proxy.port}`;
  const result = (proxy: Proxy): Result | undefined => results()[key(proxy)];
  const record = (name: string, value?: Result) => results.update(({ [name]: _, ...rest }) => value === undefined ? rest : { ...rest, [name]: value });
  const latency = (proxy: Proxy) => { const value = result(proxy); return typeof value === "number" ? value : Infinity; };
  const measured = () => list().some((proxy) => latency(proxy) !== Infinity);
  const running = () => list().some((proxy) => result(proxy) === "testing");
  const visible = () => {
    const words = filter().trim().toLowerCase();
    const found = list().filter((proxy) => !words
      || `${proxy.name} ${protocolName(proxy)} ${details(proxy)} ${proxy.host}:${proxy.port}`.toLowerCase().includes(words));
    // Compared, not subtracted: two proxies without a result would give NaN.
    return sorted() && measured() ? [...found].sort((a, b) => latency(a) === latency(b) ? 0 : latency(a) < latency(b) ? -1 : 1) : found;
  };

  // Tests change nothing in the service, so they leave the rest of the app usable.
  const test = async (proxy: Proxy, target?: string) => {
    const name = key(proxy);
    if (results()[name] === "testing") return false;
    record(name, "testing");
    try {
      const reply = await request<{ latency_ms: number }>("test", { id: proxy.id, target });
      record(name, reply.latency_ms);
      return true;
    } catch {
      record(name, "failed");
      return false;
    }
  };
  const testAll = async () => {
    const queue = visible().filter((proxy) => !proxy.incomplete);
    const profile = model.config()?.profile.id;
    await Promise.all(Array.from({ length: parallelTests }, async () => {
      for (let next = queue.shift(); next && profile === model.config()?.profile.id; next = queue.shift()) await test(next);
    }));
  };
  const add = () => model.show((close) => <ProxyEditor model={model} close={close} />);
  const edit = (proxy: Proxy) => {
    const name = key(proxy);
    void editProxy(model, proxy, { copy: proxy.subscribed, onSaved: () => { if (!proxy.subscribed) record(name); } });
  };

  return <Page title={t("proxies")} count={list().length} actions={<View class="flex-row flex-wrap gap-2">
    <If when={list().length > 1}>
      <Button label={t(running() ? "testingProxy" : "testAll")} variant="outline" leading={<Icon icon={Gauge} size={16} />}
        disabled={!model.online() || running()} onPress={() => void testAll()} />
    </If>
    <Button label={t("addProxy")} icon="plus" onPress={add} disabled={!model.ready()} />
  </View>}>
    <If when={list().length === 0}><Empty illustration icon={Server} title={t("noProxies")} detail={t("noProxiesHelp")} /></If>
    <If when={list().length > 5}>
      <View class="flex-row items-center gap-2">
        <View class="min-w-0 flex-1"><SearchField label={t("searchProxies")} clear={t("clearFilter")} value={filter()} set={filter.set} /></View>
        <Button label={t(sorted() ? "originalOrder" : "sortByLatency")} variant={sorted() ? "secondary" : "outline"}
          leading={<Icon icon={ArrowDownNarrowWide} size={16} />} disabled={!measured()} onPress={() => sorted.update((value) => !value)} />
      </View>
    </If>
    <If when={list().length > 0 && visible().length === 0}>
      <Empty icon={Search} title={t("noProxyMatches")} action={
        <Button icon="x" label={t("clearFilter")} variant="outline" onPress={() => filter.set("")} />
      } />
    </If>
    <If when={visible().length > 0}><Surface>
      <Each of={visible()} key={(proxy) => proxy.id}>{(proxy) => {
        const removing = signal(false);
        const usage = () => usageText(model, proxy().usage);
        const press = () => t(proxy().subscribed ? "duplicate" : "edit");
        const state = () => result(proxy());
        const summary = () => typeof state() === "number" ? `${state()} ms` : state() === "failed" ? t("unreachable") : "";
        return <View class={rowClass(visible()[0]?.id === proxy().id)}>
          <RowMain disabled={!model.ready()} testID={`proxy-${proxy().id}`} label={`${press()} ${proxy().name}`} press={() => edit(proxy())}
            mark={<ProxyMark proxy={proxy()} />}>
            <RowTitle text={proxy().name}>
              <Badge variant="secondary" label={protocolName(proxy())} />
              <If when={proxy().subscribed && pageWidth() >= 620}><Badge variant="outline" label={t("subscribedProxy")} /></If>
            </RowTitle>
            <RowDetail text={[`${proxy().host.includes(":") ? `[${proxy().host}]` : proxy().host}:${proxy().port}`, details(proxy())].filter(Boolean).join(" · ")} />
            <If when={usage()}><RowDetail text={`${t("proxyUsage")} · ${usage()}`} /></If>
            <If when={proxy().incomplete}><RowDetail tone="error" text={t("proxyIncomplete")} /></If>
          </RowMain>
          <View role="button" focusable disabled={!model.online() || proxy().incomplete || state() === "testing"}
            accessibilityLabel={`${t("test")}${summary() ? ` · ${summary()}` : ""}`} tooltip={<Hint text={t(state() === "failed" ? "proxyFailed" : "test")} />}
            class="h-8 min-w-[74px] shrink-0 flex-row items-center justify-end gap-1.5 rounded-lg px-2 hover:bg-secondary focus-visible:bg-accent disabled:opacity-60"
            onPress={() => void test(proxy())}>
            <If when={state() === "testing"} else={<If when={summary()} else={<Icon icon={Zap} size={17} strokeWidth={1.8} class="text-sidebar-foreground" />}>
              <Text class={`text-[13px] font-medium tabular-nums ${state() === "failed" ? "text-destructive" : latency(proxy()) < 500 ? "text-success" : "text-warning"}`}>{summary()}</Text>
            </If>}>
              <Spinner />
            </If>
          </View>
          <RowMenu model={model}>
            <DropdownMenuItem label={t("outboundCore")} disabled={!model.ready() || proxy().incomplete}
              onSelect={() => model.show((close) => <CoreEditor model={model} proxy={proxy()} close={close} />)} />
            <If when={!proxy().subscribed}>
              <DropdownMenuItem label={t("edit")} icon="square-pen" disabled={!model.ready()} onSelect={() => edit(proxy())} />
            </If>
            <DropdownMenuItem label={t("duplicate")} icon="copy" disabled={!model.ready() || proxy().incomplete} onSelect={() => void editProxy(model, proxy(), { copy: true })} />
            <DropdownMenuItem label={t("testSettings")} icon="audio-waveform" disabled={!model.online() || proxy().incomplete}
              onSelect={() => model.show((close) => <ProxyTest model={model} close={close} proxy={proxy()} test={test} />)} />
            <If when={!proxy().subscribed}>
              <DropdownMenuSeparator />
              <DropdownMenuItem label={t("remove")} icon="trash-2" variant="destructive" disabled={!model.ready()} onSelect={() => removing.set(true)} />
            </If>
          </RowMenu>
          <If when={!proxy().subscribed}><Confirm model={model} open={removing} title={`${t("remove")} · ${proxy().name}`} label={t("remove")}
            detail={usage() ? `${t("proxyInUse")} ${usage()}` : t("confirmDeleteHelp")}
            action={() => model.apply({ type: "remove_proxy", id: proxy().id })} /></If>
        </View>;
      }}</Each>
    </Surface></If>
  </Page>;
}

function CoreEditor(props: { model: Model; proxy: Proxy; close: () => void }) {
  const t = props.model.t;
  const description = () => {
    const selected = props.proxy.selection;
    if (!selected) return t("proxyIncomplete");
    return describeSelection(selected, t);
  };
  return <Editor model={props.model} icon={Server} title={`${t("outboundCore")} · ${props.proxy.name}`} close={props.close} footer={
    <Text class="text-sm text-muted-foreground">{description()}</Text>
  }>
    <Each of={[null, "sing_box", "concord"] as const}>{(core) =>
      <Button label={core() ? coreName(core()!) : t("inheritCore")} variant={props.proxy.core === core() ? "default" : "outline"}
        disabled={!props.model.ready()} onPress={async () => {
          if (await props.model.apply({ type: "proxy_core", id: props.proxy.id, core: core() })) props.close();
        }} />
    }</Each>
  </Editor>;
}

function ProxyTest(props: { model: Model; close: () => void; proxy: Proxy; test: (proxy: Proxy, target?: string) => Promise<boolean> }) {
  const { model, proxy, close } = props;
  const { t } = model;
  const target = signal("");
  const state = signal<"idle" | "testing" | "failed">("idle");
  return <Editor model={model} icon={Gauge} title={`${t("test")} · ${proxy.name}`} close={close} footer={
    <Button label={t(state() === "testing" ? "testingProxy" : "test")} leading={<Icon icon={Zap} />} disabled={state() === "testing" || !model.online()} onPress={async () => {
      state.set("testing");
      if (await props.test(proxy, target().trim() || undefined)) close();
      else state.set("failed");
    }} />
  }>
    <Entry label={t("testTarget")} value={target()} set={target.set} placeholder="example.com:443" />
    <If when={state() === "failed"}><Text class="text-sm text-destructive">{t("proxyFailed")}</Text></If>
  </Editor>;
}
