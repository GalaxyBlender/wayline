import { Canvas, colorScheme, computed, effect, Scroll, signal, Text, View, windowSize, type Accessor, type JSX } from "nsh";
import { DataTable, type DataTableSort } from "nsh/base";
import { Button } from "nsh-shadcn";
import { Icon } from "nsh-icon";
import {
  ArrowDown, ArrowUp, ArrowUpRight, Ban, ChevronDown, ChevronRight, ChevronUp, CornerDownRight, GitBranch, Globe, Layers,
  LayoutList, Monitor, Power, Search, Server, Waypoints, WifiOff,
} from "nsh-icon-lucide";
import { captureUnavailable } from "./capture";
import { describeSelection, type Connection, type Snapshot } from "./client";
import { routeName, RuleEditor } from "./rules";
import { actionName, Editor, Empty, Header, pageInset, pageWidth, SearchField, type Model } from "./ui";
import { AppMark, Hint, Mark, RouteBadge } from "./visuals";

type Rate = { sent: number; received: number };
type Row = {
  id: number; app: string; target: string; rule: string; route: string; action: string;
  sent: string; received: string; speed: string; traffic: string;
  up: number; down: number; rate?: Rate;
};
const routes = [
  { id: "proxy", label: "proxyOnly", icon: Server },
  { id: "direct", label: "direct", icon: ArrowUpRight },
  { id: "all", label: "all", icon: LayoutList },
] as const;

export function size(bytes: number) {
  for (const [power, unit] of [[4, "TiB"], [3, "GiB"], [2, "MiB"], [1, "KiB"]] as const) {
    const scale = 1024 ** power;
    if (bytes >= scale) return `${(bytes / scale).toFixed(1)} ${unit}`;
  }
  return `${bytes} B`;
}

function host(row: Connection) {
  const colon = row.target.lastIndexOf(":");
  return row.decision.hostname ?? row.target.slice(0, colon).replace(/^\[|\]$/g, "");
}

function TrafficMeter(props: { label: string; series: Rate[]; field: keyof Rate; graph: boolean }) {
  const down = props.field === "received";
  const color = () => down ? (colorScheme() === "dark" ? "#60dbbf" : "#07856e")
    : (colorScheme() === "dark" ? "#8dafff" : "#416bd2");
  const latest = () => props.series.at(-1)?.[props.field];
  return <View class="flex-row items-center gap-2.5">
    <View class="gap-1">
      <View class="flex-row items-center gap-1">
        <Icon icon={down ? ArrowDown : ArrowUp} class={down ? "text-accent-foreground" : "text-[#416bd2] dark:text-[#8dafff]"} size={14} strokeWidth={2.5} />
        <Text class="text-xs font-medium text-muted-foreground">{props.label}</Text>
      </View>
      <Text class="min-w-[85px] text-[15px] font-semibold tabular-nums text-foreground">
        {latest() == null ? "—" : `${size(latest()!)}/s`}
      </Text>
    </View>
    <If when={props.graph}>
      <Canvas class="h-8 w-[72px]" draw={(ctx, box) => {
        const values = props.series.map((rate) => rate[props.field]);
        const max = Math.max(1, ...values);
        const base = box.height - 2;
        const dx = box.width / Math.max(1, values.length - 1);
        ctx.beginPath();
        ctx.moveTo(0, base - (values[0] ?? 0) / max * (base - 2));
        if (values.length < 2) ctx.lineTo(box.width, base - (values[0] ?? 0) / max * (base - 2));
        else values.forEach((value, i) => ctx.lineTo(i * dx, base - value / max * (base - 2)));
        ctx.lineWidth = 1.6;
        ctx.lineJoin = "round";
        ctx.strokeStyle = color();
        ctx.stroke();
        ctx.lineTo(box.width, base);
        ctx.lineTo(0, base);
        ctx.closePath();
        ctx.fillStyle = color();
        ctx.globalAlpha = 0.12;
        ctx.fill();
      }} />
    </If>
  </View>;
}

export function Connections(props: { model: Model; go: (page: "rules" | "proxies") => void; start: () => void; rates: Accessor<Record<number, Rate>> }) {
  const { model } = props;
  const { t } = model;
  const filter = signal("");
  const route = signal<typeof routes[number]["id"]>("proxy");
  const sort = signal<DataTableSort | null>(null);
  const selected = signal<Connection | null>(null);
  const raw = () => model.current()?.connections ?? [];
  const width = () => pageWidth() - pageInset() * 2;
  const compact = () => width() < 694;
  const tiny = () => width() < 530;
  const showSpeed = () => width() >= 905;
  const short = () => windowSize().height < 510;
  const open = (id?: number) => selected.set(raw().find((row) => row.id === id) ?? null);
  let service: string | number | undefined;
  effect(() => {
    const summary = model.current()?.summary;
    const session = summary?.session ?? summary?.pid;
    if (service !== session) selected.set(null);
    service = session;
  });
  const filtered = computed(() => {
    const query = filter().trim().toLowerCase();
    return raw().filter((row) =>
      (route() === "all" || row.decision.route.action === route()) &&
      (!query || `${row.process} ${row.target} ${host(row)} ${routeName(model, row.decision.route)} ${row.decision.rule_name ?? t("defaultRule")}`.toLowerCase().includes(query))
    );
  });
  const series = signal<Rate[]>([]);
  let seriesKey = "";
  let lastSample: Record<number, Rate> | undefined;
  effect(() => {
    const snapshot = model.current();
    const key = JSON.stringify([snapshot?.summary.session, snapshot?.summary.pid, route(), filter()]);
    const sample = props.rates();
    if (key === seriesKey && sample === lastSample) return;
    const reset = key !== seriesKey;
    seriesKey = key;
    lastSample = sample;
    const total = { sent: 0, received: 0 };
    let measured = false;
    for (const row of filtered()) {
      const rate = sample[row.id];
      if (!rate) continue;
      measured = true;
      total.sent += rate.sent;
      total.received += rate.received;
    }
    series.update((history) => measured ? [...(reset ? [] : history.slice(-29)), total] : []);
  });
  const rows = computed((): Row[] => {
    const rates = props.rates();
    const data = filtered().map((row) => {
      const rate = rates[row.id];
      const up = size(row.sent), down = size(row.received);
      const upRate = rate ? `${size(rate.sent)}/s` : "—", downRate = rate ? `${size(rate.received)}/s` : "—";
      const target = host(row);
      const app = row.process || t("unknown");
      return {
        id: row.id, app: tiny() ? `${app}\n${target}` : app,
        target: `${target}\n${row.protocol.toUpperCase()} · ${row.target.slice(row.target.lastIndexOf(":") + 1)}`,
        rule: row.decision.rule_name ?? t("defaultRule"), route: routeName(model, row.decision.route), action: row.decision.route.action,
        sent: showSpeed() ? up : `${up}\n${upRate}`, received: showSpeed() ? down : `${down}\n${downRate}`,
        up: row.sent, down: row.received, rate, speed: `↓ ${downRate}\n↑ ${upRate}`, traffic: `↓ ${down}\n↑ ${up}`,
      };
    });
    const order = sort();
    if (order?.key && order.direction) {
      const key = order.key;
      const sign = order.direction === "descending" ? -1 : 1;
      data.sort((left, right) => {
        switch (key) {
          case "sent": return sign * (left.up - right.up);
          case "received": return sign * (left.down - right.down);
          case "speed": return sign * ((left.rate ? left.rate.sent + left.rate.received : -1) - (right.rate ? right.rate.sent + right.rate.received : -1));
          case "traffic": return sign * (left.up + left.down - right.up - right.down);
          case "app": case "target": case "route": case "rule": return sign * left[key].localeCompare(right[key]);
          default: return 0;
        }
      });
    }
    return data;
  });
  const selectedIndex = computed(() => rows().findIndex((row) => row.id === selected()?.id));
  const engine = () => model.current()?.summary.engine;
  const overview = () => {
    const profile = model.config()?.profile;
    const rules = profile?.rules ?? [];
    return [
      { page: "rules", label: "enabledRules", icon: GitBranch, tone: "violet", value: `${rules.filter((rule) => rule.enabled).length} / ${rules.length}` },
      { page: "proxies", label: "proxies", icon: Server, tone: "teal", value: String(profile?.proxies.length ?? 0) },
      { page: "rules", label: "otherConnections", icon: CornerDownRight, tone: "blue",
        value: actionName(model, profile?.default_action) },
    ] as const;
  };
  const columns = computed(() => [
    { key: "app", icon: Monitor, title: t(compact() ? "shortApp" : "app"), width: tiny() ? 125 : compact() ? 95 : 121, grow: 1 },
    ...(tiny() ? [] : [{ key: "target", icon: Globe, title: t("target"), width: compact() ? 111 : 129, grow: 2 }]),
    { key: "rule", icon: GitBranch, title: t("rule"), width: compact() ? 77 : 88, grow: 1 },
    { key: "route", icon: Waypoints, title: t("route"), width: compact() ? 88 : 114, grow: 1 },
    ...(compact() ? [{ key: "traffic", icon: null, title: t("totalTraffic"), width: 109, align: "end" as const }] : [
      { key: "received", icon: ArrowDown, title: t("download"), width: 112, align: "end" as const },
      { key: "sent", icon: ArrowUp, title: t("upload"), width: 103, align: "end" as const },
      ...(showSpeed() ? [{ key: "speed", icon: null, title: t("speed"), width: 116, align: "end" as const }] : []),
    ]),
  ]);
  const changeSort = (key: string) => {
    const current = sort();
    sort.set(current?.key !== key ? { key, direction: "ascending" }
      : current.direction === "ascending" ? { key, direction: "descending" } : null);
  };
  return <View class="flex-1">
    <View class={`min-w-0 flex-1 flex-col ${short() ? "gap-2.5" : "gap-5"}`}
      style={{ padding: pageInset(), paddingTop: short() ? 12 : pageInset() }}>
        <Header title={t("connections")} count={model.online() ? rows().length : undefined} actions={
          <If when={model.online() && (engine() === "running" || engine() === "paused") && !short()}>
            <View class="flex-row items-center gap-4">
              <TrafficMeter label={t("download")} field="received" series={series()} graph={width() >= 700} />
              <View class="h-7 w-px bg-border" />
              <TrafficMeter label={t("upload")} field="sent" series={series()} graph={width() >= 700} />
            </View>
          </If>
        } />
        <If when={!model.online()}>
          <Empty icon={WifiOff} title={t(model.current() ? "offline" : "loading")} detail={t("serviceHelp")} />
        </If>
        <If when={model.online() && captureUnavailable(model.current()?.summary)}>
          <Empty icon={WifiOff} title={t("captureUnavailable")} action={<Button label={t("rules")} leading={<Icon icon={GitBranch} />} variant="outline" onPress={() => props.go("rules")} />} />
        </If>
        <If when={model.online() && !captureUnavailable(model.current()?.summary)}>
          <If when={raw().length === 0 && engine() === "stopped"}>
            <Scroll class="flex-1"><View class="gap-4">
            <Empty illustration icon={Waypoints} title={t("notStarted")} detail={t("notStartedHelp")} action={
              <Button class="mt-2" label={t("startRouting")} leading={<Icon icon={Power} size={16} />} disabled={!model.ready()} onPress={props.start} />
            } />
            <If when={!model.config()?.profile.rules.length && !model.config()?.profile.proxies.length} else={
              <View class="flex-row flex-wrap gap-3">
                <Each of={overview()} key={(item) => item.label}>{(item) => <View role="button" focusable accessibilityLabel={`${t(item().label)} ${item().value}`}
                  class="min-w-[150px] flex-1 flex-row items-center gap-3 rounded-xl border border-border bg-card px-4 py-3.5 hover:bg-muted focus-visible:bg-accent"
                  onPress={() => props.go(item().page)}>
                  <Mark icon={item().icon} tone={item().tone} />
                  <View class="min-w-0 flex-1 gap-1">
                    <Text class="truncate text-xs text-muted-foreground">{t(item().label)}</Text>
                    <Text class="truncate text-[15px] font-semibold tabular-nums text-foreground" tooltip={<Hint text={item().value} />}>{item().value}</Text>
                  </View>
                  <Icon icon={ChevronRight} size={16} class="shrink-0 text-muted-foreground" />
                </View>}</Each>
              </View>
            }>
              <View class="gap-2 rounded-xl border border-border bg-card p-4">
                <Text class="text-lg font-semibold text-foreground">{t("getStarted")}</Text>
                <Text class="text-sm text-muted-foreground">{t("chooseNext")}</Text>
                <View class="flex-row flex-wrap gap-2">
                  <Button label={t("proxies")} leading={<Icon icon={Server} />} variant="outline" onPress={() => props.go("proxies")} />
                  <Button label={t("rules")} leading={<Icon icon={GitBranch} />} variant="ghost" onPress={() => props.go("rules")} />
                </View>
              </View>
            </If>
            </View></Scroll>
          </If>
          <If when={raw().length > 0 || engine() !== "stopped"}>
            <If when={engine() === "paused"}><Text class="text-sm text-muted-foreground">{t("pausedHelp")}</Text></If>
            <View class="flex-row items-center justify-between gap-3">
              <View class="flex-row items-center gap-0.5 rounded-lg border border-border bg-muted p-[3px]" accessibilityLabel={t("filterRoute")}>
                <Each of={routes} key={(item) => item.id}>{(item) => {
                  const active = () => route() === item().id;
                  return <View role="button" focusable accessibilityLabel={t(item().label)} accessibilityState={{ selected: active() }}
                    testID={`route-${item().id}`} onPress={() => route.set(item().id)}
                    class={`h-7 flex-row items-center justify-center gap-1.5 rounded-md focus-visible:bg-accent ${compact() ? "px-2.5" : "px-3.5"} ${active() ? "bg-card" : "hover:bg-secondary"}`}>
                    <Icon icon={item().icon} size={14} class={active() ? "text-accent-foreground" : "text-muted-foreground"} />
                    <Text class={`text-[13px] ${active() ? "font-semibold text-accent-foreground" : "font-medium text-muted-foreground"}`}>{t(item().label)}</Text>
                  </View>;
                }}</Each>
              </View>
              <View class="min-w-0 flex-1 max-w-[334px]">
                <SearchField label={t("filter")} placeholder={t(width() < 620 ? "search" : "filter")} clear={t("clearFilter")} value={filter()} set={filter.set} />
              </View>
            </View>
            <If when={rows().length > 0} else={<Scroll class="flex-1">
              <If when={filter().trim()} else={
                <If when={route() === "proxy"} else={<Empty title={t("noConnections")} detail={t("noActiveHelp")} />}>
                  <Empty illustration icon={Server} title={t("noProxyConnections")} detail={t("noProxyHelp")} action={
                    <Button class="mt-2" size="sm" leading={<Icon icon={LayoutList} />} label={t("viewAll")} variant="outline" onPress={() => route.set("all")} />
                  } />
                </If>
              }>
                <Empty icon={Search} title={t("noMatches")} action={
                  <Button icon="x" label={t("clearFilter")} variant="outline" onPress={() => filter.set("")} />
                } />
              </If>
            </Scroll>}>
              <DataTable class="flex-1" testID="live-table" accessibilityLabel={t("connections")} data={rows()} sort={sort()}
                rowHeight={short() ? 46 : 57} headerHeight={short() ? 32 : 40} stripe={false} columnSelectable={false} movableColumns={false}
                selection={selectedIndex() < 0 ? null : { row: selectedIndex() }}
                onSelectionChange={({ selection }) => {
                  if (selection?.row != null) open(rows()[selection.row]?.id);
                }}
                onRowPress={({ row }) => open(rows()[row]?.id)}
                classes={{ root: "rounded-xl border border-border bg-card", header: "bg-muted/70 border-b border-border",
                  headerCell: "border-0", row: "border-b border-border", rowHover: "bg-muted", rowSelected: "bg-accent", cell: "border-0" }}
                columns={columns()}
                renderHeaderCell={(cell) => {
                  const column = () => columns()[cell.column] ?? cell;
                  const icon = () => columns()[cell.column]?.icon;
                  const direction = () => sort()?.key === column().key ? sort()?.direction : undefined;
                  const numeric = () => ["traffic", "sent", "received", "speed"].includes(column().key);
                  return <View class={`h-full w-full flex-row items-center gap-1 hover:bg-secondary focus-visible:bg-secondary ${cell.column === 0 ? "pl-4 pr-1" : "px-2.5"} ${numeric() ? "justify-end" : ""}`}
                    role="button" focusable testID={`sort-${column().key}`}
                    accessibilityLabel={`${column().title} · ${t(direction() === "ascending" ? "sortAscending" : direction() === "descending" ? "sortDescending" : "sortColumn")}`}
                    onPress={() => changeSort(column().key)}>
                    <If when={!compact() && icon() && !direction()}><Icon icon={icon()!} size={13} class="shrink-0 text-muted-foreground" /></If>
                    <Text class={`min-w-0 shrink truncate text-[12px] font-semibold ${direction() ? "text-accent-foreground" : "text-muted-foreground"}`}>{column().title}</Text>
                    <If when={direction()}><Icon icon={direction() === "ascending" ? ChevronUp : ChevronDown} size={13} class="text-accent-foreground" /></If>
                  </View>;
                }}
                renderCell={(cell) => {
                  const [text, secondary] = cell.text.split("\n");
                  if (cell.key === "app") return <View class="min-w-0 flex-1 flex-row items-center gap-2.5 pl-4 pr-1" tooltip={<Hint text={cell.text} />}>
                    <If when={!compact()}><AppMark name={text} /></If>
                    <View class="min-w-0 flex-1 gap-1">
                      <Text class="truncate text-[13px] font-semibold text-foreground">{text}</Text>
                      <If when={secondary}><Text class="truncate text-xs text-muted-foreground">{secondary}</Text></If>
                    </View>
                  </View>;
                  if (cell.key === "route") return <View class="min-w-0 flex-1 items-start justify-center px-2">
                    <RouteBadge action={rows()[cell.row]?.action} name={text} compact={compact()} />
                  </View>;
                  const numeric = ["sent", "received", "speed", "traffic"].includes(cell.key);
                  return <View class={`min-w-0 flex-1 justify-center gap-1 px-2.5 ${numeric ? "items-end" : ""}`} tooltip={<Hint text={cell.text} />}>
                    <Text class={`truncate text-[13px] text-foreground ${numeric ? "tabular-nums" : ""}`}>{text}</Text>
                    <If when={secondary}>
                      <Text class={`truncate text-xs tabular-nums ${cell.key === "traffic" || cell.key === "speed" ? "text-sidebar-foreground" : "text-muted-foreground"}`}>{secondary}</Text>
                    </If>
                  </View>;
                }} />
            </If>
          </If>
        </If>
    </View>
    <If when={selected()}>
      <ConnectionDetails model={model} connection={selected()!} rates={props.rates} close={() => selected.set(null)} />
    </If>
  </View>;
}

function Step(props: { icon: string; tone?: "blue" | "violet" | "teal"; label: string; value: string; last?: boolean }) {
  return <>
    <View class="flex-row items-center gap-3">
      <Mark icon={props.icon} tone={props.tone} small />
      <View class="min-w-0 flex-1 gap-1">
        <Text class="text-xs text-muted-foreground">{props.label}</Text>
        <Text class={`text-sm ${props.last ? "font-semibold text-accent-foreground" : "text-foreground"}`}>{props.value}</Text>
      </View>
    </View>
    <If when={!props.last}><View class="ml-3.5 h-4 w-px bg-input" /></If>
  </>;
}

function ConnectionDetails(props: { model: Model; connection: Connection; rates: Accessor<Record<number, Rate>>; close: () => void }) {
  const { model, close } = props;
  const { t } = model;
  // The last state stays visible after the connection ends.
  const row = signal(props.connection);
  const live = () => model.current()?.connections.find((item) => item.id === props.connection.id);
  effect(() => { const next = live(); if (next) row.set(next); });
  const decision = () => row().decision;
  const current = () => decision().profile_id === model.config()?.profile.id;
  const matchingRule = () => current() ? model.config()?.profile.rules.find((rule) => rule.id === decision().rule_id) : undefined;
  const profileName = () => model.config()?.profiles.find((profile) => profile.id === decision().profile_id)?.name;
  const rate = () => live() ? props.rates()[row().id] : undefined;
  const edit = (editor: (close: () => void) => JSX.Element) => { close(); model.show(editor); };
  return <Editor model={model} icon={Waypoints} title={t("details")} close={close} footer={<If when={current()}>
    <If when={matchingRule()}><Button label={t("openRule")} leading={<Icon icon={GitBranch} />} variant="outline" disabled={!model.ready()} onPress={() => {
      const rule = matchingRule();
      if (rule) edit((close) => <RuleEditor model={model} rule={rule} close={close} />);
    }} /></If>
    <Button label={t("createRule")} icon="plus" disabled={!model.ready()} onPress={() => {
      const seed = { process: row().executable ?? row().process, target: host(row()), protocol: row().protocol,
        port: row().target.slice(row().target.lastIndexOf(":") + 1), before: matchingRule()?.id };
      edit((close) => <RuleEditor model={model} seed={seed} close={close} />);
    }} />
  </If>}>
    <If when={!model.online() || !live()}>
      <Text class="text-sm text-muted-foreground">{t(model.online() ? "connectionEnded" : "staleConnections")}</Text>
    </If>
    <View class="flex-row items-center gap-3">
      <AppMark large name={row().process || t("unknown")} />
      <View class="min-w-0 flex-1 gap-1">
        <Text class="text-[16px] font-semibold text-foreground">{row().process || t("unknown")}</Text>
        <If when={decision().hostname}><Text class="text-sm text-foreground">{decision().hostname}</Text></If>
        <Text class="text-[13px] tabular-nums text-muted-foreground">{`${row().target} · ${row().protocol.toUpperCase()}`}</Text>
      </View>
    </View>
    <View class="rounded-xl border border-border p-4">
      <If when={profileName()}><Step icon={Layers} tone="blue" label={t("profile")} value={profileName()!} /></If>
      <Step icon={GitBranch} tone="violet" label={t("rule")} value={decision().rule_name ?? t("otherConnections")} />
      <Step last icon={decision().route.action === "proxy" ? Server : decision().route.action === "block" ? Ban : ArrowUpRight} label={t("route")} value={`${routeName(model, decision().route)}${row().selection ? ` · ${describeSelection(row().selection!, t)}` : ""}`} />
    </View>
    <View class="flex-row items-center gap-4">
      <Each of={["received", "sent"] as const}>{(field) => <View class="min-w-0 flex-1 gap-1">
        <View class="flex-row items-center gap-1">
          <Icon icon={field() === "received" ? ArrowDown : ArrowUp} size={14}
            class={field() === "received" ? "text-accent-foreground" : "text-[#416bd2] dark:text-[#8dafff]"} />
          <Text class="text-xs text-muted-foreground">{t(field() === "received" ? "download" : "upload")}</Text>
        </View>
        <Text class="text-[15px] font-semibold tabular-nums text-foreground">{size(row()[field()])}</Text>
        <Text class="text-xs tabular-nums text-muted-foreground">{rate() ? `${size(rate()![field()])}/s` : "—"}</Text>
      </View>}</Each>
    </View>
    <If when={!current()}><Text class="text-sm text-muted-foreground">{t("profileChanged")}</Text></If>
  </Editor>;
}

export function sampleRates(previous: Snapshot | null, current: Snapshot, elapsed: number): Record<number, Rate> {
  if (!previous || previous.summary.pid !== current.summary.pid || previous.summary.session !== current.summary.session || elapsed <= 0) return {};
  const old = new Map(previous.connections.map((row) => [row.id, row]));
  const result: Record<number, Rate> = {};
  for (const row of current.connections) {
    const last = old.get(row.id);
    if (last && last.sent <= row.sent && last.received <= row.received) {
      result[row.id] = { sent: Math.round((row.sent - last.sent) / elapsed), received: Math.round((row.received - last.received) / elapsed) };
    }
  }
  return result;
}
