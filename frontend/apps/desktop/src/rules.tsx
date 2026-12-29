import { cleanup, createAnimatedValue, signal, Text, View, type PanEvent, type ViewRef } from "nsh";
import { Badge, Button, DropdownMenuItem, DropdownMenuSeparator, Switch, toast } from "nsh-shadcn";
import { Icon } from "nsh-icon";
import {
  AppWindow, ArrowUpRight, Ban, ClipboardList, CloudDownload, CornerDownRight, FileCheck, FileStack,
  GitBranch, Globe, GripVertical, LayoutGrid, ListChecks, ListFilter, Network, Server, TextSearch, Waypoints,
} from "nsh-icon-lucide";
import type { Config, Decision, Failure, RoutingPreview, Rule, UpdateSettings } from "./client";
import { describeSelection } from "./client";
import { dailyUpdates, DownloadFields, RemoteState, sameSettings } from "./downloads";
import { validPort } from "./protocols";
import { ProxyEditor, proxyOption } from "./proxy-editor";
import {
  actionName, Confirm, Editor, Empty, Entry, id, invalidLink, invalidName, Page, pageWidth, Picker, PickerField, rowClass, RowDetail, RowMain, RowMenu,
  RowTitle, Surface, Working, type Model,
} from "./ui";
import { AppMark, Choices, Disclosure, Mark, RouteBadge } from "./visuals";

const downloadFailures: (Failure | null)[] = ["downloadFailed", "downloadProxyUnavailable", "listInvalid", "unsupportedContent", "contentTooLarge"];
const gfwlistUrl = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt";

export type RuleSeed = { process: string; target: string; protocol?: string; port?: string; before?: string };

const split = (value: string) => value.split(/[;,]/).map((part) => part.trim()).filter(Boolean);
const sourcesFor = (model: Model, target: string) => split(target).flatMap((value) => {
  const source = model.config()?.sources.find((item) => `@${item.id}` === value);
  return source ? [source] : [];
});

export function routeName(model: Model, route: Decision["route"]) {
  return route.action === "proxy" ? route.name : model.t(route.action);
}

export function Rules(props: { model: Model }) {
  const { model } = props;
  const { t } = model;
  const list = () => model.config()?.profile.rules ?? [];
  const add = () => model.show((close) => <RuleEditor model={model} close={close} />);
  const rows = new Map<string, ViewRef>();
  const dragging = signal<string | null>(null);
  const targetName = (target: string) => split(target).map((part) =>
    part === "*" ? t("allSites") : sourcesFor(model, part)[0]?.name ?? part
  ).join(", ");
  const summary = (rule: Rule) => `${rule.process === "*" ? t("allApps") : rule.process} · ${targetName(rule.target)}`;
  const defaults = () => [{ value: "direct", title: t("direct") }, { value: "block", title: t("block") },
    ...(model.config()?.profile.proxies ?? []).filter((proxy) => proxy.udp).map(proxyOption)];
  const place = (rule: Rule, before?: string, revision?: number) => model.apply({ type: "place_rule", id: rule.id, before: before ?? null }, revision);
  return <Page title={t("rules")} count={list().length} detail={t("ordered")} actions={<View class="flex-row flex-wrap gap-2">
    <Button label={t("testRule")} variant="outline" leading={<Icon icon={TextSearch} />} disabled={!model.ready()} onPress={() => model.show((close) => <RuleTester model={model} close={close} />)} />
    <Button label={t("addRule")} icon="plus" disabled={!model.ready()} onPress={add} />
  </View>}>
    <If when={list().length === 0}><Empty illustration icon={GitBranch} title={t("noRules")} detail={t("noRulesHelp")} /></If>
    <Surface>
      <Each of={list()} key={(rule) => rule.id}>{(rule) => {
        const index = () => list().findIndex((item) => item.id === rule().id);
        const sources = () => sourcesFor(model, rule().target);
        const ruleId = rule().id;
        const removing = signal(false);
        const edit = () => model.show((close) => <RuleEditor model={model} close={close} rule={rule()} />);
        const move = createAnimatedValue(0);
        let dragRevision: number | undefined;
        cleanup(() => rows.delete(ruleId));
        const drop = async ({ cancelled, origin, translation }: PanEvent) => {
          move.set(0);
          dragging.set(null);
          if (cancelled || Math.abs(translation.y) < 8 || !model.ready()) return;
          const others = list().filter((item) => item.id !== ruleId);
          const positions = await Promise.all(others.map((item) => rows.get(item.id)?.measure()));
          const y = origin.y + translation.y;
          const destination = positions.findIndex((item) => item && y < item.pagePosition.y + item.bounds.size.height / 2);
          const before = others[destination]?.id;
          if (before !== list()[index() + 1]?.id) {
            await place(rule(), before, dragRevision);
          }
        };
        return <View ref={(view) => rows.set(ruleId, view)}
          class={`${rowClass(index() === 0)} ${dragging() === ruleId ? "bg-accent" : ""}`}>
          <View class="h-9 w-9 shrink-0 cursor-grab flex-row items-center gap-1.5" pan={model.ready() ? { y: move } : undefined}
            onPanStart={() => { dragRevision = model.config()?.revision; dragging.set(ruleId); }} onPanEnd={drop}
            accessibilityLabel={`${t("rulePriority")} ${index() + 1}`}>
            <Icon icon={GripVertical} class="text-muted-foreground" size={15} />
            <Text class="text-[13px] tabular-nums text-muted-foreground">{String(index() + 1)}</Text>
          </View>
          <RowMain disabled={!model.ready()} dimmed={!rule().enabled} label={`${t("edit")} ${rule().name}`} press={edit} mark={
            <If when={rule().process !== "*"} else={
              <Mark icon={sources().length ? FileStack : rule().target === "*" ? LayoutGrid : Globe}
                tone={sources().length ? "violet" : rule().target === "*" ? "neutral" : "blue"} />
            }>
              <AppMark large name={rule().process} />
            </If>}>
            <RowTitle text={rule().name} />
            <If when={rule().name !== summary(rule())}><RowDetail text={summary(rule())} /></If>
            <Each of={sources()} key={(source) => source.id}>{(source) =>
              <If when={source().report.unresolved_exceptions} else={<If when={source().remote}><RemoteState model={model} remote={source().remote!} /></If>}>
                <RowDetail tone="error" text={t("listUnusable")} />
              </If>}
            </Each>
          </RowMain>
          <View class={`shrink-0 ${pageWidth() < 560 ? "max-w-[96px]" : "max-w-[160px]"} ${rule().enabled ? "" : "opacity-60"}`}>
            <RouteBadge action={rule().action} name={actionName(model, rule().action)} />
          </View>
          <Switch checked={rule().enabled} accessibilityLabel={rule().name}
            disabled={!model.ready() || sources().some((item) => item.report.accepted === 0)} onCheckedChange={({ checked }) =>
            void model.apply({ type: "rule", rule: { ...rule(), enabled: checked } })} />
          <RowMenu model={model}>
            <DropdownMenuItem label={t("edit")} icon="square-pen" disabled={!model.ready()} onSelect={edit} />
            <DropdownMenuItem label={t("duplicate")} icon="copy" disabled={!model.ready()}
              onSelect={() => model.show((close) => <RuleEditor model={model} close={close} rule={rule()} copy />)} />
            <DropdownMenuItem label={t("up")} icon="arrow-up" disabled={!model.ready() || index() <= 0}
              onSelect={() => void place(rule(), list()[index() - 1]?.id)} />
            <DropdownMenuItem label={t("down")} icon="arrow-down" disabled={!model.ready() || index() >= list().length - 1}
              onSelect={() => void place(rule(), list()[index() + 2]?.id)} />
            <Each of={sources()} key={(source) => source.id}>{(source) =>
              <DropdownMenuItem label={`${t("sourceInfo")} · ${source().name}`} icon="file-text"
                onSelect={() => model.show((close) => <ListDetails model={model} source={source().id} close={close} />)} />}
            </Each>
            <DropdownMenuSeparator />
            <DropdownMenuItem label={t("remove")} icon="trash-2" variant="destructive" disabled={!model.ready()} onSelect={() => removing.set(true)} />
          </RowMenu>
          <Confirm model={model} open={removing} title={`${t("remove")} · ${rule().name}`} label={t("remove")} detail={t("confirmDeleteHelp")}
            action={() => model.apply({ type: "remove_rule", id: rule().id })} />
        </View>;
      }}</Each>
      <View class={`flex-row items-center gap-2 bg-muted/50 px-3 py-3.5 ${list().length ? "border-t border-border" : ""}`}>
        <View class="w-9 items-center"><Icon icon={CornerDownRight} size={16} class="text-muted-foreground" /></View>
        <Text class="min-w-0 flex-1 px-2 text-sm font-medium text-foreground">{t("otherConnections")}</Text>
        <Picker class="w-[200px] bg-card" label={t("defaultRoute")} value={model.config()?.profile.default_action} disabled={!model.ready()}
          options={defaults()} set={(action) => void model.apply({ type: "default_action", action })} />
      </View>
    </Surface>
  </Page>;
}

export function RuleEditor(props: { model: Model; close: () => void; rule?: Rule; copy?: boolean; seed?: RuleSeed }) {
  const { model, close, rule, copy, seed } = props;
  const { t } = model;
  const active = model.config()?.profile.id;
  const revision = signal(model.config()?.revision);
  const saved = copy ? undefined : rule;
  const ruleId = saved?.id ?? id("rule");
  // A copy goes right after the original.
  const rules = model.config()?.profile.rules ?? [];
  const initialPosition = copy && rule ? rules[rules.findIndex((item) => item.id === rule.id) + 1]?.id ?? ":last" : seed?.before ?? ":first";
  const listId = id("list");
  const advanced = signal(false);
  const inlineProxy = signal(false);
  const testing = signal(false);
  const name = signal(rule?.name ?? "");
  const initialTarget = rule?.target ?? seed?.target ?? "*";
  const initialProcess = rule?.process ?? seed?.process ?? "*";
  const parts = split(initialTarget);
  const existingSource = parts.length === 1 && parts[0].startsWith("@") ? parts[0].slice(1) : "";
  const initialMode = initialTarget === "*" ? "any" : existingSource ? "existing" :
    parts.some((part) => part.startsWith("@")) ? "keep" : parts.some((part) => part.includes(":") || /^\d+\.\d+/.test(part)) ? "ip" : "domain";
  const mode = signal(initialMode);
  const scope = signal(initialProcess === "*" ? "all" : "app");
  const app = signal(initialProcess === "*" ? "" : initialProcess);
  const target = signal(["ip", "domain"].includes(mode()) ? initialTarget : "");
  const sourceId = signal(existingSource);
  const route = signal(rule?.action ?? "direct");
  const usesProxy = () => route() !== "direct" && route() !== "block";
  const proxies = () => model.config()?.profile.proxies ?? [];
  let lastProxy = usesProxy() ? route() : "";
  const chooseRoute = (value: string) => {
    if (usesProxy()) lastProxy = route();
    if (value === "proxy") {
      route.set(lastProxy || (proxies().length === 1 ? proxies()[0].id : ""));
    } else route.set(value);
  };
  const ports = signal(rule?.ports === "*" ? "" : rule?.ports ?? "");
  const position = signal(initialPosition);
  const protocol = signal(rule?.protocol ?? seed?.protocol ?? "both");
  const url = signal("");
  const listText = signal("");
  const format = signal("domains");
  const updates = signal<UpdateSettings>(dailyUpdates);
  const failedOnline = signal(false);
  const appOptions = () => [...new Set((model.current()?.connections ?? []).map((row) => row.executable ?? row.process))]
    .filter(Boolean).map((path) => ({ value: path, title: path.split(/[\\/]/).at(-1) ?? path }));
  const isOnlineList = () => mode() === "gfw" || mode() === "online";
  const newSource = () => isOnlineList() || mode() === "paste";
  const badName = () => invalidName(name());
  const badUrl = () => invalidLink(url());
  const tcpOnly = () => model.config()?.profile.proxies.find((proxy) => proxy.id === route())?.udp === false;
  const scopeName = () => scope() === "all" ? t("allApps") : (app().trim().split(/[\\/]/).at(-1) || t("selectedApp"));
  const targetName = () => {
    switch (mode()) {
      case "gfw": return "GFWList";
      case "online": return t("customList");
      case "paste": return t("pastedList");
      case "existing": return model.config()?.sources.find((source) => source.id === sourceId())?.name ?? t("existingList");
      case "keep": return rule?.name ?? t("existingConditions");
      case "domain": case "ip": return target().trim() || t("target");
      default: return t("allSites");
    }
  };
  const listDraft = () => newSource() ? {
    id: listId,
    name: mode() === "gfw" ? "GFWList" : name().trim() || targetName(),
    format: mode() === "gfw" ? "autoproxy" : format(),
    ...(isOnlineList() ? { remote: { url: mode() === "gfw" ? gfwlistUrl : url().trim(), ...updates() } } : { text: listText() }),
  } : undefined;
  const payload = () => {
    let match = "*";
    if (mode() === "keep") match = initialTarget;
    if (mode() === "domain" || mode() === "ip") match = target().trim();
    if (mode() === "existing") match = `@${sourceId()}`;
    if (newSource()) match = `@${listId}`;
    const generatedName = Array.from(`${scopeName()} · ${targetName()}`).slice(0, 63);
    const encoder = new TextEncoder();
    while (encoder.encode(generatedName.join("")).length > 63) generatedName.pop();
    return {
      revision: revision(),
      before: position().startsWith(":") ? undefined : position(),
      at_end: position() === ":last",
      rule: { id: ruleId, name: name().trim() || generatedName.join(""),
        enabled: rule?.enabled ?? true, process: scope() === "all" ? "*" : app().trim(),
        target: match, ports: ports().trim() || "*", protocol: protocol(), action: route() },
      list: listDraft(),
    };
  };
  const wellFormed = () => active === model.config()?.profile.id && !badName() &&
    (!usesProxy() || proxies().some((proxy) => proxy.id === route())) &&
    (scope() === "all" || Boolean(app().trim())) && (!tcpOnly() || protocol() === "tcp") &&
    (mode() !== "existing" || Boolean(sourceId()) && (!rule?.enabled || Boolean(model.config()?.sources.find((source) => source.id === sourceId())?.report.accepted))) &&
    (!["domain", "ip"].includes(mode()) || Boolean(target().trim())) &&
    (mode() !== "online" || Boolean(url().trim()) && !badUrl()) && (mode() !== "paste" || Boolean(listText().trim()));
  const save = async (defer = false) => {
    const draft = payload();
    const done = await model.run<Config>("save_rule", defer ? {
      ...draft, defer_download: true, rule: { ...draft.rule, enabled: false },
    } : draft);
    if (done) {
      toast.success(t("saved"));
      return true;
    }
    failedOnline.set(!saved && isOnlineList() && downloadFailures.includes(model.error()));
    if (active === model.config()?.profile.id && model.error() === "conflict"
      && (!saved || JSON.stringify(saved) === JSON.stringify(model.config()?.profile.rules.find((item) => item.id === saved.id)))) {
      revision.set(model.config()?.revision);
    }
    return false;
  };
  return <Editor model={model} icon={GitBranch} title={t(copy ? "duplicate" : rule ? "editRule" : "addRule")} detail={seed ? t("ruleAppliesNext") : undefined} close={close}
    dirty={Boolean(url() || listText() || sourceId() !== existingSource || position() !== initialPosition)
      || name() !== (rule?.name ?? "") || mode() !== initialMode
      || scope() !== (initialProcess === "*" ? "all" : "app") || app() !== (initialProcess === "*" ? "" : initialProcess)
      || route() !== (rule?.action ?? "direct") || target() !== (["ip", "domain"].includes(mode()) ? initialTarget : "")
      || ports() !== (rule?.ports === "*" ? "" : rule?.ports ?? "") || protocol() !== (rule?.protocol ?? seed?.protocol ?? "both") || newSource()}
    profileMenu save={() => save()} canSave={wellFormed()}
    footer={<>
      <If when={failedOnline() && isOnlineList()}><Button label={t("saveDisabled")} variant="ghost"
        disabled={!wellFormed() || !model.ready()} onPress={async () => { if (await save(true)) close(); }} /></If>
      <Button label={t(testing() ? "keepEditing" : "testDraft")} icon={testing() ? "square-pen" : "search"} variant="outline"
        disabled={!testing() && (!model.ready() || !wellFormed())} onPress={() => testing.update((value) => !value)} />
    </>}>
    <If when={!testing()} else={<TesterFields model={model} input={() => payload()} ruleId={ruleId} seed={seed} />}>
    <Choices label={t("appScope")} value={scope()} set={scope.set} testID="rule-scope"
      options={[{ value: "all", title: t("allApps"), icon: LayoutGrid }, { value: "app", title: t("selectedApp"), icon: AppWindow }]} />
    <If when={scope() === "app"}>
      <If when={appOptions().length > 0}><PickerField label={t("app")} value={app()} set={app.set} options={appOptions()} placeholder={t("selectedApp")} /></If>
      <Entry label={t("process")} value={app()} set={app.set} placeholder="firefox" />
    </If>
    <Choices label={t("target")} value={mode()} set={mode.set} testID="rule-target" layout="tiles" options={[
      { value: "any", title: t("allSites"), icon: Waypoints }, { value: "domain", title: t("website"), icon: Globe },
      { value: "ip", title: t("ipAddress"), icon: Network }, { value: "gfw", title: "GFWList", icon: ListFilter },
      { value: "online", title: t("customList"), icon: CloudDownload }, { value: "paste", title: t("pastedList"), icon: ClipboardList },
      ...(model.config()?.sources.length ? [{ value: "existing", title: t("existingList"), icon: FileStack }] : []),
      ...(parts.length > 1 && parts.some((part) => part.startsWith("@")) ? [{ value: "keep", title: t("existingConditions"), icon: FileCheck }] : []),
    ]} />
    <If when={mode() === "domain" || mode() === "ip"}>
      <Entry label={t(mode() === "domain" ? "website" : "ipAddress")} value={target()} set={target.set} placeholder={mode() === "domain" ? "example.com" : "192.168.1.0/24"} />
    </If>
    <If when={mode() === "existing"}>
      <PickerField label={t("selectedList")} value={sourceId()} set={sourceId.set} options={(model.config()?.sources ?? []).map((source) =>
        ({ value: source.id, title: source.name }))} />
    </If>
    <If when={mode() === "online"}><Entry label={t("listUrl")} value={url()} set={url.set} type="url" placeholder="https://…"
      error={badUrl() ? t("malformedLink") : undefined} /></If>
    <If when={mode() === "paste"}><Entry label={t("pastedList")} value={listText()} set={listText.set} multiline placeholder="example.com" /></If>
    <If when={newSource() && mode() !== "gfw"}>
      <PickerField label={t("format")} value={format()} set={format.set} options={[{ value: "domains", title: t("website") },
        { value: "cidr", title: t("ipAddress") }, { value: "autoproxy", title: "AutoProxy / GFWList" }]} />
    </If>
    <Choices testID="rule-route" label={t("route")} value={usesProxy() ? "proxy" : route()} set={chooseRoute} options={[
      { value: "direct", title: t("direct"), icon: ArrowUpRight }, { value: "proxy", title: t("proxy"), icon: Server },
      { value: "block", title: t("block"), icon: Ban },
    ]} />
    <If when={usesProxy()}>
      <If when={proxies().length} else={<Button label={t("addProxy")} variant="outline" icon="plus" onPress={() => inlineProxy.set(true)} />}>
        <PickerField testID="rule-proxy" label={t("proxy")} placeholder={t("selectProxy")} value={route() || null} set={route.set}
          options={proxies().map(proxyOption)} />
      </If>
    </If>
    <If when={inlineProxy()}>
      <ProxyEditor model={model} nested close={() => inlineProxy.set(false)} onSaved={(id) => {
        revision.set(model.config()?.revision);
        route.set(id);
      }} />
    </If>
    <If when={tcpOnly() && protocol() !== "tcp"}>
      <Text class="text-sm text-destructive">{t("proxyTcpOnly")}</Text>
      <Button variant="outline" label="TCP" onPress={() => protocol.set("tcp")} />
    </If>
    <Disclosure label={t("advanced")} expanded={advanced()} toggle={() => advanced.update((value) => !value)} />
    <If when={advanced()}>
      <Entry label={t("ruleName")} value={name()} set={name.set} placeholder={`${scopeName()} · ${targetName()}`}
        error={badName() ? t("invalidName") : undefined} />
      <Entry label={t("ports")} value={ports()} set={ports.set} placeholder="443" />
      <Choices label={t("protocol")} value={protocol()} set={protocol.set} options={protocolOptions(t("all"))} />
      <If when={!saved}><PickerField label={t("rulePriority")} value={position()} set={position.set} options={[
        { value: ":first", title: t("firstRule") }, ...(model.config()?.profile.rules ?? []).map((item) =>
          ({ value: item.id, title: `${t("beforeRule")} ${item.name}` })), { value: ":last", title: t("lastRule") },
      ]} /></If>
      <If when={isOnlineList()}>
        <DownloadFields model={model} value={updates()} set={updates.set} />
      </If>
    </If>
    </If>
  </Editor>;
}

function protocolOptions(any?: string) {
  return [...(any ? [{ value: "both", title: any }] : []), { value: "tcp", title: "TCP" }, { value: "udp", title: "UDP" }];
}

function RuleTester(props: { model: Model; close: () => void }) {
  return <Editor model={props.model} icon={TextSearch} title={props.model.t("testRule")} close={props.close}>
    <TesterFields model={props.model} />
  </Editor>;
}

function TesterFields(props: { model: Model; input?: () => Record<string, unknown>; ruleId?: string; seed?: RuleSeed }) {
  const { model } = props;
  const { t } = model;
  const app = signal(props.seed?.process ?? "");
  const host = signal(props.seed?.target ?? "");
  const port = signal(props.seed?.port ?? "443");
  const protocol = signal(props.seed?.protocol ?? "tcp");
  const result = signal<RoutingPreview | null>(null);
  return <>
    <Entry label={t("process")} value={app()} set={app.set} placeholder="firefox" />
    <View class="flex-row gap-3">
      <View class="min-w-0 flex-1"><Entry label={t("host")} value={host()} set={host.set} placeholder="example.com" /></View>
      <View class="w-[104px]"><Entry label={t("port")} value={port()} set={port.set} error={port() && !validPort(port()) ? t("invalidPort") : undefined} /></View>
    </View>
    <Choices label={t("protocol")} value={protocol()} set={protocol.set} options={protocolOptions()} />
    <Button label={t("preview")} icon="search" variant="outline" disabled={!model.ready() || !host().trim() || !validPort(port())}
      onPress={async () => result.set(await model.run<RoutingPreview>(props.input ? "explain_draft" : "explain", {
        ...props.input?.(), process: app(), host: host().trim(), port: Number(port()), protocol: protocol(),
      }))} />
    <If when={result()}><View class="items-start gap-2 rounded-xl bg-muted p-3.5">
      <If when={result()!.bypassed_loopback}
        else={<If when={!result()!.requires_identity} else={<Text class="text-sm text-destructive">{t("previewNeedsApp")}</Text>}>
          <Badge label={routeName(model, result()!.route)} variant="secondary" />
          <If when={result()?.selection}><Badge label={describeSelection(result()!.selection!, t)} variant="outline" /></If>
          <Text class="text-sm text-foreground">{`${t("previewMatched")} · ${result()!.rule_name ?? t("otherConnections")}`}</Text>
          <If when={props.ruleId && result()!.rule_id !== props.ruleId}><Text class="text-sm text-muted-foreground">{t("ruleDoesNotMatch")}</Text></If>
          <If when={result()!.requires_ip}><Text class="text-sm text-muted-foreground">{t("previewNeedsIp")}</Text></If>
        </If>}>
        <Text class="text-sm text-foreground">{t("previewLoopbackBypassed")}</Text>
      </If>
    </View></If>
  </>;
}

function ListDetails(props: { model: Model; source: string; close: () => void }) {
  const { model, close } = props;
  const { t } = model;
  const source = () => model.config()?.sources.find((source) => source.id === props.source);
  const initial = source()?.remote;
  const updates = signal<UpdateSettings>({ refresh_minutes: initial?.refresh_minutes ?? 0, download_proxy: initial?.download_proxy ?? null });
  const changed = () => Boolean(initial) && !sameSettings(updates(), initial!);
  const updating = signal(false);
  const details = signal<{ host: string | null; entries: string[]; total: number } | null>(null);
  const update = async () => {
    updating.set(true);
    if (await model.run<Config>("refresh_list", { revision: model.config()?.revision, id: props.source })) {
      toast.success(t("saved"));
      details.set(null);
    }
    updating.set(false);
  };
  const save = async () => {
    if (!await model.apply({ type: "list", id: props.source, settings: updates() })) return false;
    toast.success(t("saved"));
    return true;
  };
  return <Editor model={model} icon={FileStack} title={source()?.name ?? t("sourceInfo")} close={close} dirty={changed()}
    save={initial ? save : undefined} canSave={changed()} footer={<If when={source()?.remote}>
      <Button label={t("updateNow")} variant="outline" icon="refresh-cw" disabled={!model.ready() || changed()} onPress={() => void update()} />
    </If>}>
    <View class="gap-1">
      <Text class="text-sm font-medium text-foreground">{`${t("accepted")} ${source()?.report.accepted ?? 0} · ${t("exceptions")} ${source()?.report.exceptions ?? 0}`}</Text>
      <If when={source()?.remote}><RemoteState model={model} remote={source()!.remote!} /></If>
      <If when={source()?.report.unresolved_exceptions}><Text class="text-sm text-destructive">{t("listUnusable")}</Text></If>
    </View>
    <If when={updating()}><Working model={model} /></If>
    <If when={initial}><DownloadFields model={model} value={updates()} set={updates.set} /></If>
    <If when={details()} else={
      <Button label={t("viewEntries")} leading={<Icon icon={ListChecks} />} variant="outline" disabled={!model.ready()}
        onPress={async () => details.set(await model.run("list_details", { id: props.source }))} />
    }>
      <View class="gap-1.5 rounded-xl bg-muted p-3.5">
        <Text class="text-xs text-muted-foreground">{[details()?.host, `${details()?.entries.length} / ${details()?.total}`].filter(Boolean).join(" · ")}</Text>
        <Each of={details()?.entries ?? []} key={(entry) => entry}>
          {(entry) => <Text class="text-sm text-foreground">{entry().startsWith("!") ? `${t("exceptions")} · ${entry().slice(1)}` : entry()}</Text>}
        </Each>
      </View>
    </If>
  </Editor>;
}
