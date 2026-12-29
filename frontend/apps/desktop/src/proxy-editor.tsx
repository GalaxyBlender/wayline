import { signal, Text, View, type JSX } from "nsh";
import { Icon } from "nsh-icon";
import { FilePenLine, GlobeLock, Link2, Server, TriangleAlert } from "nsh-icon-lucide";
import { Badge, Button, Switch, toast } from "nsh-shadcn";
import type { Imported, ParsedProxy, Proxy, ProxyDetails } from "./client";
import {
  fieldsOf, finish, protocolName, protocols, read, securityFields, securityOf, shown, transportFields, transportOf, transports, write,
  endpoint, enabled, type FieldSpec, type Options,
} from "./protocols";
import { Editor, Entry, id, invalidName, Picker, PickerField, type Model } from "./ui";
import { Choices, Disclosure, Mark } from "./visuals";

export type Skipped = { unsupported: number; malformed: number; duplicate: number };
const skippedLabels = [["skipped", "unsupported"], ["malformedProxy", "malformed"], ["duplicateProxy", "duplicate"]] as const;

export function skippedText(model: Model, skipped: Skipped) {
  return skippedLabels.filter(([, reason]) => skipped[reason])
    .map(([label, reason]) => `${model.t(label)}: ${skipped[reason]}`).join(" · ");
}

export function proxyOption(proxy: Proxy) {
  return { value: proxy.id, title: `${proxy.name} · ${protocolName(proxy)}` };
}

const securityNames = { tls: "TLS", reality: "REALITY" };

function Section(props: { title: string; children?: JSX.Element }) {
  return <View class="gap-3 border-t border-border pt-4">
    <Text class="text-[13px] font-semibold text-muted-foreground">{props.title}</Text>
    {props.children}
  </View>;
}

/** Opens the editor for a saved proxy, or for a copy of it. */
export async function editProxy(model: Model, proxy: Proxy, options: { copy?: boolean; onSaved?: (id: string) => void } = {}) {
  const details = await model.run<ProxyDetails>("proxy_options", { id: proxy.id });
  if (details) model.show((close) => <ProxyEditor model={model} close={close} proxy={proxy} details={details} copy={options.copy} onSaved={options.onSaved} />);
}

export function ProxyEditor(props: {
  model: Model; close: () => void; proxy?: Proxy; details?: ProxyDetails; copy?: boolean; nested?: boolean; onSaved?: (id: string) => void;
}) {
  const { model, proxy, close } = props;
  const { t } = model;
  const revision = model.config()?.revision;
  const proxyId = proxy && !props.copy ? proxy.id : id("proxy");
  const start = (type: string): Options => {
    const protocol = protocols.find((item) => item.id === type)!;
    return { type, server_port: protocol.port, ...protocol.preset };
  };
  // sing-box uses Chrome's fingerprint when it is on without a name.
  const load = (options: Options) => enabled(options, "/tls/utls") && !read(options, "/tls/utls/fingerprint")
    ? write(options, "/tls/utls/fingerprint", "chrome") : options;
  const initial = props.details ? load(props.details.options) : start("vless");

  const method = signal(proxy ? "manual" : "link");
  const pasted = signal("");
  const name = signal(proxy?.name ?? "");
  const remote = signal(proxy?.remote_dns ?? true);
  const options = signal<Options>(initial);
  // Withheld options the service still has, unless a new value replaces them.
  const kept = signal<string[]>(props.details?.withheld ?? []);
  const expanded = signal(false);

  const protocol = () => protocols.find((item) => item.id === options().type) ?? protocols[0];
  const text = (spec: FieldSpec) => shown(spec, options());
  const keeps = (spec: FieldSpec) => kept().includes(spec.path);
  const label = (spec: FieldSpec) => typeof spec.label === "string" ? t(spec.label) : spec.label.name;
  const applies = (spec: FieldSpec) => !spec.when || spec.when(options());
  const bad = (spec: FieldSpec) => Boolean(text(spec).trim()) && spec.valid ? !spec.valid!(text(spec).trim(), options()) : false;
  const missing = (spec: FieldSpec) => !text(spec).trim() && !keeps(spec) && Boolean(spec.required?.(options()));
  const checked = () => fieldsOf(protocol()).filter(applies);
  const problems = () => {
    const absent = checked().filter(missing).map(label);
    const wrong = checked().filter(bad).map(label);
    return [absent.length ? `${t("stillNeeded")} · ${absent.join(", ")}` : "", wrong.length ? `${t("checkFields")} · ${wrong.join(", ")}` : ""].filter(Boolean);
  };
  const forget = (path: string) => kept.update((paths) => paths.filter((item) => item !== path && !item.startsWith(`${path}/`)));
  const set = (path: string, value: unknown) => options.set(write(options(), path, value));
  const clear = (path: string) => { set(path, undefined); forget(path); };
  const pick = (path: string, value: string) => {
    // Without a type, the object around it means nothing.
    if (!value && path.endsWith("/type")) clear(path.slice(0, -"/type".length));
    else set(path, value);
  };
  const chooseProtocol = (type: string) => {
    const { server, server_port } = options();
    const moved = String(server_port ?? "") !== String(protocol().port);
    options.set({ ...start(type), ...(server ? { server } : {}), ...(server_port && moved ? { server_port } : {}) });
    kept.set([]);
  };
  const chooseTransport = (type: string) => {
    const path = read(options(), "/transport/path");
    clear("/transport");
    if (type !== "tcp") set("/transport", { type, ...(path && ["ws", "http", "httpupgrade"].includes(type) ? { path } : {}) });
    if (type === "quic" && securityOf(options()) !== "tls") chooseSecurity("tls");
  };
  const chooseSecurity = (type: string) => {
    if (type === "none") {
      clear("/tls");
      if (transportOf(options()) === "quic") clear("/transport");
      return;
    }
    set("/tls/enabled", true);
    if (type === "reality" && transportOf(options()) === "quic") clear("/transport");
    if (type === "reality") {
      set("/tls/reality/enabled", true);
      clear("/tls/insecure");
      if (!read(options(), "/tls/utls/fingerprint")) set("/tls/utls/fingerprint", "chrome");
    } else clear("/tls/reality");
  };

  const links = () => pasted().split(/[\r\n]+/).filter((line) => /^\s*[a-z][a-z0-9+.-]*:\/\//i.test(line)).length;
  const lines = () => pasted().split(/[\r\n]+/).filter((line) => line.trim()).length;
  const one = () => links() === 1 && lines() === 1;
  const fill = async () => {
    const result = await model.run<ParsedProxy>("validate_proxy_address", { address: pasted().trim() });
    if (!result) return;
    options.set(load(result.options));
    kept.set([]);
    remote.set(result.remote_dns);
    if (!proxy || !name().trim()) name.set(result.name);
    pasted.set("");
    method.set("manual");
  };
  const addAll = async () => {
    const known = new Set(model.config()?.profile.proxies.map((item) => item.id));
    const result = await model.run<Imported>("import_proxies", { revision: model.config()?.revision, content: pasted() });
    if (!result) return;
    const { added, skipped } = result.imported;
    if (!added) { toast.info(t("proxiesKnown")); return; }
    toast.success([`${t("proxiesAdded")}: ${added}`, skippedText(model, skipped)].filter(Boolean).join(" · "));
    const first = result.profile.proxies.find((item) => !known.has(item.id));
    if (first) props.onSaved?.(first.id);
    close();
  };
  const save = async () => {
    const result = finish(protocol(), options());
    const server = String(result.server ?? "");
    const saved = await model.apply({ type: "proxy", edited_from: proxy?.id,
      // An option that applies no longer, or has a new value, is not taken over.
      keep: kept().filter((path) => read(result, path) === undefined
        && !fieldsOf(protocol()).some((spec) => spec.path === path && !applies(spec))),
      id: proxyId, name: name().trim() || server.slice(0, 63), remote_dns: remote(), options: result }, revision);
    if (!saved) return false;
    toast.success(t("saved"));
    props.onSaved?.(proxyId);
    return true;
  };

  const field = (spec: FieldSpec) => <If when={applies(spec)}>
    <View class={spec.half ? "w-[47%] min-w-[130px] grow" : "w-full"}>
      <If when={spec.kind === "switch"}>
        <View class="flex-row items-center gap-3 py-0.5">
          <View class="min-w-0 flex-1 gap-1">
            <Text class="text-sm font-medium text-foreground">{label(spec)}</Text>
            <If when={spec.hint}><Text class="text-xs text-muted-foreground">{t(spec.hint!)}</Text></If>
          </View>
          <Switch checked={enabled(options(), spec.path)} accessibilityLabel={label(spec)}
            onCheckedChange={({ checked }) => { if (checked) set(spec.path, true); else clear(spec.path); }} />
        </View>
      </If>
      <If when={spec.kind === "pick"}>
        <PickerField label={label(spec)} value={text(spec)} set={(value) => pick(spec.path, value)}
          options={(spec.choices ?? []).map((item) => ({ value: item.value, title: typeof item.label === "string" ? t(item.label) : item.label.name }))} />
      </If>
      <If when={spec.kind !== "switch" && spec.kind !== "pick"}>
        <Entry label={label(spec)} value={text(spec)} set={(value) => set(spec.path, value)} multiline={spec.kind === "multiline"}
          type={spec.kind === "secret" ? "password" : "text"} placeholder={keeps(spec) ? "••••••••" : spec.placeholder}
          hint={keeps(spec) && !text(spec) ? t("keepSecret") : spec.hint ? t(spec.hint) : undefined}
          error={bad(spec) ? t(spec.path === "/server" ? "invalidHost" : spec.path === "/server_port" ? "invalidPort" : "invalidValue") : undefined} />
        <If when={keeps(spec) && !text(spec) && !spec.required?.(options())}>
          <Button class="mt-1.5 self-start" size="sm" label={t("clearPassword")} variant="ghost" onPress={() => forget(spec.path)} />
        </If>
      </If>
    </View>
  </If>;
  const group = (specs: () => FieldSpec[]) => <View class="flex-row flex-wrap gap-3">
    <Each of={specs()} key={(spec) => `${protocol().id}${spec.path}${spec.kind}`}>{(spec) => field(spec())}</Each>
  </View>;
  const main = () => protocol().fields.filter((spec) => !spec.advanced);
  const security = () => securityFields(protocol());
  const advanced = () => [...protocol().fields, ...(protocol().security.length ? security() : [])].filter((spec) => spec.advanced);
  const other = () => kept().some((path) => !fieldsOf(protocol()).some((spec) => spec.path === path));

  return <Editor model={model} icon={Server} title={t(props.copy ? "duplicate" : proxy ? "editProxy" : "addProxy")} close={close}
    dirty={Boolean(pasted().trim()) || name() !== (proxy?.name ?? "") || remote() !== (proxy?.remote_dns ?? true)
      || JSON.stringify(options()) !== JSON.stringify(initial) || kept().length !== (props.details?.withheld.length ?? 0)}
    profileMenu={!props.nested} save={method() === "manual" ? save : undefined} canSave={!problems().length && !invalidName(name())}
    footer={<If when={method() === "link"}>
      <Button label={one() || proxy || !pasted().trim() ? t("continueLabel") : links() > 1 ? `${t("addAllProxies")} (${links()})` : t("addAllProxies")}
        icon={one() || proxy || !pasted().trim() ? "arrow-right" : "plus"} disabled={!pasted().trim() || Boolean(proxy) && !one() || !model.ready()}
        onPress={() => void (one() ? fill() : addAll())} />
    </If>}>
    <Choices label={t("addMethod")} hideLabel value={method()} set={method.set} testID="proxy-method" options={[
      { value: "link", title: t("proxyLink"), icon: Link2 }, { value: "manual", title: t("proxyManual"), icon: FilePenLine },
    ]} />

    <If when={method() === "link"}>
      <Entry tall multiline hideLabel label={t("proxyLink")} value={pasted()} set={pasted.set} placeholder={"vless://…\nhysteria2://…\nss://…"}
        hint={t(proxy ? "pasteOneHelp" : "pasteHelp")} />
      <If when={pasted().trim()} else={<View class="gap-2.5 rounded-xl bg-muted p-3.5">
        <Text class="text-xs font-medium text-muted-foreground">{t("supportedLinks")}</Text>
        <View class="flex-row flex-wrap gap-1.5">
          <Each of={protocols.filter((item) => !["snell", "ssh"].includes(item.id))} key={(item) => item.id}>
            {(item) => <Badge variant="secondary" label={item().name} />}
          </Each>
        </View>
      </View>}>
        <Text class={`text-sm ${proxy && !one() ? "text-destructive" : "text-muted-foreground"}`}>
          {proxy && !one() ? t("oneLinkOnly") : links() ? `${t("linksFound")} · ${links()}` : t("encodedContent")}
        </Text>
      </If>
    </If>

    <If when={method() === "manual"}>
      <If when={proxy?.incomplete && kept().length === 0 && problems().length > 0}>
        <View class="flex-row items-start gap-2.5 rounded-xl bg-destructive/10 p-3">
          <Icon icon={TriangleAlert} size={16} class="mt-0.5 shrink-0 text-destructive" />
          <Text class="min-w-0 flex-1 text-sm text-destructive">{t("proxyIncompleteHelp")}</Text>
        </View>
      </If>
      <PickerField search label={t("protocol")} value={protocol().id} set={chooseProtocol} testID="proxy-protocol"
        placeholder={t("searchProtocols")} empty={t("noOptions")} options={protocols.map((item) => ({ value: item.id, title: item.name }))} />
      <Entry label={t("name")} value={name()} set={name.set} placeholder={String(options().server ?? "")}
        error={invalidName(name()) ? t("invalidName") : undefined} />
      <View class="flex-row gap-3">
        <View class="min-w-0 flex-1">{field(endpoint[0])}</View>
        <View class="w-[104px]">{field({ ...endpoint[1] })}</View>
      </View>
      {group(main)}

      <If when={protocol().transport}>
        <Section title={t("transport")}>
          <Picker label={t("transport")} value={transportOf(options())} set={chooseTransport} testID="proxy-transport"
            options={transports.filter((item) => item.value !== "xhttp" || protocol().id === "vless")} />
          {group(() => transportFields)}
        </Section>
      </If>

      <If when={protocol().security.length > 0}>
        <Section title={protocol().security.length > 1 ? t("security") : "TLS"}>
          <If when={protocol().security.length > 1}>
            <Choices hideLabel label={t("security")} value={securityOf(options())} set={chooseSecurity} testID="proxy-security"
              options={protocol().security.map((value) => ({ value, title: value === "none" ? t("none") : securityNames[value] }))} />
          </If>
          <If when={securityOf(options()) !== "none"}>{group(() => security().filter((spec) => !spec.advanced))}</If>
        </Section>
      </If>

      <View class="flex-row items-center gap-3 border-t border-border pt-4">
        <Mark icon={GlobeLock} small tone="blue" />
        <Text class="min-w-0 flex-1 text-sm font-medium text-foreground">{t("upstreamName")}</Text>
        <Switch checked={remote()} accessibilityLabel={t("upstreamName")} onCheckedChange={({ checked }) => remote.set(checked)} />
      </View>
      <If when={advanced().some(applies)}>
        <Disclosure label={t("advanced")} expanded={expanded()} toggle={() => expanded.update((value) => !value)} />
        <If when={expanded()}>{group(advanced)}</If>
      </If>
      <If when={other()}><Text class="text-xs text-muted-foreground">{t("keepsOther")}</Text></If>
      <Each of={problems()} key={(item) => item}>{(item) => <Text class="text-sm text-muted-foreground">{item()}</Text>}</Each>
    </If>
  </Editor>;
}
