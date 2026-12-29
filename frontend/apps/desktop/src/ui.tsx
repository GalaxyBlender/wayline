import { Scroll, signal, Text, View, windowSize, type Accessor, type JSX, type Signal } from "nsh";
import { Icon } from "nsh-icon";
import { Activity, ArrowLeft, ChevronsUpDown, CloudSync, Layers, TriangleAlert } from "nsh-icon-lucide";
import {
  Button, Combobox, Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
  DropdownMenu, DropdownMenuItem, DropdownMenuTrigger, Field, FieldDescription, FieldError, FieldLabel,
  Input, InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput, Select, Spinner, Textarea,
} from "nsh-shadcn";
import type { Config, Failure, Snapshot, Usage } from "./client";
import type { Translate } from "./locale";
import { Hint, IconAction, Mark, RouteArt } from "./visuals";

export type Model = {
  t: Translate;
  config: Accessor<Config | null>;
  current: Accessor<Snapshot | null>;
  online: Accessor<boolean>;
  busy: Accessor<boolean>;
  /** The service is there and has nothing else to do, so it can take a change. */
  ready: Accessor<boolean>;
  /** Why the last request failed. */
  error: Accessor<Failure | null>;
  errorText: Accessor<string>;
  run<T>(op: string, fields?: Record<string, unknown>): Promise<T | null>;
  apply(change: Record<string, unknown>, revision?: number): Promise<boolean>;
  show: (editor: (close: () => void) => JSX.Element) => void;
};

export type Option = { value: string; title: string };

export const sidebarWidth = () => windowSize().width >= 800 ? 224 : 0;
export const pageWidth = () => windowSize().width - sidebarWidth();
export const pageInset = () => pageWidth() >= 760 ? 28 : 16;

export function id(prefix: string) {
  return `${prefix}-${crypto.randomUUID()}`;
}

export function invalidName(value: string) {
  return new TextEncoder().encode(value.trim()).length > 63 || /[\u0000-\u001f\u007f-\u009f]/.test(value.trim());
}

export function invalidLink(value: string) {
  return Boolean(value.trim()) && !/^https:\/\/[^/\s]+\S*$/.test(value.trim());
}

export function usageText(model: Model, usage: Usage[]) {
  return usage.map((use) => "name" in use ? use.name : model.t(use.kind === "dns" ? "domainResolution" : "otherConnections")).join(", ");
}

export function Header(props: { title: string; count?: number; detail?: string; actions?: JSX.Element; back?: { label: string; action: () => void } }) {
  return <View class="gap-2">
    <View class="flex-row flex-wrap items-center justify-between gap-3">
      <View class="flex-row items-center gap-2.5">
        <If when={props.back}><IconAction label={props.back!.label} icon={ArrowLeft} action={props.back!.action} /></If>
        <Text class={`font-semibold text-foreground ${pageWidth() >= 720 ? "text-[26px]" : "text-[22px]"}`}>{props.title}</Text>
        <If when={props.count != null}>
          <View class="min-w-[25px] items-center rounded-full bg-secondary px-2 py-0.5">
            <Text class="text-[13px] font-semibold tabular-nums text-secondary-foreground">{String(props.count)}</Text>
          </View>
        </If>
      </View>
      {props.actions}
    </View>
    <If when={props.detail}><Text class="text-sm text-muted-foreground">{props.detail}</Text></If>
  </View>;
}

export function Page(props: {
  title: string; count?: number; detail?: string; actions?: JSX.Element; back?: { label: string; action: () => void }; children?: JSX.Element;
}) {
  return <Scroll class="flex-1"><View class="gap-6" style={{ padding: pageInset() }}>
    <Header title={props.title} count={props.count} detail={props.detail} actions={props.actions} back={props.back} />
    {props.children}
  </View></Scroll>;
}

export function Surface(props: { children?: JSX.Element }) {
  return <View class="overflow-hidden rounded-xl border border-border bg-card">{props.children}</View>;
}

/** The first part of a list's row: pressing it opens what the row is about. */
export function RowMain(props: { label: string; disabled?: boolean; dimmed?: boolean; testID?: string; press: () => void; mark: JSX.Element; children?: JSX.Element }) {
  return <View role="button" focusable disabled={props.disabled} testID={props.testID} accessibilityLabel={props.label} onPress={props.press}
    class={`min-w-[150px] flex-1 flex-row items-center gap-3 self-stretch px-2 py-3.5 focus-visible:bg-accent ${props.dimmed ? "opacity-60" : ""}`}>
    {props.mark}
    <View class="min-w-0 flex-1 gap-1">{props.children}</View>
  </View>;
}

export function RowTitle(props: { text: string; children?: JSX.Element }) {
  return <View class="flex-row items-center gap-2">
    <Text class="min-w-0 shrink truncate text-[15px] font-semibold text-foreground" tooltip={<Hint text={props.text} />}>{props.text}</Text>
    {props.children}
  </View>;
}

export function RowDetail(props: { text: string; tone?: "error" }) {
  return <Text class={`truncate text-[13px] tabular-nums ${props.tone === "error" ? "text-destructive" : "text-muted-foreground"}`}
    tooltip={<Hint text={props.text} />}>{props.text}</Text>;
}

/** The menu at the end of a list's row. */
export function RowMenu(props: { model: Model; children?: JSX.Element }) {
  return <DropdownMenu align="end" trigger={<DropdownMenuTrigger accessibilityLabel={props.model.t("moreActions")} icon="ellipsis" variant="ghost" size="icon-sm" />}>
    {props.children}
  </DropdownMenu>;
}

export const rowClass = (first: boolean) => `flex-row items-center gap-2 px-3 hover:bg-muted ${first ? "" : "border-t border-border"}`;

export function Working(props: { model: Model }) {
  return <View class="flex-row items-center gap-2">
    <Spinner />
    <Text class="text-sm text-muted-foreground">{props.model.t("working")}</Text>
  </View>;
}

export function ProfileTrigger(props: { model: Model; testID: string; compact?: boolean }) {
  const name = () => props.model.config()?.profile.name ?? props.model.t("profile");
  const current = () => props.model.config()?.profiles.find((profile) => profile.id === props.model.config()?.profile.id);
  return <View class={`flex-row items-center gap-2 rounded-lg border border-input bg-card px-3 hover:bg-muted ${props.compact ? "h-9 w-[200px]" : "h-[62px] w-full"}`}
    testID={props.testID} accessibilityLabel={props.model.t("profile")} tooltip={<Hint text={name()} />}>
    <View class="min-w-0 flex-1 gap-1">
      <If when={!props.compact}>
        <View class="flex-row items-center gap-1.5">
          <Icon icon={current()?.subscription?.failed ? TriangleAlert : current()?.subscription ? CloudSync : Layers} size={14}
            class={current()?.subscription?.failed ? "text-warning" : "text-accent-foreground"} />
          <Text class="truncate text-xs text-muted-foreground">{props.model.t(current()?.subscription ? "subscriptionLink" : "localProfile")}</Text>
        </View>
      </If>
      <Text class="truncate text-[13px] font-semibold text-foreground">{name()}</Text>
    </View>
    <Icon icon={ChevronsUpDown} class="shrink-0 text-muted-foreground" size={15} />
  </View>;
}

export function Entry(props: {
  label: string; value: string; set: (value: string) => void; placeholder?: string;
  hint?: string; error?: string; type?: "text" | "password" | "url"; multiline?: boolean; hideLabel?: boolean; tall?: boolean;
}) {
  return <Field class="gap-1.5">
    <If when={!props.hideLabel}><FieldLabel label={props.label} /></If>
    <If when={props.multiline} else={
      <Input type={props.type ?? "text"} value={props.value} onChange={(event) => props.set(event.value)} invalid={Boolean(props.error)}
        placeholder={props.placeholder} accessibilityLabel={props.label} />
    }>
      <Textarea class={props.tall ? "min-h-[150px] max-h-[230px]" : "min-h-[94px] max-h-[188px]"} value={props.value} onChange={(event) => props.set(event.value)} invalid={Boolean(props.error)}
        placeholder={props.placeholder} accessibilityLabel={props.label} />
    </If>
    <If when={props.hint}><FieldDescription label={props.hint!} /></If>
    <FieldError errors={props.error ? [props.error] : []} />
  </Field>;
}

type PickerProps = {
  label: string; value?: string | null; options: Option[]; set: (value: string) => void;
  placeholder?: string; disabled?: boolean; testID?: string; class?: string;
  /** Typing filters the options. Always so once there are many. */
  search?: boolean; empty?: string;
};

/** A menu of options. */
export function Picker(props: PickerProps) {
  const choose = ({ value }: { value: string | null }) => { if (value !== null) props.set(value); };
  return <If when={props.search || props.options.length > 12} else={
    <Select class={props.class ?? "w-full"} testID={props.testID} accessibilityLabel={props.label} items={props.options} value={props.value}
      placeholder={props.placeholder} disabled={props.disabled} onValueChange={choose} />
  }>
    <Combobox class={props.class ?? "w-full"} testID={props.testID} accessibilityLabel={props.label} items={props.options} value={props.value ?? null}
      placeholder={props.placeholder} empty={props.empty} disabled={props.disabled} onValueChange={choose} />
  </If>;
}

export function PickerField(props: PickerProps & { hint?: string }) {
  return <Field class="gap-1.5">
    <FieldLabel label={props.label} />
    <Picker {...props} />
    <If when={props.hint}><FieldDescription label={props.hint!} /></If>
  </Field>;
}

export function SearchField(props: { label: string; placeholder?: string; clear: string; value: string; set: (value: string) => void }) {
  return <InputGroup class="bg-card">
    <InputGroupAddon icon="search" />
    <InputGroupInput accessibilityLabel={props.label} placeholder={props.placeholder ?? props.label} value={props.value}
      onChange={({ value }) => props.set(value)} />
    <If when={props.value}><InputGroupAddon align="inline-end">
      <InputGroupButton icon="x" size="icon-xs" accessibilityLabel={props.clear} onPress={() => props.set("")} />
    </InputGroupAddon></If>
  </InputGroup>;
}

export function Empty(props: { title: string; detail?: string; action?: JSX.Element; icon?: string; illustration?: boolean }) {
  return <View class="min-h-[165px] items-center justify-center gap-2 rounded-xl border border-border bg-card px-5 py-7">
    <If when={props.illustration && windowSize().height >= 540} else={<Mark icon={props.icon ?? Activity} />}>
      <RouteArt icon={props.icon ?? Activity} />
    </If>
    <Text class="text-base font-semibold text-foreground">{props.title}</Text>
    <If when={props.detail}><Text class="max-w-[410px] text-center text-sm text-muted-foreground">{props.detail}</Text></If>
    {props.action}
  </View>;
}

export function Editor(props: {
  model: Model; title: string; icon?: string; detail?: string; children?: JSX.Element; close: () => void; footer?: JSX.Element;
  dirty?: boolean; save?: () => Promise<boolean>; canSave?: boolean;
  /** Offers other profiles, for something that belongs to the active one. */
  profileMenu?: boolean;
}) {
  const { model } = props;
  const discard = signal(false);
  const switchTo = signal<Option | null>(null);
  const active = model.config()?.profile.id;
  const canSave = () => props.canSave && model.ready() && active === model.config()?.profile.id;
  const otherProfiles = () => model.config()?.profiles.filter((profile) => profile.id !== model.config()?.profile.id) ?? [];
  const requestClose = () => {
    if (model.busy()) return;
    if (switchTo()) { switchTo.set(null); return; }
    if (props.dirty) discard.set(true);
    else props.close();
  };
  const save = async (destination?: Option) => {
    if (!canSave() || !await props.save?.()) return;
    props.close();
    if (destination) await model.apply({ type: "switch", id: destination.value });
  };
  const switchProfile = async (destination: Option) => {
    if (await model.apply({ type: "switch", id: destination.value })) props.close();
  };
  const content = <View class="min-h-0 shrink" style={{ maxHeight: windowSize().height - 48 }}>
    <View class="gap-2 border-b border-border px-5 py-4">
      <View class="flex-row flex-wrap items-center justify-between gap-2">
        <View class="min-w-0 shrink flex-row items-center gap-2.5">
          <If when={props.icon}><Mark icon={props.icon!} small /></If>
          <DialogTitle class="min-w-0 shrink text-[19px] font-semibold text-foreground" text={props.title} />
        </View>
        <If when={props.profileMenu && otherProfiles().length > 0}>
          <DropdownMenu align="end" trigger={<ProfileTrigger model={model} compact testID="editor-profile-menu" />}>
            <Each of={otherProfiles()} key={(profile) => profile.id}>{(profile) => <DropdownMenuItem label={profile().name}
              disabled={!model.ready() || Boolean(switchTo()) || discard()} onSelect={() => {
              const target = { value: profile().id, title: profile().name };
              if (props.dirty) switchTo.set(target);
              else void switchProfile(target);
            }} />}</Each>
          </DropdownMenu>
        </If>
      </View>
      <If when={props.detail}><Text class="text-sm text-muted-foreground">{props.detail}</Text></If>
      <If when={props.save && active !== model.config()?.profile.id}>
        <Text class="text-sm text-muted-foreground">{model.t("editorProfileChanged")}</Text>
      </If>
    </View>
    <Scroll class="min-h-0 shrink"><View class="gap-4 px-5 py-4">{props.children}</View></Scroll>
    <If when={model.error()}>
      <View class="flex-row items-center gap-2 border-t border-border px-5 py-2">
        <Icon icon={TriangleAlert} size={16} class="text-destructive" />
        <Text class="min-w-0 flex-1 text-sm text-destructive">{model.errorText()}</Text>
      </View>
    </If>
    <If when={switchTo()} else={<If when={discard()}>
      <View class="gap-2 border-t border-border bg-muted px-5 py-3">
        <Text class="text-sm text-foreground">{model.t("unsaved")}</Text>
        <View class="flex-row flex-wrap gap-2">
          <Button label={model.t("keepEditing")} variant="outline" onPress={() => discard.set(false)} />
          <Button label={model.t("closeEditor")} variant="destructive" onPress={props.close} />
        </View>
      </View>
    </If>}>
      <View class="gap-2 border-t border-border bg-muted px-5 py-3">
        <Text class="text-sm text-foreground">{`${model.t("switchWithDraft")} ${switchTo()?.title ?? ""}`}</Text>
        <View class="flex-row flex-wrap gap-2">
          <Button label={model.t("keepEditing")} variant="outline" disabled={model.busy()} onPress={() => switchTo.set(null)} />
          <Button label={model.t("discardAndSwitch")} variant="destructive" disabled={!model.ready()}
            onPress={() => { const target = switchTo(); if (target) void switchProfile(target); }} />
          <Button label={model.t("saveAndSwitch")} disabled={!canSave()}
            onPress={() => { const target = switchTo(); if (target) void save(target); }} />
        </View>
      </View>
    </If>
    <If when={!switchTo()}>
      <View class="flex-row flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3">
        <Button label={model.t(props.dirty === undefined ? "close" : "cancel")} variant="outline" disabled={model.busy()} onPress={requestClose} />
        {props.footer}
        <If when={props.save}><Button label={model.t("save")} icon="check" disabled={!canSave()} onPress={() => void save()} /></If>
      </View>
    </If>
  </View>;
  return <Dialog open onOpenChange={({ open }) => { if (!open) requestClose(); }}>
    <DialogContent showCloseButton={false} class="gap-0 overflow-hidden p-0 sm:max-w-full" style={{ width: Math.min(560, windowSize().width - 24) }}>
      {content}
    </DialogContent>
  </Dialog>;
}

export function Confirm(props: {
  model: Model; title: string; detail: string; label: string; action: () => Promise<boolean>;
  variant?: "ghost" | "outline"; open?: Signal<boolean>;
}) {
  const open = props.open ?? signal(false);
  return <Dialog open={open()} onOpenChange={(event) => { if (!props.model.busy()) open.set(event.open); }}
    trigger={props.open ? undefined : <Button label={props.label} icon="trash-2" variant={props.variant ?? "ghost"} size="sm"
      disabled={!props.model.ready()} />}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle text={props.title} />
        <DialogDescription text={props.detail} />
      </DialogHeader>
      <If when={props.model.error()}><Text class="text-sm text-destructive">{props.model.errorText()}</Text></If>
      <DialogFooter>
        <Button label={props.model.t("cancel")} variant="outline" disabled={props.model.busy()} onPress={() => open.set(false)} />
        <Button label={props.label} variant="destructive" disabled={!props.model.ready()}
          onPress={async () => { if (await props.action()) open.set(false); }} />
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

/** The name of a rule's action: a fixed route or a proxy. */
export function actionName(model: Model, action?: string) {
  if (action === "direct" || action === "block") return model.t(action);
  return model.config()?.profile.proxies.find((proxy) => proxy.id === action)?.name ?? model.t("unknown");
}
