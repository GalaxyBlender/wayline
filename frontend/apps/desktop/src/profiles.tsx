import { Picker, signal, Text, View } from "nsh";
import { FileDialog } from "nsh/desktop";
import { Icon } from "nsh-icon";
import {
  ArrowRightLeft, Check, CircleCheck, CloudSync, FilePenLine, FileUp, Layers, Link2, Plus, RefreshCw,
} from "nsh-icon-lucide";
import { Button, DropdownMenu, DropdownMenuItem, DropdownMenuSeparator, toast } from "nsh-shadcn";
import type { Config, ProfileCard, ProfileUpdate, UpdateSettings } from "./client";
import { dailyUpdates, DownloadFields, RemoteState, sameSettings } from "./downloads";
import { skippedText, type Skipped } from "./proxy-editor";
import {
  Confirm, Editor, Entry, id, invalidLink, invalidName, Page, PickerField, ProfileTrigger, rowClass, RowDetail, RowMain, RowMenu, RowTitle, Surface,
  usageText, Working, type Model,
} from "./ui";
import { Choices, IconAction, Mark } from "./visuals";

type SubscriptionPreview = {
  count: number; ticket: number;
  skipped: Skipped;
};

export function AddProfileButton(props: { model: Model }) {
  const { model } = props;
  return <IconAction label={model.t("newProfile")} icon={Plus} testID="add-profile" disabled={!model.ready()}
    action={() => model.show((close) => <ProfileEditor model={model} close={close} />)} />;
}

async function importProfile(model: Model) {
  const revision = model.config()?.revision;
  try {
    const [picked] = await Picker.pickFiles({ maxSize: 4_000_000, filters: [{ name: "WayLine", extensions: ["json"] }] });
    if (!picked) return false;
    if (!picked.file) { toast.error(model.t("invalidProfileFile")); return false; }
    const bundle = JSON.parse(await picked.file.text());
    if (!await model.run("import_profile", { revision, id: id("profile"), bundle })) return false;
    toast.success(model.t("saved"));
    return true;
  } catch {
    toast.error(model.t("invalidProfileFile"));
    return false;
  }
}

async function exportProfile(model: Model, profile: ProfileCard) {
  const type = { name: "WayLine", extensions: ["json"] };
  const path = await FileDialog.saveFile({ fileName: `${profile.name.replace(/[\\/:*?"<>|]/g, "-")}.json`, filters: [type] }).catch(() => undefined);
  if (path === undefined) toast.error(model.t("exportFailed"));
  else if (path && await model.run("export_profile_file", { id: profile.id, path })) toast.success(model.t("exported"));
}

export function ProfilesMenu(props: { model: Model; compact: boolean; manage: () => void }) {
  const { model } = props;
  return <DropdownMenu align="start" trigger={<ProfileTrigger model={model} compact={props.compact} testID="profile-menu" />}>
    <Each of={model.config()?.profiles ?? []} key={(profile) => profile.id}>
      {(profile) => <DropdownMenuItem label={profile().name}
        icon={profile().id === model.config()?.profile.id ? "check" : "file"}
        disabled={!model.ready() || profile().id === model.config()?.profile.id}
        onSelect={() => void model.apply({ type: "switch", id: profile().id })} />}
    </Each>
    <DropdownMenuSeparator />
    <DropdownMenuItem label={model.t("newProfile")} icon="plus" disabled={!model.ready()}
      onSelect={() => model.show((close) => <ProfileEditor model={model} close={close} />)} />
    <DropdownMenuItem label={model.t("manageProfiles")} icon="settings" onSelect={props.manage} />
  </DropdownMenu>;
}

function ProfileEditor(props: { model: Model; close: () => void; profile?: ProfileCard; copy?: boolean }) {
  const { model, close, profile } = props;
  const { t } = model;
  const revision = model.config()?.revision;
  const method = signal("manual");
  const name = signal(profile?.name ?? "");
  const url = signal("");
  const initialUpdates: UpdateSettings = profile?.subscription
    ? { refresh_minutes: profile.subscription.refresh_minutes, download_proxy: profile.subscription.download_proxy } : dailyUpdates;
  const updates = signal(initialUpdates);
  const preview = signal<SubscriptionPreview | null>(null);
  const refresh = signal(false);
  const remote = () => method() === "url";
  const badName = () => invalidName(name());
  const badUrl = () => invalidLink(url());
  const save = async () => {
    const profileId = profile && !props.copy ? profile.id : id("profile");
    let saved: boolean;
    if (remote()) {
      saved = Boolean(await model.run("subscribe_profile", { revision: model.config()?.revision, id: profileId,
        name: name().trim(), remote: { url: url().trim(), ...updates() }, ticket: preview()?.ticket }));
      if (!saved && model.error() === "subscriptionPreviewExpired") preview.set(null);
    } else if (props.copy && profile) {
      saved = await model.apply({ type: "copy_profile", id: profileId, from: profile.id, name: name().trim() }, revision);
    } else {
      saved = await model.apply({ type: "profile", id: profileId, name: name().trim(),
        settings: profile?.subscription ? updates() : undefined }, revision);
    }
    if (saved) toast.success(t("saved"));
    return saved;
  };
  return <Editor model={model} icon={Layers} title={t(props.copy ? "duplicate" : profile ? "editProfile" : "newProfile")} close={close}
    dirty={name() !== (profile?.name ?? "") || method() !== "manual" || Boolean(url()) || !sameSettings(updates(), initialUpdates)}
    save={save} canSave={Boolean(name().trim()) && !badName() && (!remote() || Boolean(preview()))}>
    <If when={!profile}>
      <Choices hideLabel label={t("addMethod")} value={method()} set={method.set} testID="profile-method"
        options={[{ value: "manual", title: t("manual"), icon: FilePenLine }, { value: "url", title: t("subscriptionLink"), icon: Link2 }]} />
    </If>
    <Entry label={t("profileName")} value={name()} set={name.set} error={badName() ? t("invalidName") : undefined} />
    <If when={remote()}>
      <Entry label={t("url")} value={url()} set={(value) => { url.set(value); preview.set(null); }} type="url" placeholder="https://…"
        error={badUrl() ? t("malformedLink") : undefined} />
    </If>
    <If when={remote() || profile?.subscription && !props.copy}>
      <DownloadFields model={model} value={updates()} set={updates.set} />
    </If>
    <If when={remote()}>
      <Button label={t("downloadProfile")} variant="outline" icon="download" disabled={!url().trim() || badUrl() || !model.ready()} onPress={async () => {
        refresh.set(true);
        const link = url().trim();
        const result = await model.run<SubscriptionPreview>("preview_profile", { url: link, download_proxy: updates().download_proxy });
        if (link === url().trim()) preview.set(result);
        refresh.set(false);
      }} />
      <If when={preview()}>
        <View class="flex-row items-center gap-2 rounded-lg bg-accent p-3">
          <Icon icon={CircleCheck} class="text-accent-foreground" />
          <Text class="text-sm font-medium text-accent-foreground">{`${t("ready")} · ${t("proxies")}: ${preview()!.count}`}</Text>
        </View>
        <If when={skippedText(model, preview()!.skipped)}><Text class="text-sm text-muted-foreground">{skippedText(model, preview()!.skipped)}</Text></If>
      </If>
      <If when={refresh()}><Working model={model} /></If>
    </If>
    <If when={!profile && !remote() && !name() && !url()}>
      <View class="mt-1 border-t border-border pt-4">
        <Button label={t("importProfile")} variant="outline" leading={<Icon icon={FileUp} />} disabled={!model.ready()}
          onPress={async () => { if (await importProfile(model)) close(); }} />
      </View>
    </If>
  </Editor>;
}

export function Profiles(props: { model: Model; back: () => void }) {
  const { model } = props;
  const { t } = model;
  return <Page title={t("manageProfiles")} count={model.config()?.profiles.length} back={{ label: t("back"), action: props.back }} actions={<View class="flex-row flex-wrap gap-2">
    <Button label={t("importProfile")} variant="outline" leading={<Icon icon={FileUp} />} disabled={!model.ready()} onPress={() => void importProfile(model)} />
    <Button label={t("newProfile")} icon="plus" disabled={!model.ready()}
      onPress={() => model.show((close) => <ProfileEditor model={model} close={close} />)} />
  </View>}>
    <Surface>
      <Each of={model.config()?.profiles ?? []} key={(item) => item.id}>
        {(profile, index) => {
          const removing = signal(false);
          const edit = () => model.show((close) => <ProfileEditor model={model} profile={profile()} close={close} />);
          return <View class={rowClass(index() === 0)}>
          <RowMain disabled={!model.ready()} label={`${t("edit")} ${profile().name}`} press={edit}
            mark={<Mark icon={profile().subscription ? CloudSync : Layers} tone={profile().subscription ? "blue" : "teal"} />}>
            <RowTitle text={profile().name} />
            <If when={profile().subscription} else={<RowDetail text={t("localProfile")} />}>
              <RemoteState model={model} remote={profile().subscription!} />
            </If>
          </RowMain>
          <If when={profile().id === model.config()?.profile.id} else={<Button label={t("selectProfile")} leading={<Icon icon={ArrowRightLeft} size={15} />} size="sm" variant="outline"
            disabled={!model.ready()} onPress={() => void model.apply({ type: "switch", id: profile().id })} />}>
            <View class="flex-row items-center gap-1.5 rounded-full bg-accent px-2.5 py-1">
              <Icon icon={Check} size={14} class="text-accent-foreground" />
              <Text class="text-xs font-medium text-accent-foreground">{t("configured")}</Text>
            </View>
          </If>
          <If when={profile().subscription}>
            <IconAction label={t("updateNow")} icon={RefreshCw} disabled={!model.ready()}
              action={async () => {
                const item = profile();
                const result = await model.run<Config | ProfileUpdate>("refresh_profile", { revision: model.config()?.revision, id: item.id });
                if (result && "conflicts" in result) {
                  model.show((close) => <ReplaceProxies model={model} profile={item.id} update={result} close={close} />);
                } else if (result) toast.success(t("saved"));
              }} />
          </If>
          <RowMenu model={model}>
            <DropdownMenuItem label={t("edit")} icon="square-pen" disabled={!model.ready()} onSelect={edit} />
            <DropdownMenuItem label={t("duplicate")} icon="copy" disabled={!model.ready()} onSelect={() => model.show((close) =>
              <ProfileEditor model={model} profile={profile()} copy close={close} />)} />
            <DropdownMenuItem label={t("exportProfile")} icon="download" disabled={!model.ready()} onSelect={() => void exportProfile(model, profile())} />
            <If when={profile().id !== model.config()?.profile.id}>
              <DropdownMenuSeparator />
              <DropdownMenuItem label={t("remove")} icon="trash-2" variant="destructive" disabled={!model.ready()} onSelect={() => removing.set(true)} />
            </If>
          </RowMenu>
          <If when={profile().id !== model.config()?.profile.id}>
            <Confirm model={model} open={removing} title={`${t("remove")} · ${profile().name}`} label={t("remove")} detail={t("confirmDeleteHelp")}
              action={() => model.apply({ type: "remove_profile", id: profile().id })} />
          </If>
        </View>;
        }}
      </Each>
    </Surface>
  </Page>;
}

function ReplaceProxies(props: { model: Model; profile: string; update: ProfileUpdate; close: () => void }) {
  const { model, update, close } = props;
  const { t } = model;
  const replacements = signal<Record<string, string>>({});
  const stale = () => update.revision !== model.config()?.revision;
  return <Editor model={model} icon={ArrowRightLeft} title={t("replaceProxies")} detail={t("cannotUpdateProxy")} close={close} footer={
    <Button label={t("updateNow")} icon="refresh-cw" disabled={!model.ready() || stale()
      || update.conflicts.some((proxy) => !replacements()[proxy.id])} onPress={async () => {
      if (await model.run<Config>("refresh_profile", { id: props.profile, revision: update.revision,
        ticket: update.ticket, replacements: replacements() })) {
        toast.success(t("saved"));
        close();
      }
    }} />
  }>
    <If when={stale()}><Text class="text-sm text-destructive">{t("conflict")}</Text></If>
    <Each of={update.conflicts} key={(proxy) => proxy.id}>{(proxy) => <View class="gap-2 rounded-xl bg-muted p-4">
      <Text class="font-semibold text-foreground">{proxy().name}</Text>
      <Text class="text-sm text-muted-foreground">{`${t("proxyUsage")} · ${usageText(model, proxy().usage)}`}</Text>
      <PickerField label={t("replacementProxy")} value={replacements()[proxy().id]} set={(value) =>
        replacements.set({ ...replacements(), [proxy().id]: value })} options={[
        ...proxy().choices.map((item) => ({ value: item.id, title: `${item.name} · ${item.host}:${item.port}` })),
        ...(proxy().allow_route ? [{ value: "direct", title: t("direct") }, { value: "block", title: t("block") }] : []),
      ]} />
      <If when={!proxy().choices.length && !proxy().allow_route}><Text class="text-sm text-muted-foreground">{t("noReplacement")}</Text></If>
    </View>}</Each>
  </Editor>;
}
