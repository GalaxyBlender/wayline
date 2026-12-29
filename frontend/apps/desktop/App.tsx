import { batch, cleanup, effect, Image, locale, mount, platform, setColorScheme, signal, Text, View, windowSize, type JSX } from "nsh";
import { Application, Window } from "nsh/desktop";
import process from "process";
import { Button, DropdownMenu, DropdownMenuItem, DropdownMenuTrigger, toast, Toaster } from "nsh-shadcn";
import { Icon } from "nsh-icon";
import { Activity, GitBranch, Pause, Play, Power, Server, Settings as SettingsIcon } from "nsh-icon-lucide";
import { captureUnavailable, prepareCapture } from "./src/capture";
import { describeConflicts, request, RequestError, snapshot, type Config, type Failure, type Snapshot } from "./src/client";
import { Connections, sampleRates } from "./src/connections";
import { translate, type Key } from "./src/locale";
import { applyAppearance, endAppearance } from "./src/appearance";
import { AddProfileButton, Profiles, ProfilesMenu } from "./src/profiles";
import { Proxies } from "./src/proxies";
import { Rules } from "./src/rules";
import { Settings } from "./src/settings";
import { Confirm, sidebarWidth, type Model } from "./src/ui";
import { createUpdates } from "./src/updates";
import { Hint, NetworkArt } from "./src/visuals";
import appIcon from "./wayline.png";

const pages = [
  { id: "connections", icon: Activity },
  { id: "rules", icon: GitBranch },
  { id: "proxies", icon: Server },
  { id: "settings", icon: SettingsIcon },
] as const;
type Page = typeof pages[number]["id"];
type EditorFactory = (close: () => void) => JSX.Element;

function WayLine() {
  const page = signal<Page | "profiles">("connections");
  const lastPage = signal<Page>("connections");
  const current = signal<Snapshot | null>(null);
  const config = signal<Config | null>(null);
  const rates = signal<ReturnType<typeof sampleRates>>({});
  const error = signal<Failure | null>(null);
  const conflictDetails = signal("");
  const online = signal(false);
  const busy = signal(false);
  const ready = () => online() && !busy();
  const initial = signal(true);
  const confirmStop = signal(false);
  const approval = signal(false);
  const editor = signal<{ render: EditorFactory } | null>(null);
  const wide = () => sidebarWidth() > 0;
  const low = () => windowSize().height < 460;
  const omarchy = platform.os === "linux" && Boolean(process.env.OMARCHY_PATH);
  const t = (key: Key) => {
    const choice = config()?.language;
    return translate(key, choice && choice !== "system" ? choice : locale());
  };
  const engine = () => online() ? current()?.summary.engine ?? "stopped" : "offline";
  const unsupported = () => captureUnavailable(current()?.summary);
  const stableConfig = (next: Config) => {
    const existing = config();
    // Failed updates change no revision.
    const downloads = ({ profiles, sources }: Config) => JSON.stringify([profiles, sources.map((source) => source.remote)]);
    return existing?.revision === next.revision && downloads(existing) === downloads(next);
  };
  let alive = true;
  let reading = false;
  let sampledAt = 0;
  let mutation = 0;
  let starts = 0;

  async function refresh(retry = false) {
    if (reading) return;
    reading = true;
    const started = mutation;
    try {
      // Try activation on open, loss of a live connection and explicit retry.
      // After failure, background refreshes only observe the service.
      const result = await snapshot(initial() || online() || retry);
      if (!alive || started !== mutation) return;
      const now = Date.now();
      const previous = current();
      const sample = sampleRates(online() ? previous : null, result, (now - sampledAt) / 1000);
      sampledAt = now;
      batch(() => {
        if (!previous || previous.summary.pid !== result.summary.pid || previous.summary.session !== result.summary.session
          || !stableConfig(result.config)) config.set(result.config);
        current.set(result);
        rates.set(sample);
        if (initial() && captureUnavailable(result.summary)) page.set("rules");
        online.set(true);
      });
    } catch {
      if (alive && started === mutation) { online.set(false); rates.set({}); }
    } finally {
      if (alive && started === mutation) initial.set(false);
      reading = false;
    }
  }

  const close = () => {
    editor.set(null);
    error.set(null);
  };

  async function run<T>(op: string, fields: Record<string, unknown> = {}): Promise<T | null> {
    if (busy()) return null;
    busy.set(true);
    error.set(null);
    try {
      const result = await request<T>(op, fields);
      // Changes reply with the new configuration.
      if (result && typeof result === "object" && "profile" in result && "sources" in result) {
        mutation++;
        config.set(result as unknown as Config);
      }
      return result;
    } catch (failure) {
      conflictDetails.set(failure instanceof RequestError && failure.conflicts
        ? describeConflicts(failure.conflicts, config()) : "");
      error.set(failure instanceof RequestError ? failure.failure : "actionFailed");
      return null;
    } finally {
      busy.set(false);
      void refresh();
    }
  }

  async function apply(change: Record<string, unknown>, revision = config()?.revision) {
    return Boolean(await run<Config>("apply", { revision, change }));
  }

  const model: Model = { t, config, current, online, busy, ready, error, run, apply,
    errorText: () => error() === "unsupportedProxy" && conflictDetails()
      ? `${t("coreConflict")}\n${conflictDetails()}` : error() ? t(error()!) : "",
    show: (render) => { error.set(null); editor.set({ render }); },
  };
  const choose = (next: Page) => {
    if (editor()) return;
    lastPage.set(next);
    page.set(next);
    error.set(null);
  };
  const manage = () => { page.set("profiles"); error.set(null); };
  const start = async () => {
    const attempt = ++starts;
    error.set(null);
    const obstacle = await prepareCapture(current()?.summary, () => approval.set(true));
    // The approval can take a while, and another attempt asks for it again.
    if (!alive || attempt !== starts) return;
    approval.set(false);
    if (obstacle) { error.set(obstacle); return; }
    // The user may have changed something else in the meantime.
    while (busy()) await new Promise((done) => setTimeout(done, 50));
    if (alive && attempt === starts) await run("start");
  };
  const tunnel = () => current()?.summary.capture_backend === "tun";
  const primary = () => {
    const phase = engine();
    if (phase === "running" && tunnel()) { error.set(null); confirmStop.set(true); return; }
    void (phase === "running" ? run("pause") : phase === "paused" ? run("resume") : start());
  };
  const updates = createUpdates();
  let announced: string | undefined;
  effect(() => {
    const version = updates.available()?.version;
    if (!version || version === announced) return;
    announced = version;
    if (page() !== "settings") toast(`${t("updateAvailable")} · ${version}`, { duration: 10_000, action: { label: t("view"), onClick: () => choose("settings") } });
  });
  effect(() => {
    const value = config()?.theme;
    const adapted = omarchy && value === "omarchy";
    applyAppearance(adapted);
    setColorScheme(value === "light" || value === "dark" ? value : "system");
  });
  void refresh();
  const timer = setInterval(() => void refresh(), 1000);
  cleanup(() => { alive = false; clearInterval(timer); updates.stop(); endAppearance(); });

  const renderNav = (vertical: boolean) => <View class={vertical ? "gap-1.5" : "flex-row gap-1"}>
    <Each of={pages} key={(item) => item.id}>{(item) => {
      const selected = () => page() === item().id;
      const tone = () => selected() ? "text-accent-foreground" : "text-sidebar-foreground";
      return <View role="button" focusable accessibilityLabel={t(item().id)} accessibilityState={{ selected: selected() }}
        class={`flex-row items-center rounded-lg focus-visible:bg-accent ${vertical ? "h-10 gap-3 px-3" : "h-8 grow justify-center gap-1.5 px-1"} ${selected() ? "bg-accent" : "hover:bg-muted"}`}
        onPress={() => choose(item().id)}>
        <Icon icon={item().icon} size={vertical ? 18 : 15} strokeWidth={1.8} class={tone()} />
        <Text class={`${tone()} ${selected() ? "font-semibold" : "font-medium"} ${vertical ? "text-sm" : "text-[13px]"}`}>{t(item().id)}</Text>
        <If when={item().id === "settings" && updates.available()}><View class={`h-2 w-2 rounded-full bg-primary ${vertical ? "ml-auto" : ""}`} /></If>
      </View>;
    }}</Each>
  </View>;
  const powerLabel = () => t(engine() === "running" ? (tunnel() ? "stopRouting" : "pauseRouting") : engine() === "paused" ? "resumeRouting" : "startRouting");
  const hub = () => wide() && windowSize().height >= 540 && online() && !unsupported();
  const routingControls = () => <View class="flex-row items-center gap-2">
    <View class={`h-2 w-2 rounded-full ${engine() === "running" ? "bg-success" : engine() === "paused" ? "bg-warning" : "bg-muted-foreground"}`} />
    <Text class="min-w-0 shrink text-[13px] font-medium text-sidebar-foreground">{t(engine())}</Text>
    <If when={wide()}><View class="flex-1" /></If>
    <If when={!online() && !initial()}>
      <Button size="icon-sm" variant="outline" icon="refresh-cw" accessibilityLabel={t("buttonRetry")} tooltip={<Hint text={t("buttonRetry")} />} onPress={() => void refresh(true)} />
    </If>
    <If when={online() && !unsupported()}>
      <If when={!hub()}>
        <Button size="icon-sm" variant={engine() === "running" ? "outline" : "default"} disabled={!ready()}
          leading={<Icon icon={engine() === "running" ? (tunnel() ? Power : Pause) : Play} size={15} />}
          accessibilityLabel={powerLabel()} tooltip={<Hint text={powerLabel()} />} onPress={primary} />
      </If>
      <If when={!tunnel() && (engine() === "running" || engine() === "paused")}>
        <DropdownMenu align="end" trigger={<DropdownMenuTrigger icon="ellipsis" size="icon-sm"
          accessibilityLabel={t("routingOptions")} variant="ghost" />}>
          <DropdownMenuItem label={t("stopRouting")} icon="x" variant="destructive" disabled={!ready()}
            onSelect={() => { error.set(null); confirmStop.set(true); }} />
        </DropdownMenu>
      </If>
    </If>
  </View>;
  return <View class="flex-1 flex-row bg-background text-foreground"
    style={{ width: windowSize().width, height: windowSize().height }}>
    <If when={wide()}>
      <View class={`shrink-0 border-r border-border bg-sidebar px-4 ${low() ? "gap-3 py-3" : "gap-6 pb-4 pt-6"}`} style={{ width: sidebarWidth() }}>
        <View class="flex-row items-center gap-2.5 px-1">
          <Image src={appIcon} class="h-[36px] w-[36px]" />
          <Text class="flex-1 text-[21px] font-semibold text-foreground">WayLine</Text>
          <AddProfileButton model={model} />
        </View>
        <ProfilesMenu model={model} compact={false} manage={manage} />
        {renderNav(true)}
        <View class="flex-1" />
        <View class={hub() ? "overflow-hidden rounded-xl border border-border bg-card py-2" : "border-t border-border pt-3"}>
          <If when={hub()}>
            <View class="items-center">
              <NetworkArt>
                <View class="h-16 w-16 items-center justify-center rounded-full border border-primary/25 bg-accent">
                  <View role="button" focusable accessibilityLabel={powerLabel()} tooltip={<Hint text={powerLabel()} />} disabled={!ready()}
                    class="h-[50px] w-[50px] items-center justify-center rounded-full bg-primary text-primary-foreground hover:opacity-85 focus-visible:opacity-80 disabled:opacity-50"
                    onPress={primary}>
                    <Icon icon={engine() === "running" && !tunnel() ? Pause : engine() === "paused" ? Play : Power} size={23} strokeWidth={2} />
                  </View>
                </View>
              </NetworkArt>
            </View>
          </If>
          <View class={hub() ? "mx-3 min-h-9 justify-center border-t border-border pt-1" : "pl-2"}>{routingControls()}</View>
        </View>
      </View>
    </If>
    <View class="min-w-0 flex-1" style={{ width: Math.max(0, windowSize().width - sidebarWidth()) }}>
      <If when={!wide()}>
        <View class="gap-2 border-b border-border bg-sidebar px-3 py-2">
          <View class="flex-row items-center justify-between gap-2">
            <ProfilesMenu model={model} compact manage={manage} />
            {routingControls()}
          </View>
          {renderNav(false)}
        </View>
      </If>
      <If when={approval() && !error()}>
        <View class="border-b border-border bg-muted px-4 py-2"><Text class="text-sm text-foreground">{t("extensionApproval")}</Text></View>
      </If>
      <If when={error() && !editor() && !confirmStop()}>
        <View class="border-b border-border bg-muted px-4 py-2">
          <Text class="text-sm text-destructive">{model.errorText()}</Text>
        </View>
      </If>
      <If when={page() === "connections"}><Connections model={model} rates={rates} go={choose} start={primary} /></If>
      <If when={page() === "rules"}><Rules model={model} /></If>
      <If when={page() === "proxies"}><Proxies model={model} /></If>
      <If when={page() === "settings"}><Settings model={model} updates={updates} omarchy={omarchy} /></If>
      <If when={page() === "profiles"}><Profiles model={model} back={() => choose(lastPage())} /></If>
    </View>
    <Each of={editor() ? [editor()!] : []} key={(item) => item}>
      {(item) => item().render(close)}
    </Each>
    <Confirm model={model} title={t("stopRouting")} detail={t("stopHelp")} label={t("stopRouting")} open={confirmStop}
      action={async () => Boolean(await run("stop"))} />
    <View class="absolute bottom-0 right-0"><Toaster /></View>
  </View>;
}

mount(() => {
  Application.setQuitMode("lastWindowClosed");
  Application.on("reopen", () => { Window.get("main")?.show(); });
  return <Window id="main" title="WayLine" defaultSize={{ width: 1200, height: 760 }} minSize={{ width: 480, height: 400 }} restoreBounds>
    <WayLine />
  </Window>;
});
