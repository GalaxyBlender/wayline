import { Image, Text, View, type JSX } from "nsh";
import { Tooltip } from "nsh/base";
import { Icon } from "nsh-icon";
import {
  AppWindow, ArrowUpRight, Ban, Check, ChevronDown, ChevronRight, Cloud, CodeXml,
  Gamepad2, GitBranch, Globe, Headphones, Hexagon, Mail, MessageCircle, Monitor,
  Server, SlidersHorizontal, SquareTerminal,
} from "nsh-icon-lucide";
import network from "./network.svg";

const tones = {
  teal: "bg-accent text-accent-foreground",
  blue: "bg-[#728bfa]/15 text-[#435dbd] dark:text-[#a1b5ff]",
  violet: "bg-[#a57aeb]/15 text-[#7048a9] dark:text-[#c6a4fb]",
  orange: "bg-[#dd913a]/15 text-[#945b18] dark:text-[#edba76]",
  red: "bg-destructive/10 text-destructive",
  neutral: "bg-muted text-muted-foreground",
};
type Tone = keyof typeof tones;

/** The full text of something shortened, or the name of an icon, for an element's `tooltip`. */
export function Hint(props: { text: string }) {
  return <Tooltip class="max-w-[340px] rounded-md border border-border bg-popover px-2.5 py-1.5">
    <Text class="text-xs text-popover-foreground">{props.text}</Text>
  </Tooltip>;
}

export function Mark(props: { icon: string; tone?: Tone; small?: boolean }) {
  return <View class={`shrink-0 items-center justify-center rounded-lg ${props.small ? "h-7 w-7" : "h-9 w-9"} ${tones[props.tone ?? "teal"]}`}>
    <Icon icon={props.icon} size={props.small ? 16 : 19} strokeWidth={1.8} />
  </View>;
}

// Use local category symbols, including for background processes with no desktop entry.
const applications: [RegExp, string, Tone][] = [
  [/^(firefox|librewolf|zen|chrome|chromium|brave|msedge|safari|browser|vivaldi)/, Globe, "blue"],
  [/^(node|deno|bun)(\.|$)/, Hexagon, "teal"],
  [/^(code|cursor|zed|idea|pycharm|nvim|opencode|codex|claude)/, CodeXml, "violet"],
  [/^(git|gh)(\.|$)/, GitBranch, "orange"],
  [/^(ssh|curl|wget|terminal|alacritty|foot|kitty|ghostty|powershell|bash|zsh)/, SquareTerminal, "teal"],
  [/^(thunderbird|outlook|mail)/, Mail, "blue"],
  [/^(discord|telegram|slack|signal|wechat|teams|zoom)/, MessageCircle, "violet"],
  [/^(spotify|music|mpv|vlc)/, Headphones, "teal"],
  [/^(steam|gamescope)/, Gamepad2, "violet"],
  [/^(syncthing|onedrive|dropbox|sync)/, Cloud, "blue"],
];

export function AppMark(props: { name: string; large?: boolean }) {
  const entry = () => applications.find(([pattern]) => pattern.test(props.name.split(/[\\/]/).at(-1)!.toLowerCase()));
  return <Mark small={!props.large} icon={entry()?.[1] ?? AppWindow} tone={entry()?.[2] ?? "neutral"} />;
}

export function RouteBadge(props: { action: string; name: string; compact?: boolean }) {
  const direct = () => props.action === "direct";
  const blocked = () => props.action === "block";
  const tone = () => direct() ? tones.neutral : blocked() ? tones.red : tones.teal;
  return <View class={`max-w-full flex-row items-center gap-1.5 rounded-md ${tone()} ${props.compact ? "bg-transparent" : "px-2 py-1"}`} tooltip={<Hint text={props.name} />}>
    <Icon icon={direct() ? ArrowUpRight : blocked() ? Ban : Server} class="shrink-0" size={13} />
    <Text class="min-w-0 shrink truncate text-xs font-medium">{props.name}</Text>
  </View>;
}

export function NetworkArt(props: { children: JSX.Element }) {
  return <View class="h-[88px] w-[188px] items-center justify-center">
    <Image src={network} class="absolute inset-0 h-full w-full" style={{ pointerEvents: "none" }} />
    {props.children}
  </View>;
}

export function RouteArt(props: { icon: string }) {
  const connector = () => <View class="flex-row items-center gap-1">
    <View class="h-px w-4 bg-input" />
    <View class="h-1.5 w-1.5 rounded-full bg-primary" />
    <View class="h-px w-4 bg-input" />
  </View>;
  return <View class="mb-2 flex-row items-center">
    <Mark icon={Monitor} tone="blue" />
    {connector()}
    <View class="h-[76px] w-[76px] items-center justify-center rounded-full border border-primary/15 bg-primary/5">
      <View class="h-14 w-14 items-center justify-center rounded-full border border-primary/30 bg-accent">
        <Icon icon={props.icon} size={26} class="text-accent-foreground" />
      </View>
    </View>
    {connector()}
    <Mark icon={Globe} tone="violet" />
  </View>;
}

export function IconAction(props: {
  icon: string; label: string; action: () => void; disabled?: boolean; testID?: string;
}) {
  return <View role="button" focusable disabled={props.disabled} accessibilityLabel={props.label} tooltip={<Hint text={props.label} />}
    class="h-8 w-8 shrink-0 items-center justify-center rounded-lg text-sidebar-foreground hover:bg-secondary focus-visible:bg-accent disabled:opacity-50"
    onPress={props.action} testID={props.testID}>
    <Icon icon={props.icon} size={17} strokeWidth={1.8} />
  </View>;
}

export function Disclosure(props: { label: string; expanded: boolean; toggle: () => void }) {
  return <View role="button" focusable accessibilityLabel={props.label} accessibilityState={{ expanded: props.expanded }}
    onPress={props.toggle} class="h-10 flex-row items-center gap-2.5 rounded-lg bg-muted px-3 text-foreground hover:bg-secondary focus-visible:bg-accent">
    <Icon icon={SlidersHorizontal} size={16} class="text-muted-foreground" />
    <Text class="flex-1 text-sm font-medium">{props.label}</Text>
    <Icon icon={props.expanded ? ChevronDown : ChevronRight} size={16} class="text-muted-foreground" />
  </View>;
}

export type ChoiceItem = { value: string; title: string; icon?: string; hint?: string };

export function Choices(props: {
  label: string; hideLabel?: boolean; value: string; options: ChoiceItem[]; set: (value: string) => void;
  layout?: "tiles" | "list" | "segments"; disabled?: boolean; testID?: string;
}) {
  const tiles = () => props.layout === "tiles";
  const list = () => props.layout === "list";
  const segments = () => !tiles() && !list();
  return <View class="gap-2" testID={props.testID}>
    <If when={!props.hideLabel}><Text class="text-sm font-medium text-foreground">{props.label}</Text></If>
    <View role="radiogroup" accessibilityLabel={props.label}
      class={tiles() ? "flex-row flex-wrap gap-2" : list() ? "gap-2" : "flex-row gap-1 rounded-lg border border-border bg-muted p-[3px]"}>
      <Each of={props.options} key={(item) => item.value}>{(item) => {
        const checked = () => props.value === item().value;
        return <View role="radio" focusable disabled={props.disabled} accessibilityLabel={item().title}
          testID={props.testID ? `${props.testID}-${item().value}` : undefined} accessibilityState={{ checked: checked() }}
          onPress={() => { if (!checked()) props.set(item().value); }}
          class={`min-w-0 flex-row items-center gap-2 rounded-lg disabled:opacity-50 focus-visible:bg-accent ${
            segments() ? `min-h-[34px] flex-1 justify-center px-1 ${checked() ? "bg-card text-accent-foreground" : "text-muted-foreground hover:bg-secondary"}`
              : `border ${tiles() ? "w-[48.5%] grow px-3 py-3" : "px-3 py-3"} ${checked() ? "border-primary bg-accent text-accent-foreground" : "border-border bg-card text-sidebar-foreground hover:bg-muted"}`}`}>
          <If when={item().icon}><Icon icon={item().icon!} size={segments() ? 15 : 18} class="shrink-0" /></If>
          <View class={segments() ? "min-w-0 shrink" : "min-w-0 flex-1 gap-1"}>
            <Text class={`truncate text-[13px] ${checked() ? "font-semibold" : "font-medium"}`}>{item().title}</Text>
            <If when={item().hint}><Text class="text-xs text-muted-foreground">{item().hint}</Text></If>
          </View>
          <If when={!segments() && checked()}><Icon icon={Check} size={15} class="shrink-0 text-accent-foreground" /></If>
        </View>;
      }}</Each>
    </View>
  </View>;
}
