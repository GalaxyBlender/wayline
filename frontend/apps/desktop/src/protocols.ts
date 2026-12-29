import type { Proxy } from "./client";
import type { Key } from "./locale";

/** A sing-box outbound object. Paths into it are JSON pointers. */
export type Options = Record<string, unknown>;

export type FieldKind = "text" | "secret" | "multiline" | "number" | "list" | "ports" | "switch" | "pick";
export type FieldSpec = {
  path: string;
  /** A locale key, or the literal name of a technical term. */
  label: Key | { name: string };
  kind: FieldKind;
  choices?: { value: string; label: Key | { name: string } }[];
  placeholder?: string;
  hint?: Key;
  required?: (options: Options) => boolean;
  /** Whether a value that was entered is well-formed. */
  valid?: (value: string, options: Options) => boolean;
  /** Whether the field applies. Its value is dropped otherwise. */
  when?: (options: Options) => boolean;
  half?: boolean;
  /** The chosen value is a number in the options. */
  numeric?: boolean;
  advanced?: boolean;
};

export type Protocol = {
  id: string;
  name: string;
  port: number;
  preset?: Options;
  fields: FieldSpec[];
  transport?: boolean;
  security: ("none" | "tls" | "reality")[];
  /** TLS runs inside QUIC, where browser fingerprints don't apply. */
  quic?: boolean;
};

const isObject = (value: unknown): value is Options => typeof value === "object" && value !== null && !Array.isArray(value);

export function read(options: Options, path: string): unknown {
  return path.split("/").slice(1).reduce<unknown>((value, key) => isObject(value) ? value[key] : undefined, options);
}

/** Returns a copy with the value set, or removed when it is empty. */
export function write(options: Options, path: string, value: unknown): Options {
  const [key, ...rest] = path.split("/").slice(1);
  const next = { ...options };
  if (rest.length) {
    const child = write(isObject(next[key]) ? next[key] : {}, `/${rest.join("/")}`, value);
    if (Object.keys(child).length) next[key] = child;
    else delete next[key];
  } else if (value === undefined || value === "") delete next[key];
  else next[key] = value;
  return next;
}

export function shown(spec: FieldSpec, options: Options): string {
  const value = read(options, spec.path);
  if (value === undefined || value === null) return "";
  if (spec.kind === "multiline") return Array.isArray(value) ? value.join("\n") : String(value);
  const text = Array.isArray(value) ? value.join(", ") : String(value);
  // sing-box writes 443:443 for one port.
  return spec.kind === "ports" ? text.replace(/(\d+):(\d+)/g, (_, from, to) => from === to ? from : `${from}-${to}`) : text;
}

export const always = () => true;
export const enabled = (options: Options, path: string) => {
  const value = read(options, path);
  return value === true || isObject(value) && value.enabled === true;
};
export const transportOf = (options: Options) => String(read(options, "/transport/type") ?? "tcp");
export const securityOf = (options: Options) =>
  enabled(options, "/tls/reality") ? "reality" : enabled(options, "/tls") ? "tls" : "none";

export const validPort = (value: string) => /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 65535;
const amount = (value: string) => /^\d{1,7}$/.test(value);
const uuid: FieldSpec = { path: "/uuid", label: { name: "UUID" }, kind: "secret", required: always };
const password: FieldSpec = { path: "/password", label: "password", kind: "secret", required: always };
const login: FieldSpec[] = [
  { path: "/username", label: "username", kind: "text", half: true, required: (options) => Boolean(read(options, "/password")) },
  { path: "/password", label: "password", kind: "secret", half: true },
];
const hopping: FieldSpec = {
  path: "/server_ports", label: "portHopping", kind: "ports", placeholder: "20000-30000", advanced: true,
  valid: (value) => value.split(",").every((part) => {
    const [from, to = from, ...rest] = part.trim().split(/[-:]/);
    return !rest.length && validPort(from) && validPort(to) && Number(from) <= Number(to);
  }),
};
const bandwidth = (required: boolean): FieldSpec[] => (["up", "down"] as const).map((direction) => ({
  path: `/${direction}_mbps`, label: direction === "up" ? "uploadMbps" : "downloadMbps", kind: "number", half: true,
  required: () => required, advanced: !required, valid: (value) => amount(value) && Number(value) > 0,
}));

const methods = [
  "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
  "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "none", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb",
  "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20",
];

/** Shadowsocks 2022 takes Base64 keys of a fixed size, separated by colons. */
function shadowsocksKey(value: string, options: Options) {
  const method = String(read(options, "/method") ?? "");
  if (!method.startsWith("2022-")) return true;
  const size = method.includes("aes-128") ? 16 : 32;
  return value.split(":").every((key) => /^[A-Za-z0-9+/]+={0,2}$/.test(key) && Math.floor(key.replace(/=+$/, "").length * 3 / 4) === size);
}

const tls = (alpn?: string): Options => ({ tls: { enabled: true, ...(alpn ? { alpn: [alpn] } : {}) } });

export const protocols: Protocol[] = [
  { id: "vless", name: "VLESS", port: 443, preset: tls(), transport: true, security: ["none", "tls", "reality"], fields: [
    uuid,
    { path: "/flow", label: { name: "Flow" }, kind: "pick",
      choices: [{ value: "", label: "none" }, { value: "xtls-rprx-vision", label: { name: "xtls-rprx-vision" } }],
      when: (options) => transportOf(options) === "tcp" && securityOf(options) !== "none" },
  ] },
  { id: "vmess", name: "VMess", port: 443, preset: { security: "auto" }, transport: true, security: ["none", "tls", "reality"], fields: [
    uuid,
    { path: "/security", label: "encryption", kind: "pick", advanced: true,
      choices: ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"].map((value) => ({ value, label: { name: value } })) },
    { path: "/alter_id", label: { name: "Alter ID" }, kind: "number", placeholder: "0", advanced: true, valid: amount },
  ] },
  { id: "trojan", name: "Trojan", port: 443, preset: tls(), transport: true, security: ["none", "tls", "reality"], fields: [password] },
  { id: "shadowsocks", name: "Shadowsocks", port: 8388, preset: { method: "2022-blake3-aes-128-gcm" }, security: [], fields: [
    { path: "/method", label: "encryption", kind: "pick", choices: methods.map((value) => ({ value, label: { name: value } })) },
    { ...password, required: (options) => read(options, "/method") !== "none", valid: shadowsocksKey },
    { path: "/plugin", label: "plugin", kind: "pick", advanced: true,
      choices: [{ value: "", label: "none" }, { value: "obfs-local", label: { name: "simple-obfs" } }, { value: "v2ray-plugin", label: { name: "v2ray-plugin" } }] },
    { path: "/plugin_opts", label: "pluginOptions", kind: "text", placeholder: "obfs=http;obfs-host=example.com", advanced: true,
      when: (options) => Boolean(read(options, "/plugin")) },
    { path: "/udp_over_tcp", label: "udpOverTcp", kind: "switch", advanced: true },
  ] },
  { id: "hysteria2", name: "Hysteria2", port: 443, preset: tls("h3"), quic: true, security: ["tls"], fields: [
    password,
    { path: "/obfs/type", label: "obfuscation", kind: "pick", choices: [{ value: "", label: "none" }, { value: "salamander", label: { name: "Salamander" } }] },
    { path: "/obfs/password", label: "obfuscationPassword", kind: "secret", required: always, when: (options) => Boolean(read(options, "/obfs/type")) },
    hopping, ...bandwidth(false),
  ] },
  { id: "tuic", name: "TUIC", port: 443, preset: tls("h3"), quic: true, security: ["tls"], fields: [
    uuid, { ...password, required: undefined },
    { path: "/congestion_control", label: "congestion", kind: "pick", advanced: true,
      choices: [{ value: "", label: "defaultValue" }, ...["cubic", "new_reno", "bbr"].map((value) => ({ value, label: { name: value } }))] },
    { path: "/udp_relay_mode", label: "udpRelay", kind: "pick", advanced: true,
      choices: [{ value: "", label: "defaultValue" }, { value: "native", label: { name: "native" } }, { value: "quic", label: { name: "quic" } }] },
    { path: "/zero_rtt_handshake", label: "zeroRtt", kind: "switch", advanced: true },
  ] },
  { id: "anytls", name: "AnyTLS", port: 443, preset: tls(), security: ["tls", "reality"], fields: [password] },
  { id: "hysteria", name: "Hysteria", port: 443, preset: { ...tls("hysteria"), up_mbps: 50, down_mbps: 100 }, quic: true, security: ["tls"], fields: [
    { ...password, path: "/auth_str", required: undefined }, ...bandwidth(true),
    { path: "/obfs", label: "obfuscationPassword", kind: "secret", advanced: true }, hopping,
  ] },
  { id: "socks", name: "SOCKS5", port: 1080, preset: { version: "5" }, security: [], fields: [
    ...login,
    { path: "/version", label: "version", kind: "pick", advanced: true,
      choices: [{ value: "5", label: { name: "SOCKS5" } }, { value: "4a", label: { name: "SOCKS4a" } }, { value: "4", label: { name: "SOCKS4" } }] },
  ] },
  { id: "http", name: "HTTP", port: 8080, security: ["none", "tls"], fields: login },
  { id: "snell", name: "Snell", port: 443, preset: { version: 4 }, security: [], fields: [
    { path: "/psk", label: { name: "PSK" }, kind: "secret", required: always },
    { path: "/version", label: "version", kind: "pick", numeric: true, choices: ["4", "6"].map((value) => ({ value, label: { name: value } })) },
  ] },
  { id: "ssh", name: "SSH", port: 22, preset: { user: "root" }, security: [], fields: [
    { path: "/user", label: "username", kind: "text", required: always, half: true },
    { path: "/password", label: "password", kind: "secret", half: true },
    { path: "/private_key", label: "privateKey", kind: "multiline", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" },
    { path: "/private_key_passphrase", label: "passphrase", kind: "secret", advanced: true },
    { path: "/host_key", label: "hostKey", kind: "multiline", placeholder: "ssh-ed25519 AAAA…", hint: "hostKeyHelp", advanced: true },
  ] },
];

export const endpoint: FieldSpec[] = [
  { path: "/server", label: "host", kind: "text", required: always, placeholder: "example.com", valid: (value) => /^[a-z0-9._:-]{1,253}$/i.test(value) },
  { path: "/server_port", label: "port", kind: "number", required: always, valid: validPort },
];

export const transports = [
  { value: "xhttp", title: "XHTTP" },
  { value: "tcp", title: "TCP" }, { value: "ws", title: "WebSocket" }, { value: "grpc", title: "gRPC" },
  { value: "httpupgrade", title: "HTTPUpgrade" }, { value: "http", title: "HTTP" }, { value: "quic", title: "QUIC" },
];

const over = (...types: string[]) => (options: Options) => types.includes(transportOf(options));
export const transportFields: FieldSpec[] = [
  { path: "/transport/service_name", label: { name: "Service name" }, kind: "text", when: over("grpc") },
  { path: "/transport/path", label: "path", kind: "text", placeholder: "/", half: true, when: over("ws", "httpupgrade", "http", "xhttp") },
  { path: "/transport/mode", label: { name: "Mode" }, kind: "text", placeholder: "auto", when: over("xhttp") },
  { path: "/transport/headers/Host", label: { name: "Host" }, kind: "text", placeholder: "example.com", half: true, when: over("ws") },
  { path: "/transport/host", label: { name: "Host" }, kind: "text", placeholder: "example.com", half: true, when: over("httpupgrade", "xhttp") },
  { path: "/transport/host", label: { name: "Host" }, kind: "list", placeholder: "example.com", half: true, when: over("http") },
];

const fingerprints = ["chrome", "firefox", "edge", "safari", "ios", "android", "360", "qq", "random", "randomized"];
export function securityFields(protocol: Protocol): FieldSpec[] {
  const secured = (options: Options) => securityOf(options) !== "none";
  const reality = (options: Options) => securityOf(options) === "reality";
  return [
    { path: "/tls/server_name", label: "serverName", kind: "text", hint: "serverNameHelp", when: secured, valid: (value) => /^[a-z0-9._:-]{1,253}$/i.test(value) },
    { path: "/tls/reality/public_key", label: "publicKey", kind: "text", required: always, when: reality, valid: (value) => /^[A-Za-z0-9_-]{43}$/.test(value) },
    { path: "/tls/reality/short_id", label: { name: "Short ID" }, kind: "text", placeholder: "0123abcd", when: reality, valid: (value) => /^([0-9a-f]{2}){1,8}$/i.test(value) },
    { path: "/tls/insecure", label: "allowInsecure", kind: "switch", hint: "allowInsecureHelp", when: (options) => securityOf(options) === "tls" },
    ...(protocol.quic ? [] : [{
      path: "/tls/utls/fingerprint", label: "fingerprint", kind: "pick", advanced: true, when: secured,
      choices: [{ value: "", label: "none" }, ...fingerprints.map((value) => ({ value, label: { name: value } }))],
    } satisfies FieldSpec]),
    { path: "/tls/alpn", label: { name: "ALPN" }, kind: "list", placeholder: "h2, http/1.1", advanced: true, when: secured },
  ];
}

export function fieldsOf(protocol: Protocol): FieldSpec[] {
  return [...endpoint, ...protocol.fields, ...(protocol.transport ? transportFields : []), ...(protocol.security.length ? securityFields(protocol) : [])];
}

/** Turns what was typed into the form sing-box reads and drops fields that no longer apply. */
export function finish(protocol: Protocol, options: Options): Options {
  let result = options;
  const specs = fieldsOf(protocol);
  for (const spec of specs) {
    if (spec.when && !spec.when(options)) {
      if (!specs.some((other) => other.path === spec.path && other.when?.(options))) result = write(result, spec.path, undefined);
      continue;
    }
    const value = read(result, spec.path);
    if (typeof value !== "string") continue;
    if (spec.numeric) { result = write(result, spec.path, Number(value)); continue; }
    const text = spec.kind === "multiline" ? value.trim() : value.trim().replace(/[\r\n]/g, "");
    const parts = text.split(",").map((part) => part.trim()).filter(Boolean);
    result = write(result, spec.path, spec.kind === "list" ? (parts.length ? parts : undefined)
      : spec.kind === "ports" ? (parts.length ? parts.map((part) => { const [from, to = from] = part.split(/[-:]/); return `${from}:${to}`; }) : undefined)
      : spec.kind === "number" ? (text ? Number(text) : undefined)
      : spec.kind === "secret" ? value : text);
  }
  if (protocol.security.length && securityOf(result) !== "none") {
    // REALITY needs a browser fingerprint.
    const fingerprint = read(result, "/tls/utls/fingerprint") ?? (securityOf(result) === "reality" ? "chrome" : undefined);
    result = write(result, "/tls/utls", fingerprint ? { enabled: true, fingerprint } : undefined);
  }
  return write(result, "/server", String(read(result, "/server") ?? "").replace(/^\[|\]$/g, ""));
}

export function protocolName({ protocol, traits }: Pick<Proxy, "protocol" | "traits">) {
  if (protocol === "socks") return `SOCKS${traits.version ?? 5}`;
  if (protocol === "http" && traits.security) return "HTTPS";
  return protocols.find((item) => item.id === protocol)?.name ?? protocol;
}
