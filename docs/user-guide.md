# User guide

To install WayLine and set up your first rule, see the [README](../README.md#install).

- [Profiles and subscriptions](#profiles-and-subscriptions)
- [Proxies](#proxies)
- [Rules and lists](#rules-and-lists)
- [Start routing](#start-routing)
- [Connections](#connections)
- [Pause or stop routing](#pause-or-stop-routing)
- [Localhost connections](#localhost-connections)
- [DNS](#dns)
- [Omarchy top bar](#omarchy-top-bar)
- [Command line](#command-line)
- [Files and logs](#files-and-logs)
- [Update](#update)
- [Uninstall](#uninstall)

## Profiles and subscriptions

Each profile has its own proxies, rules, default route, and DNS settings. Switch profiles with the selector on any page. If you are editing something, you can keep editing, save the changes to the original profile, or discard them.

To add a profile from an HTTPS subscription link, choose **Add profile → Subscription link**, check the download, then save it. If you can only reach the link through a proxy, select one of the current profile's proxies under **Download through**. Select the new profile when you want to use it.

The link can return:

- Share links, one per line, as plain text or Base64
- Clash YAML or sing-box JSON. WayLine reads only the proxies.

When you check a subscription, WayLine shows how many entries it skipped, such as those with an unsupported protocol or transport.

An update replaces only the subscription's proxies. If it would remove a proxy that you use, WayLine keeps the previous version until you choose a replacement.

Choose **Manage profiles** to update, rename, duplicate, or export a profile, or to import a WayLine profile file. Exports leave out proxy credentials, download links, and update settings. To keep the credentials on this device, duplicate the profile.

Stop routing before importing a profile whose rules, default route or DNS use a proxy with missing credentials. Edit those proxies before starting routing again. If the profile uses a private DNS endpoint, choose a public `https://host/dns-query` endpoint or system DNS before exporting. Custom paths and queries can contain tokens.

## Proxies

Choose **Proxies → Add proxy**, paste a share link, then choose **Continue** to check the details before you save. Paste several links or the content of a subscription to add all proxies at once. WayLine skips the ones you already have.

| Protocol | Share link |
| --- | --- |
| SOCKS5 | `socks5://`, or `socks5h://` to let the proxy look up domains |
| HTTP CONNECT | `http://`, or `https://` for TLS to the proxy |
| Shadowsocks | `ss://` |
| VMess, VLESS, Trojan | `vmess://`, `vless://`, `trojan://` |
| AnyTLS | `anytls://` |
| Hysteria, Hysteria2 | `hysteria://`, `hysteria2://` or `hy2://` |
| TUIC | `tuic://` |
| Snell, SSH | None. Enter the details instead. |

Add `#name` to a link to name the proxy. Percent-encode reserved characters in usernames, passwords, and names. HTTP CONNECT supports TCP only.

To add a proxy without a link, choose **Enter details** and pick its protocol. Type in the field to search.

To change a proxy, select it in the list. WayLine doesn't show saved passwords and keys. Leave those fields blank to keep them.

**Settings → Outbound core** controls how WayLine connects to proxies. **Automatic** currently chooses sing-box for standard nodes and Concord for supported VLESS XHTTP links. XHTTP is experimental. To override the setting for just one proxy, choose **Proxies → … → Outbound core**. Choose **Use global setting** to remove the override. The proxy list shows the effective core.

WayLine checks the choice before saving. If the chosen core cannot preserve a setting, the error lists the affected proxies and fields. For example, a SOCKS4 node needs sing-box. Pin that node first if you want to select Concord globally. Changing the core affects new connections. If a connection fails, WayLine reports the failure without switching cores or connecting directly.

**Let the proxy look up domains** sends hostnames to the proxy, so names are resolved where it runs. If WayLine can't identify the name, it sends the IP address.

**Test all** measures the latency of every proxy in the list. **Test proxy** connects to `example.com` through one proxy. Choose **Test options** to use another destination. For protocols other than SOCKS5 and HTTP CONNECT, the destination must answer over HTTPS on port 443, or over HTTP on other ports.

## Rules and lists

WayLine checks the rules from top to bottom. The first enabled rule that matches decides the route: direct, through a proxy, or blocked.

A rule can use **GFWList**, a custom HTTPS list, pasted entries, or a list from another rule as its destination. If a list has an exception for a site, that rule doesn't apply to it and WayLine continues with the next one.

Use **Preview this rule** to check a rule before you save it, or **Test routing** to check the active profile.

Lists update on a schedule. If an update fails, WayLine keeps the previous version. To change the schedule or the proxy that downloads a list, open the rule's menu and choose **List details**. WayLine removes a list together with the last rule that uses it.

## Start routing

Press the power button. New connections of your applications use your rules from then on.

On Linux, opening WayLine starts the user service if needed. Starting routing also starts the capture service for your account. Your desktop may ask for an administrator password. If you cancel, press the power button again when you're ready.

In **Settings → General**, choose what happens at the next login:

- **Start at login** starts both services in the background. You can still start routing manually.
- **Start routing at login** also applies the selected profile without opening a window. This is off by default, including for existing installations with both services enabled.

Turning off **Start at login** clears both settings and leaves current connections alone. Opening WayLine or starting routing manually doesn't switch either setting back on.

### System TUN

Stop routing, then choose **Settings → General → System TUN**. Linux defaults to native eBPF. Windows and macOS default to system TUN. The setting applies at the next start. The outbound core is a separate choice.

**System TUN affects the whole computer, including other accounts.** It adds routes and can change system DNS. Use a trusted account and an [isolated virtual machine](development.md#system-tun) for initial checks. Avoid concurrent VPNs. More specific routes can bypass the tunnel, including routes to local networks. WayLine handles TCP and UDP; it does not forward general ICMP traffic.

Starting system TUN requires a usable upstream DNS server and administrator permission. Windows prompts for the Wintun helper and macOS prompts for the utun helper. On Linux, authorization lets programs running under your UID use the packet socket until the user manager exits or an administrator stops the socket. After changing modes, check **Start at login** again. If the services differ, turn it on to authorize the selected mode and disable the old mode at future logins, then choose whether routing should start automatically.

### Optional native capture on Windows and macOS

Native capture requires a build with a signed driver or system extension.

- **Windows** asks you to let the WayLine helper make changes to the computer.
- **macOS** needs version 15 or later, and WayLine in the **Applications** folder. Allow WayLine in **System Settings → General → Login Items & Extensions**, and then allow it to add a proxy configuration. Routing starts by itself afterwards.

If the native component is unavailable, stop routing and select **System TUN**.

## Connections

**Connections** opens on **Proxied**. Select **Direct** or **All** to include other traffic. The count and the live download and upload rates follow this filter. You can search by application, address, rule, or route, and sort by **Rule**. **Default** means that no rule matched and the profile's default route applied.

For closed, failed, and blocked connections, open **Settings → Diagnostics → Recent activity**.

## Pause or stop routing

- **Pause** lets new connections take their usual route. Connections that already go through WayLine continue.
- **Stop routing**, in the menu next to it, also ends the connections that WayLine is handling.

**Block** rules don't apply while routing is paused or stopped.

TUN has only **Stop routing**. This closes the device and releases the tunnel routes and resolver settings. In the separate Linux namespace mode, isolated applications then lose their default routes.

## Localhost connections

With native capture, **Settings → General → Bypass localhost connections** is on by default and applies to all profiles. New connections to `127.0.0.0/8` and `::1` skip your rules and don't appear under **Connections**. Local network addresses such as `192.168.1.10` still use your rules. System TUN always bypasses localhost.

Turn it off to apply your rules to localhost. To check whether an address bypasses the rules, enter it in **Test routing**.

DNS on port 53 is still handled while routing is running, including local resolvers such as `127.0.0.53`.

## DNS

In **Settings → General → DNS**, choose how names are resolved:

- With the system's DNS
- With the system's DNS first, and through a proxy if that fails
- With encrypted DNS through a proxy

Choose a provider or enter your own HTTPS endpoint. Under **Advanced options**, limit the setting to some domains or add exceptions. These settings apply to DNS queries on port 53.

Applications that use their own encrypted DNS can hide the destination name from WayLine, so rules for domains may not match them.

### System TUN and VPN

WayLine configures virtual DNS servers on Windows, macOS, Android and iOS, and on Linux with systemd-resolved. On other Linux setups, the DNS settings apply only to queries routed through the device. `wayline-ctl summary` shows `native_dns` while routing is active. A shared system lookup can return a temporary address so WayLine can apply a domain rule when the application connects. The actual connection determines which app rule applies.

### Native Windows capture

Most Windows applications leave lookups to the system, which keeps using the system's DNS. The settings above cover only applications that send DNS queries themselves. Rules for domains work for both, but a proxy receives the IP address instead of the name for lookups by the system.

### Native macOS capture

These settings aren't available, and names are looked up with the system's DNS. Rules for domains match if the application passes the name to the system, as apps that use Apple's own network libraries do. A proxy that looks up domains then receives the name as well. Command-line tools often look names up first, so WayLine only sees the IP address.

### Native Linux capture

Some kernels don't support capturing lookups through systemd-resolved. `wayline-ctl summary` then shows `"native_dns":false` while routing is running. Start an application with `wayline-ctl launch <command>` to make its lookups use port 53 instead. This needs the `bubblewrap` package.

## Omarchy top bar

The optional widget shows connection activity. From it you can switch profiles, pause routing, and open the main window.

```sh
mkdir -p "$HOME/.config/omarchy/plugins"
cp -a /usr/share/wayline/omarchy/dev.wayline.bar "$HOME/.config/omarchy/plugins/"
omarchy-shell shell rescanPlugins
omarchy plugin enable dev.wayline.bar --section right
```

Click the WayLine icon to open the panel.

## Command line

| Command | What it does |
| --- | --- |
| `wayline-ctl summary` | Shows the state, the active profile, and traffic totals |
| `wayline-ctl snapshot` | Also shows connections and the configuration |
| `wayline-ctl start`, `stop` | Starts or stops routing |
| `wayline-ctl autostart [off\|services\|routing]` | Shows or changes the login settings on Linux. `partial` means only some of the required services are enabled. |
| `wayline-ctl pause`, `resume` | Pauses or resumes native capture |
| `wayline-ctl launch <command>` | Starts an application with [DNS on port 53](#dns) |
| `wayline-ctl update` | [Installs the latest release](#update) |

The output is JSON. To send any other request, see the [control protocol](architecture.md#control-protocol).

## Files and logs

- **Configuration:** the file contains your proxy credentials.
  - Linux: `~/.config/wayline/config.json`, or `$XDG_CONFIG_HOME/wayline/config.json` if you set that variable
  - Windows: `%LOCALAPPDATA%\wayline\config.json`
  - macOS: `~/Library/Application Support/wayline/config.json`
- **Service log on Linux:** `journalctl --user -u waylined`
- **Capture log on Linux:** `journalctl -u "wayline-capture@$(id -u).service"`
- **System TUN log on Linux:** `journalctl -u "wayline-tun@$(id -u).service"`

## Update

WayLine checks GitHub for a new version when it starts and once a day. A dot next to **Settings** shows that there is one. Choose **Settings → Updates → Update now** to install it. You can also run `wayline-ctl update` on Linux.

The update restarts WayLine and closes current connections. For a moment, new connections take their usual route. On Linux, your system asks for your password, and routing continues afterwards if it was on.

To update by hand, stop routing, install the new package, then restart any active native helper and the user service in this order:

```sh
sudo pacman -U wayline-*-x86_64.pkg.tar.zst
sudo systemctl try-restart "wayline-capture@$(id -u).service"
systemctl --user restart waylined.service
```

Then press the power button to start routing again. If you use the Omarchy widget, run its [setup commands](#omarchy-top-bar) again to copy the new version.

## Uninstall

### Windows

Stop routing and uninstall WayLine in **Settings → Apps → Installed apps**. Builds with the optional native driver ask for permission to remove it.

### macOS

Stop routing and move WayLine from **Applications** to the Trash. If the native extension is installed, macOS asks for permission to remove it.

### Linux

If you installed the Omarchy widget, remove it with `omarchy plugin remove dev.wayline.bar`. Close WayLine, then run:

```sh
systemctl --user disable --now wayline-routing.service waylined.service
sudo systemctl disable --now "wayline-capture@$(id -u).service"
sudo systemctl disable --now "wayline-tun@$(id -u).socket"
sudo pacman -R wayline
```

This keeps your profiles and settings. To delete them too, remove `~/.config/wayline`.
