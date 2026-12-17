# Network Toolkit

A Windows desktop app (Python / PyQt6) for day-to-day network jobs.

## Features

- **Net Scan**: finds devices by ARP and ping, then shows hostname, vendor, ping time and open ports.
  Right-click a device for browser, SSH, remote desktop, trace route and monitoring.
  Asks devices that DNS doesn't know for their own name and model (mDNS, SSDP and NetBIOS), and marks devices that
  share an IP address.
- **CCTV**: lists only CCTV devices, grouped as Dahua, Hikvision, Uniview, Ajax and Other, with type
  (camera, PTZ, ANPR, NVR, switch…), model, firmware, serial and whether each one still needs setting up.
  Finds cameras on the wrong subnet too.
  Dahua and Uniview cameras can also be set up from here: first password, IP address (single or batch), password change,
  time / NTP, restart, factory reset, snapshot, live view and RTSP link. Tick several and use **Actions** to change them together.
  Click a Dahua or Uniview camera's status for a picture that refreshes every 1.5 seconds.
  **Default password** is tried first, once per camera. Passwords and pictures are forgotten when the app closes.
- **UniFi**: finds UniFi access points and other Ubiquiti devices, and registers new ones with your controller.
  Tick several and press **Adopt** to do them together. Can also check a device's controller connection and restart it.
  Names and models that Live Network hears devices announce (LLDP, UniFi discovery) fill in what a search can't get.
  After a search that leaves any device without a name or model, it listens for LLDP for 35 seconds in the
  background to identify them (managed switches don't pass LLDP on, so this mostly finds the switch you're on)
- **Live Network** (needs Npcap): watches the wired network live, with health tiles, graphs and an event list.
  On an ordinary port it lists the devices heard with the names and models they announce (DHCP, mDNS, UPnP, NetBIOS,
  camera and UniFi discovery, LLDP) and finds loops (with a test frame), broadcast storms, chatty devices, flooded
  multicast video, Spanning Tree changes, DHCP servers (and a rogue one), IP conflicts, a router whose MAC changes,
  network scans, the IGMP querier and IPv6 routers. On a mirror (SPAN) port, which it notices by itself, it also shows
  the conversations and protocols between other devices. Saves the last frames as a .pcap for Wireshark, and the
  events as CSV
- **Wi-Fi**: watches the Wi-Fi around this PC live, with health tiles, graphs and an event list.
  - Normal mode, with any adapter: the connection's signal, channel and speed, and every access point, network and
    channel in range, with what beacons tell (channel load and clients, Wi-Fi 6/7, 802.11r/k/v, PMF, WPS). Notices
    roaming, signal drops, disconnections, new access points, a network offered with different security (a possible
    fake copy), crowded and overlapping channels, and 2.4 GHz use where 5 GHz would be faster
  - Monitor mode, with an adapter and driver that support it and Npcap installed with *Support raw 802.11 traffic*:
    hears every frame on a channel (or hops between channels): each access point's clients and airtime, the networks
    devices look for, retries, damaged frames, slow rates, deauthentication attacks, failed joins and hidden network
    names. Saves the frames as a .pcap for Wireshark
  - A signal filter hides access points weaker than a chosen dBm
- **Network Tools**, in two sections:
  - Standard
    - Connection Check: tests link, address, router, DNS, internet and VPN in turn, and says where it breaks
    - Ping Diagnostics: one-off or constant ping, with targets picked from the last scan
    - Trace Route: delay and loss at every hop, measured until stopped
    - DNS Lookup: compares this PC's DNS servers with public ones
    - Internet Speed Test, with a history grouped by external IP
    - Link & Line Quality: this PC's link speed, duplex and error counters; the largest packet that reaches the
      internet (MTU); and delay, jitter and loss to the router and the internet, with a score for calls and video
    - DHCP Server Finder: every DHCP server on the network and what it hands out, without changing this PC's address.
      Also guesses its address pool from a quick scan of the devices in use
    - CIDR / subnet converter
  - Advanced
    - Switch Port Finder: the switch, port and VLAN the PC is plugged into (LLDP / CDP)
    - Temporary DHCP Server: hands out addresses for up to 30 minutes on a network that has no DHCP server
    - Syslog Server: receives the log messages devices send and shows them live, with filters by text, severity
      and device; save them as a log or CSV file. Only listens, until stopped
    - SNMP Device Info: asks a switch, router, AP, printer or NAS (SNMP v1/v2c, read only) for its model, serial,
      firmware and uptime, its ports (status, speed, description, errors, traffic, PoE), LLDP neighbours, MAC address
      table and CPU / storage use. Find SNMP Devices checks which Net Scan devices, or a typed network, answer
- **Site Report**: what the app has found, as one PDF or HTML file. Tick what to include beside a preview of the
  pages exactly as the PDF prints them. The report's look is set on the same tab: company name, logo, heading colour,
  footer, page size and orientation, date format, file name pattern and save folder
- **Web Links** (the globe icon at the right of the tabs, beside Network Status): your list of useful web pages,
  grouped, with site icons. Opening a link closes the list
- **Change IP Address** (the socket icon at the right of the tabs): a small window to give an adapter a static
  address, with saved presets, or set it back to DHCP. Shows the adapter's network and whether it is on DHCP.
- **Network Status** (the icon at the right of the tabs): a small window that stays above all others and shows
  the Ethernet, Wi-Fi and VPN connections in use, live: IP address, gateway ping, internet, time connected and traffic.
  For Wi-Fi also the network, signal and access point; for a VPN whether it carries all traffic. Reopens with the app.
  **Static** and **DHCP** beside the pin change the Ethernet adapter (or Wi-Fi, without Ethernet) quickly: the one in
  use is highlighted. Static opens Change IP Address beside it, with that adapter chosen

- **Settings**: theme, scan speed and ports (with presets for jobs such as CCTV, and your own port names), and:
  - Site Report contents: which sections start ticked, which device columns to show, and leaving out offline
    devices or the external IP. An optional Technical details section lists the scan settings used
  - Diagnostics: a log file (Errors only, Normal or Detailed), buttons to open the log and data folders, and
    **Export Support Bundle**: one .zip with this PC's details, the settings (passwords left out) and the logs.
    Shows whether Npcap is ready, and can turn it off for scans that misbehave on a VPN or unusual adapter
  - Advanced: port scan timeout, ARP listen time, the internet test servers, Network Status refresh rates, the CCTV
    live picture refresh and the Traffic Watch alarm levels, with **Restore Advanced Defaults**
  - Clean up and reset: clear the speed test history, forget saved UniFi devices, delete downloaded tools, reset the
    window and columns, or reset every setting

Point at a **?** icon to see what a tab or tool does. **F1** to **F8** switch tabs. A spinner on a tab shows something is still running there.

On first start a short tour explains each tab. It can be skipped, and run again from **Settings > Help**.

### Online column

| Symbol | Meaning |
| --- | --- |
| Green dot | Online: replying to ping |
| Amber ring | Up, but not replying to ping (found by ARP or an open port) |
| Red dot | Offline: seen in an earlier scan, no response in the latest one (persistent results) |
| Grey dash | Not checked yet |

Click a symbol to see its meaning in the status bar.

### IP conflicts

With Npcap, Net Scan checks every address it finds on the local network for a second device. Both get their own row,
with the address in amber. Ping times and open ports on those rows can come from either device.

### What is sent to the internet

| Tool | Contacts |
| --- | --- |
| Connection Check | Cloudflare (1.1.1.1), Google (8.8.8.8) and Microsoft's connection test page |
| Network Status | Cloudflare (1.1.1.1), or Google (8.8.8.8) if that fails: a connection opened every 5 seconds, every 2 while it can't be reached |
| DNS Lookup | Cloudflare, Google and Quad9, if **Compare with public servers** is ticked. Local names are never sent |
| Trace Route | The target you enter |
| Link & Line Quality | The internet host you enter (Cloudflare, 1.1.1.1, by default): pings only |
| Speed Test | Cloudflare (speed.cloudflare.com) |
| Updates | GitHub |

### Site report

Only includes what was checked since the app was opened. It never contains passwords or camera pictures. Cameras'
serial numbers and your own Net Scan notes are left out unless you tick them.

### How cameras are found

Devices that share an IP address are all listed and marked **Shared IP**, which needs Npcap on the local network.
Password, time, restart, reset and picture actions are off for them until one has been given another address.

A VPN that blocks untunnelled traffic (WireGuard's kill-switch, for example) also blocks local cameras: they then
show only a brand, IP and MAC address. Turn the VPN off to search the local network.

| Brand | Method |
| --- | --- |
| Dahua | Dahua's own search (UDP 37810), ONVIF, MAC address |
| Hikvision | Hikvision's own search (UDP 37020), ONVIF, MAC address. Not yet tested on a real device |
| Uniview | ONVIF, MAC address |
| Ajax | MAC address, plus ONVIF if it is enabled in the Ajax app. Hubs share the same MAC range, so they can appear too. Ajax cameras give their serial and firmware, but their MAC only on the local network |
| Other | ONVIF, or a MAC address registered to a CCTV maker such as Axis, Hanwha or Reolink |

### Setting up Dahua and Uniview cameras

Right-click a camera, or tick several and right-click one of them.

- Dahua: the first password and IP address are sent by multicast, so they work while the camera is on another subnet.
  The other actions need the camera to be on a network this PC can reach.
- Uniview: every action needs the camera to be on a network this PC can reach. If it isn't, change its address in
  EZTools first.
  New passwords need 9 to 32 characters with letters, numbers and symbols.
- **Factory reset** can keep the IP address and passwords, or erase everything. Tested on a Uniview camera; on Dahua it
  follows the HTTP API manual and is not yet tested on a real device.
- New addresses are checked first, and any already in use are skipped, unless you tick
  **Allow addresses that are already in use**.
- A refused password is never retried, and it stops the rest of the batch, so cameras don't lock you out.
- Passwords are kept in memory until the app closes. They are never saved, exported or put in copied RTSP links.

Searches don't cross routers or VPNs by themselves: enter those ranges in "Also search".

### Adopting UniFi devices

1. Enter your controller's inform address once, at the top of the tab. It is remembered.
2. Plug in the access points, wait a minute or two, then press **Find UniFi Devices**.
3. Tick the ones marked **Ready to adopt** and press **Adopt**. The app logs in over SSH and runs
   `set-inform http://<your controller>:8080/inform`, then waits for the device to reach the controller.
4. When it says **Click Adopt**, finish in the controller.

- New devices use the factory login (`ubnt` / `ubnt`, or `ui` / `ui`). Once adopted, a device takes the SSH login set
  in the controller, and the factory one is refused from then on.
- If a device goes offline straight after being adopted, run **Adopt** here again with that SSH login.
- **Probably adopted** means the device is on the network but doesn't answer Ubiquiti's search, as new devices do.
  Use **Check Status** once, with the controller's device SSH login, to get its name, model and firmware. They are
  remembered by MAC address for later searches; check again after renaming or updating a device.
- A device connected to another controller is left alone unless you tick the option to move it.
- The device itself, not just this PC, needs DNS and outgoing TCP 8080 to the controller.
- Devices are found by Ubiquiti's own search (UDP 10001) and by MAC address. Logins are never saved.

## Running from source

1. Create a virtual environment in `.venv` and run `pip install -r requirements.txt`
2. Run `python network_scanner.py`

[Npcap](https://npcap.com) is recommended. Without it, scans fall back to ping and the ARP table, IP conflicts aren't
found, the DHCP tools don't work, and the Switch Port Finder needs administrator rights and takes about a
minute.

Tests: `python -m unittest discover -s tests -t .`

## Building

| Command | Result |
| --- | --- |
| `.\build_app.ps1` | Folder build |
| `.\build_app.ps1 -OneFile` | Single portable exe, slower to start |
| `.\build_app.ps1 -Installer` | `NetworkToolkit-Setup-<version>.exe`, the one to share |

The installer needs Inno Setup 6: `winget install --id JRSoftware.InnoSetup --exact`.

## Installing and updating

The setup installs for the current user without administrator rights, or for everyone if chosen. It isn't signed, so
Windows SmartScreen may warn the first time. Uninstalling keeps the settings unless you say otherwise.

Installed copies check GitHub for a new version once a day. This can be turned off under **Settings > Updates**, which
also has a **Check for Updates** button. Nothing is downloaded or installed without asking, and a download that
doesn't match the published SHA-256 is deleted. Portable copies open the download page instead.

### Releasing a new version

1. Raise `APP_VERSION` in `version.py`.
2. Run `.\build_app.ps1 -Installer` and try the setup.
3. Run `.\publish_release.ps1 -Notes "What changed"`. It rebuilds, shows what will be published and asks first.

Releases go to the public repository named by `UPDATE_REPO` in `updater.py`. Installed copies keep using the name they
were built with, so settle it before sharing the first setup. Anyone who can publish there can send software to every
user: protect that GitHub account with two-factor sign-in.

## Where data is kept

Everything the app saves is in `%LOCALAPPDATA%\NetworkToolkit`:

| File | Contents |
| --- | --- |
| `settings.ini` | App settings |
| `hostcache.json` | Known hostnames, models and device notes |
| `web_links.json` | Web links: `category`, `name`, `url`, `description` |
| `ip_presets.json` | Change IP Address presets |
| `speedtest_history.json` | Speed test results and notes |
| `unifi_devices.json` | Names, models and firmware of UniFi devices, by MAC address |
| `link_icons\` | Cached website icons |
| `report_logo.png` | The logo for site reports, if one was chosen |
| `logs\` | The app's log, kept to a few MB |
| `tools\` | Speedtest CLI downloaded by versions before 1.7.0; can be deleted in Settings |
| `updates\` | Downloaded updates, deleted once installed |

The starting web links and presets come from `extras\`.

## Third-party software

The speed test uses Cloudflare's public speed test service at speed.cloudflare.com, through the same endpoints as
Cloudflare's open-source speed test (`@cloudflare/speedtest`). Nothing is downloaded or installed for it. Versions before
1.7.0 used Ookla's Speedtest CLI; their results stay in the history.

## Licence

GPL-3.0, see [LICENSE](LICENSE). Not affiliated with or endorsed by the makers of the devices it works with.
