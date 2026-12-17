"""What each tab and tool does: the text behind the "?" icons. Short HTML, so that Qt wraps it."""

NET_SCAN = """<b>Net Scan</b>
<p>Finds the devices on a network and shows their name, maker, ping time and open ports.</p>
<p><b>To use it:</b> choose a network adapter, check the targets, then press <b>ARP Scan Network</b>.</p>
<p>Right-click a device to open its web page, connect by SSH or remote desktop, scan its ports or monitor it.
Tick several devices to act on them together.</p>"""

CCTV = """<b>CCTV</b>
<p>Finds cameras and recorders only, including ones on the wrong subnet, and shows which still need setting up.</p>
<p><b>To use it:</b> press <b>Find Cameras</b>. Tick cameras and use <b>Actions</b>, or right-click one.</p>
<p>Dahua and Uniview cameras can be given a password, IP address and time from here. Click a camera's status to see
its picture.</p>"""

UNIFI = """<b>UniFi</b>
<p>Finds UniFi access points and other Ubiquiti devices, and points new ones at your controller.</p>
<p><b>To use it:</b> enter your controller's address, press <b>Find UniFi Devices</b>, tick the new ones and press
<b>Adopt</b>. Then accept them in the controller.</p>
<p><b>Check Status</b> logs in to a device to see whether it can reach its controller.</p>"""

NETWORK_TOOLS = """<b>Network Tools</b>
<p>Small tools for testing a connection and looking things up.</p>
<p><b>Standard</b> has the everyday checks: connection check, ping, trace route, DNS, speed, line quality, DHCP and
subnets. <b>Advanced</b> has the tools for managed switches and servers: the switch port finder, a temporary DHCP
server, a syslog server and SNMP.</p>
<p>Point at the <b>?</b> beside a tool's name to see what it does.</p>"""

LIVE_NETWORK = """<b>Live Network</b>
<p>Watches the wired network this PC is plugged into, live, until stopped. Needs Npcap.</p>
<p><b>On an ordinary port</b> it hears what devices announce: it lists them with the names and models they give
(DHCP, mDNS, UPnP, NetBIOS, camera and UniFi discovery, LLDP), and finds loops, broadcast storms, Spanning Tree
changes, DHCP servers (and a second, rogue one), IP conflicts, a router whose MAC address changes, devices scanning the
network, devices that can't get an address, the IGMP querier and IPv6 routers.</p>
<p><b>On a mirror (SPAN) port</b> it also sees the traffic between other devices, and notices by itself: then
<b>Conversations</b> and <b>Protocols</b> show who talks to whom, what with, and how much.</p>
<p><b>Loop test</b> sends a small test frame every two seconds; if it comes back, two switch ports are joined somewhere.</p>
<p><b>Save Capture</b> saves the last frames heard (up to about 96 MB) as a .pcap file for Wireshark.
<b>Save Events</b> saves the event list as CSV.</p>"""

WIFI = """<b>Wi-Fi</b>
<p>Watches the Wi-Fi around this PC, live, until stopped.</p>
<p><b>Normal mode</b> works with any Wi-Fi adapter. It shows this PC's connection (signal, channel, speed) and every
access point in range, with what their beacons tell: how busy the channel is and how many clients each has (where
the access point says), Wi-Fi 6 and 7, fast roaming (802.11r/k/v), protected management frames and WPS. It notices
roaming, signal drops, disconnections, new access points, networks offered with different security (a possible fake
copy), crowded and overlapping channels and 2.4 GHz use where 5 GHz would be faster. Windows 11 only allows this with
location access turned on.</p>
<p><b>Monitor mode</b> needs an adapter and driver that support it, and Npcap installed with <b>Support raw 802.11
traffic</b>. The adapter leaves its network and hears every frame on one channel, from every network: the clients of
each access point and the networks devices look for, retries, damaged frames, airtime used, slow rates,
deauthentication attacks, failed joins (often a wrong password) and hidden network names. Pick a channel or hop
between them (this uses WlanHelper.exe, which comes with Npcap), and run the app as administrator if it won't start.
<b>Save Capture</b> saves the frames as a .pcap file for Wireshark.</p>"""

SITE_REPORT = """<b>Site Report</b>
<p>Puts what the app has found since it was opened into one PDF or HTML file, to hand over or keep after a job.</p>
<p><b>To use it:</b> run the scans and tools you want in it first, then tick them on the left. The preview on the right
shows the pages exactly as the PDF will print them, and follows every change.</p>
<p>Your company name, logo, heading colour, page size and file name are set below the ticks. Which sections start
ticked, and the device list's columns, are in <b>Settings</b>.</p>
<p>It never includes passwords or camera pictures. Serial numbers and your own device notes are only included if you
tick them.</p>"""

REPORT_DETAILS = """<b>This Report</b>
<p>The site, engineer and notes for this job, and what to put in the report.</p>
<p>Grey items haven't been run since the app was opened: run them on their tab and they can be ticked here.</p>
<p><b>Save PDF</b> and <b>Save HTML</b> save what the preview shows.</p>"""

REPORT_PREVIEW = """<b>Preview</b>
<p>The report's pages as the PDF will print them, on the page size and orientation chosen under Look And Saving.</p>
<p>The HTML file has the same content as one long page.</p>"""

SETTINGS = """<b>Settings</b>
<p>How the app looks, how it scans, what the site report includes, diagnostics and updates. Changes are saved straight away.</p>
<p>Timeouts, test servers and Traffic Watch alarm levels are under <b>Advanced</b>. If something goes wrong, turn up
the log under <b>Diagnostics</b> and export a support bundle.</p>
<p>The list on the right shows the device names remembered from earlier scans.</p>"""

MONITOR = """<b>Device Online Monitor</b>
<p>Keeps pinging the devices you add, and graphs their response times. Use it to catch a device that drops out, or to
see when one comes back after a restart.</p>
<p><b>To add devices:</b> right-click them in Net Scan, CCTV or UniFi and choose <b>Add to monitor</b>.</p>"""

# The first-start tutorial: one card per tab, as (tab name, title, HTML).
TOUR = (
    ("Net Scan", "Welcome to Network Toolkit", """<p>Here's a quick look at each tab. Use the arrows to move between
them, or skip the tour at any time.</p>
<p><b>Net Scan</b> finds every device on a network and shows its name, maker, ping time and open ports. Pick an
adapter and press <b>ARP Scan Network</b>. Right-click a device to open it, connect to it or monitor it.</p>"""),
    ("CCTV", "CCTV", """<p>Finds cameras and recorders, even ones on the wrong subnet, and shows which still need
setting up.</p>
<p>Dahua and Uniview cameras can be given a password, IP address and time from here, or factory reset.</p>"""),
    ("UniFi", "UniFi", """<p>Finds UniFi access points and other Ubiquiti devices, and points new ones at your
controller so they can be adopted.</p>
<p><b>Check Status</b> shows whether a device can reach its controller.</p>"""),
    ("Live Network", "Live Network", """<p>Watches the wired network live: the devices heard and what they are,
loops, broadcast storms, Spanning Tree, DHCP servers, IP conflicts and the router, with health tiles at the top.</p>
<p>Plugged into a mirror (SPAN) port, it also shows the conversations and protocols between other devices.</p>"""),
    ("Wi-Fi", "Wi-Fi", """<p>Watches the Wi-Fi around this PC: the connection's signal and speed, every access
point and channel in range, roaming and problems as they happen.</p>
<p>With an adapter that supports <b>monitor mode</b>, it hears every frame on a channel: clients, retries, airtime and
deauthentication attacks.</p>"""),
    ("Network Tools", "Network Tools", """<p>A set of tools for testing a connection and finding things out.</p>
<p><b>Standard:</b> Connection Check, ping, trace route, DNS lookup, link and line quality, speed test, DHCP server
finder and a subnet calculator. <b>Advanced:</b> switch port finder, a temporary DHCP server, a syslog server and SNMP
device info.</p>
<p>Point at the <b>?</b> beside a tool's name to see what it does.</p>"""),
    ("Site Report", "Site Report", """<p>Puts what the app has found into one PDF or HTML file to hand over after a
job: tick what to include, and the preview shows the pages as they will print.</p>
<p>Your company name, logo and colours are set here too.</p>"""),
    ("Settings", "Settings", """<p>The theme, scanning options, what the site report includes, diagnostics and updates.
Changes are saved straight away.</p>
<p>The <b>?</b> at the top right explains whichever tab you're on, and <b>F1</b> to <b>F8</b> switch tabs. The icons beside it open
<b>Web Links</b>, your list of useful web pages, <b>Network Status</b>, a small window showing this PC's connections
live, and <b>Change IP Address</b>, for a static address or DHCP. You can run
this tour again from here, under <b>Help</b>.</p>"""),
)

# Added to the help of every tab.
TAB_KEYS = "<p>Press <b>F1</b> to <b>F8</b> to switch tabs.</p>"

# Cards on the Network Tools tab, by the key used there.
TOOLS = {
    "check": """<b>Connection Check</b>
<p>Tests this PC's connection one step at a time and says where it breaks.</p>
<p>It checks the link, IP address, router, DNS servers, internet, web access and VPN. For the internet steps it
contacts Cloudflare, Google and the test page that Windows itself uses.</p>""",
    "dhcp": """<b>DHCP Server Finder</b>
<p>Lists every DHCP server on this network, and the settings each one hands out. Use it to find an unwanted second
one, such as a spare router.</p>
<p><b>Suggested pool</b> is a guess at the addresses the server hands out. It comes from the address offered to this PC
and a quick scan of where the other devices are. Check the server itself before giving out fixed addresses: devices
that are off aren't counted, and many fixed addresses close together can look like a pool.</p>
<p>It only asks: this PC's address doesn't change. It needs Npcap.</p>""",
    "dhcp_server": """<b>Temporary DHCP Server</b>
<p>Makes this PC hand out IP addresses for a while, such as on a test bench or a new site with no router yet.</p>
<p><b>Don't use it on a network that already has a DHCP server.</b> Devices would get clashing or wrong addresses. The
app looks for one first, but can't always see it.</p>
<p>It gives out addresses only: no gateway, DNS or internet. It skips addresses that are in use, and stops by itself
after 30 minutes at most. Devices keep their address for up to an hour, then look for a DHCP server again.</p>
<p>It can give this PC a matching static IP, and put the old settings back afterwards. It needs Npcap.</p>""",
    "line": """<b>Link & Line Quality</b>
<p><b>Check Link</b> shows this PC's link speed and duplex, and watches the adapter's error counters for 10 seconds.
Rising errors, half duplex or 100 Mbps on a gigabit adapter usually mean a bad cable or switch port.</p>
<p><b>Find MTU</b> finds the largest packet that reaches the internet host without being split. Less than 1500 bytes
means PPPoE, a VPN or a tunnel on the way.</p>
<p><b>Test Line Quality</b> pings the router and the internet host five times a second, and gives the delay, jitter,
loss and a score for calls and video. Comparing the two shows whether a problem is on the local network or past the
router.</p>""",
    "syslog": """<b>Syslog Server</b>
<p>Receives the log messages that cameras, recorders, switches, access points and routers can send, and shows them
as they arrive. Useful to see why a device drops off, restarts or refuses a login.</p>
<p>Start it, then set the device's syslog (or "log server") address to this PC's IP and port 514. Filter by text,
severity or device, pause the list to read it, and save it as a log or CSV file.</p>
<p>It only listens, and keeps running until you stop it or close the app. With Npcap no firewall rule is needed;
without it, Windows may ask whether to allow the app. Nothing is sent anywhere.</p>""",
    "snmp": """<b>SNMP Device Info</b>
<p>Asks a managed switch, router, access point, printer or NAS about itself over SNMP: its name, model, serial
number, firmware, uptime and location, every port with its status, speed, description, errors and traffic, the
devices it has heard over LLDP, its MAC address table (which device is on which port), PoE power per port and its
processor and memory use.</p>
<p>SNMP has to be turned on in the device, with a read-only community string (often "public"). Type the device's IP
and click <b>Ask Device</b>. <b>Find SNMP Devices</b> asks every device found by Net Scan, or a network typed in
the box such as 192.168.1.0/24, to show which ones answer.</p>
<p>It only reads (v1 and v2c); it never changes a setting. The community string isn't saved. Parts a device doesn't
offer are listed at the end of the summary.</p>""",
    "lldp": """<b>Switch Port Finder</b>
<p>Shows which switch, port and VLAN this PC's network cable is plugged into.</p>
<p>It listens for the announcements that managed switches send (LLDP or CDP), so it can take a minute. Unmanaged
switches don't send any, and it doesn't work over Wi-Fi.</p>""",
    "ping": """<b>Ping Diagnostics</b>
<p>Checks whether a device answers, and how quickly.</p>
<p><b>Run Ping Test</b> sends the number of pings in Count to every target. <b>Start Constant Ping</b> pings the first
target until you press Stop.</p>""",
    "trace": """<b>Trace Route</b>
<p>Shows each router between this PC and a target, with its delay in milliseconds and its loss. Use it to see whether
a fault is on site or with the internet provider.</p>
<p>Loss at one hop in the middle is usually harmless, as many routers answer pings only now and then. It matters when
every hop after it loses too.</p>""",
    "dns": """<b>DNS Lookup</b>
<p>Looks up a name on each of this PC's DNS servers, or the name that belongs to an IP address.</p>
<p><b>Compare with public servers</b> also asks Cloudflare, Google and Quad9. Local names and addresses are never sent
to them.</p>""",
    "speed": """<b>Internet Speed Test</b>
<p>Measures this connection's download speed, upload speed, ping and jitter with Cloudflare's public speed test
(speed.cloudflare.com). It takes about 25 seconds and uses a lot of the line while it runs.</p>
<p>Past results are kept by external IP address, so each site has its own history.</p>""",
    "cidr": """<b>CIDR / Subnet Converter</b>
<p>Works out the details of a subnet.</p>
<p>Enter a CIDR such as 192.168.1.0/24 in the top row, or an IP address and subnet mask in the second row.</p>""",
}

PERFORMANCE = """<b>Performance</b>
<p><b>Max Threads:</b> how many devices are pinged or port-scanned at once.</p>
<p><b>Scan Chunk Size:</b> how many addresses each step of an ARP scan covers.</p>
<p>Higher is faster, but a slow network or VPN may miss devices. If that happens, lower them.</p>"""

SCANNING = """<b>Scanning Settings</b>
<p><b>Ports to scan:</b> the ports checked on each device in Net Scan.</p>
<p><b>Auto-start port scan:</b> checks those ports as soon as an ARP scan finishes.</p>
<p><b>Port presets:</b> fills in the ports for a common job, such as CCTV.</p>
<p><b>Extra port names:</b> your own names for the Open Ports column, written as port=name, e.g. 37777=dahua.</p>"""

MAINTENANCE = """<b>Cache And Maintenance</b>
<p><b>App cache:</b> forgets the device names this app remembers from earlier scans.</p>
<p><b>PC cache:</b> clears the addresses and DNS lookups Windows remembers. Useful after a device or address has been
changed. It may need administrator rights.</p>
<p><b>Clean up:</b> clears the speed test history, the UniFi names learnt over SSH, or programs downloaded by
earlier versions (the Speedtest CLI).</p>
<p><b>Reset:</b> puts the window and columns, or every setting, back as they were at first start. The app restarts.
Presets, web links, history and the device cache are kept.</p>"""

DIAGNOSTICS = """<b>Diagnostics</b>
<p><b>Log file:</b> what the app writes down. <b>Errors only</b> is enough day to day. Choose <b>Detailed</b> while
chasing a problem: it records every step of a scan.</p>
<p><b>Support bundle:</b> one .zip with this PC's details, your settings (passwords left out) and the logs, to send
with a problem report. Read it before sending it on.</p>
<p><b>Npcap:</b> makes ARP scans fast and finds IP conflicts. If scans miss devices or fail on a VPN or an unusual
adapter, turn it off here: scans then use ping and Windows' own ARP table.</p>"""

ADVANCED = """<b>Advanced</b>
<p><b>Port scan timeout:</b> how long to wait for each device's ports. Raise it on slow links, Wi-Fi or VPNs.</p>
<p><b>ARP listen time:</b> how long to wait for devices to answer. Raise it for devices that are slow to wake.</p>
<p><b>Internet test servers:</b> what Connection Check, Network Status and Link &amp; Line Quality connect to. Change
them on networks that block 1.1.1.1 or 8.8.8.8.</p>
<p><b>Traffic Watch alarms:</b> the rates that count as a storm or flood. Raise them on busy networks that give
false alarms.</p>
<p><b>Restore Advanced Defaults</b> puts all of these back.</p>"""

REPORT_LOOK = """<b>Site Report: Look And Saving</b>
<p>Your company name, logo, contact details and heading colour, to make the report your own.</p>
<p><b>File name:</b> use {site}, {date} and {engineer}. One that is empty is left out.</p>
<p><b>Save in:</b> a fixed folder for reports. Left empty, the last folder used is offered.</p>"""

REPORT_CONTENT = """<b>Site Report: Contents</b>
<p>Which sections start ticked on the Site Report tab, and what the device list shows. You can still change the
ticks for each report.</p>
<p><b>Technical details</b> adds the app's version and scan settings, which help explain why a scan missed a
device.</p>
<p>Leaving out the external IP keeps this site's public address out of reports that may be passed around.</p>"""
