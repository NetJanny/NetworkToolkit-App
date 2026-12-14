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
<p>Point at the <b>?</b> beside a tool's name to see what it does.</p>"""

IP_SETTINGS = """<b>IP Settings</b>
<p>Changes this PC's own IP address, for example to reach a device on another subnet.</p>
<p><b>To use it:</b> choose a network interface, fill in the boxes or pick a preset, then press
<b>Apply IP Settings</b>.</p>
<p><b>Set DHCP</b> goes back to getting an address automatically.</p>"""

SETTINGS = """<b>Settings</b>
<p>How the app looks, how it scans, and updates. Changes are saved straight away.</p>
<p>The list on the right shows the device names remembered from earlier scans.</p>"""

MONITOR = """<b>Device Online Monitor</b>
<p>Keeps pinging the devices you add, and graphs their response times. Use it to catch a device that drops out, or to
see when one comes back after a restart.</p>
<p><b>To add devices:</b> right-click them in Net Scan, CCTV or UniFi and choose <b>Add to monitor</b>.</p>"""

# Added to the help of every tab.
TAB_KEYS = "<p>Press <b>F1</b> to <b>F6</b> to switch tabs.</p>"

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
    "wifi": """<b>Wi-Fi Info</b>
<p>Shows this PC's Wi-Fi signal, channel and speed, updated every two seconds. Walk around with it to find weak
spots: below about -67 dBm, calls and video start to suffer.</p>
<p>The list shows the other access points in range. Many on the same channel slow each other down.</p>
<p>Windows 11 only allows this with location access turned on.</p>""",
    "speed": """<b>Internet Speed Test</b>
<p>Measures this connection's download speed, upload speed and ping.</p>
<p>Past results are kept by external IP address, so each site has its own history.</p>""",
    "cidr": """<b>CIDR / Subnet Converter</b>
<p>Works out the details of a subnet.</p>
<p>Enter a CIDR such as 192.168.1.0/24 in the top row, or an IP address and subnet mask in the second row.</p>""",
    "report": """<b>Site Report</b>
<p>Puts what the app has found since it was opened into one file, to hand over or keep after a job.</p>
<p><b>To use it:</b> run the scans and tools you want in it first, then tick them here.</p>
<p>It never includes passwords or camera pictures. Serial numbers and your own device notes are only included if you
tick them.</p>""",
    "links": """<b>Web Links</b>
<p>Your list of useful web pages, grouped by category.</p>
<p>Point at a link to see its address.</p>""",
}

PERFORMANCE = """<b>Performance</b>
<p><b>Max Threads:</b> how many devices are pinged or port-scanned at once.</p>
<p><b>Scan Chunk Size:</b> how many addresses each step of an ARP scan covers.</p>
<p>Higher is faster, but a slow network or VPN may miss devices. If that happens, lower them.</p>"""

SCANNING = """<b>Scanning Settings</b>
<p><b>Ports to scan:</b> the ports checked on each device in Net Scan.</p>
<p><b>Auto-start port scan:</b> checks those ports as soon as an ARP scan finishes.</p>"""

MAINTENANCE = """<b>Cache And Maintenance</b>
<p><b>App cache:</b> forgets the device names this app remembers from earlier scans.</p>
<p><b>PC cache:</b> clears the addresses and DNS lookups Windows remembers. Useful after a device or address has been
changed. It may need administrator rights.</p>"""
