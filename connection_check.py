"""Tests a connection one step at a time, from the cable to the internet, to show where it breaks."""

import concurrent.futures
import http.client
import re
import socket
from dataclasses import dataclass

import dns_client
import windows_net

OK, WARNING, FAILED, SKIPPED = "ok", "warning", "failed", "skipped"

TEST_NAME = "www.msftconnecttest.com"  # the page Windows itself uses for this
TEST_PATH, TEST_ANSWER = "/connecttest.txt", b"Microsoft Connect Test"
INTERNET_HOSTS = (("1.1.1.1", 443), ("8.8.8.8", 443))
_VPN_WORDS = r"vpn|wireguard|wintun|tap-|tunnel|tailscale|zerotier|anyconnect|fortinet"

_ADAPTERS_PS = r"""
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$ipif = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric)
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    $idx = $_.InterfaceIndex
    $gw = $routes | Where-Object { $_.InterfaceIndex -eq $idx } | Select-Object -First 1
    $cfg = $ipif | Where-Object { $_.InterfaceIndex -eq $idx } | Select-Object -First 1
    [PSCustomObject]@{
        index = [int]$idx
        name = [string]$_.Name
        description = [string]$_.InterfaceDescription
        up = ([string]$_.Status -eq 'Up')
        hardware = [bool]$_.HardwareInterface
        medium = [int]$_.NdisPhysicalMedium
        speed = [double]$_.ReceiveLinkSpeed
        addresses = @($ips | Where-Object { $_.InterfaceIndex -eq $idx } | ForEach-Object { [string]$_.IPAddress })
        gateway = if ($gw) { [string]$gw.NextHop } else { '' }
        dns = @($dns | Where-Object { $_.InterfaceIndex -eq $idx } | ForEach-Object { $_.ServerAddresses })
        dhcp = ($cfg -and [string]$cfg.Dhcp -eq 'Enabled')
    }
})
[PSCustomObject]@{ adapters = $adapters } | ConvertTo-Json -Compress -Depth 4
"""


@dataclass
class Step:
    name: str
    state: str
    detail: str


def read_adapters():
    data = windows_net.run_powershell_json(_ADAPTERS_PS)
    if not isinstance(data, dict):
        raise RuntimeError("Windows could not list the network adapters")

    def as_list(value):  # PowerShell can unwrap a list of one
        return value if isinstance(value, list) else [value] if value else []

    rows = as_list(data.get("adapters"))
    for row in rows:
        row["addresses"], row["dns"] = as_list(row.get("addresses")), as_list(row.get("dns"))
    return rows


def _is_local(adapter):
    """A real adapter, or a virtual switch standing in for one, rather than a VPN."""
    return adapter["hardware"] or bool(re.search(r"hyper-v|bridge|multiplexor", adapter["description"], re.IGNORECASE))


def _is_wireless(adapter):
    return adapter["medium"] in (1, 9) or bool(re.search(r"wi-?fi|wireless|802\.11", adapter["description"], re.I))


def choose_adapters(adapters, route_index):
    """(the local adapter to test, the VPN adapter carrying internet traffic); either can be None."""
    up = [adapter for adapter in adapters if adapter["up"]]
    routed = next((adapter for adapter in up if adapter["index"] == route_index), None)
    if routed and _is_local(routed):
        return routed, None
    candidates = [adapter for adapter in up if _is_local(adapter)]
    # One that leads somewhere first, then a real adapter before a virtual switch.
    candidates.sort(key=lambda a: (not a["gateway"], not a["hardware"], not a["addresses"]))
    return (candidates[0] if candidates else None), routed


def speed_text(bits):
    if bits >= 1e9:
        return f"{bits / 1e9:g} Gbps"
    return f"{bits / 1e6:g} Mbps" if bits > 0 else "speed unknown"


def check_adapter(adapter):
    if adapter is None:
        return Step("Adapter", FAILED, "Nothing is connected: no cable link and no Wi-Fi.")
    text = f"{adapter['name']}, {speed_text(adapter['speed'])}"
    if not _is_wireless(adapter) and 0 < adapter["speed"] <= 100e6:
        return Step("Adapter", WARNING, f"{text}. Slow for a wired link: possibly a damaged cable or an old switch.")
    return Step("Adapter", OK, text)


def check_address(adapter):
    addresses = adapter["addresses"]
    usable = [ip for ip in addresses if not ip.startswith("169.254.")]
    if usable:
        return Step("IP address", OK, f"{', '.join(usable)} ({'from DHCP' if adapter['dhcp'] else 'set by hand'})")
    if adapter["dhcp"]:
        return Step("IP address", FAILED, f"{addresses[0] if addresses else 'None'}. No DHCP server gave this PC an address.")
    return Step("IP address", FAILED, "No usable address is set on this adapter.")


def check_gateway(adapter):
    gateway = adapter["gateway"]
    if not gateway:
        return Step("Gateway", FAILED, "None set, so this PC can only reach its own network.")
    for _ in range(3):
        echo = windows_net.ping(gateway)
        if echo and echo.status == windows_net.ICMP_OK:
            return Step("Gateway", OK, f"{gateway} answers in {echo.milliseconds or '<1'} ms")
    if windows_net.arp_lookup(gateway):
        return Step("Gateway", OK, f"{gateway} is there, but ignores ping")
    return Step("Gateway", FAILED, f"{gateway} does not answer.")


def _ask_dns(server):
    """(worked, what happened)"""
    problem = ""
    for _ in range(2):
        try:
            message, milliseconds = dns_client.query(server, TEST_NAME)
        except dns_client.DnsError as exc:
            problem = str(exc)
            continue
        if message.answers:
            return True, f"{server} answers in {max(1, round(milliseconds))} ms"
        problem = dns_client.RCODES.get(message.rcode) or "Answered without an address"
    return False, f"{server}: {problem[:1].lower()}{problem[1:]}"


def check_dns(servers):
    if not servers:
        return Step("DNS", FAILED, "No DNS server is set.")
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(servers)) as pool:
        results = list(pool.map(_ask_dns, servers))
    working = sum(worked for worked, _ in results)
    state = OK if working == len(results) else WARNING if working else FAILED
    return Step("DNS", state, "; ".join(text for _, text in results))


def _connects(target):
    try:
        with socket.create_connection(target, timeout=3):
            return True
    except OSError:
        return False


def check_internet():
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(INTERNET_HOSTS)) as pool:
        reached = list(pool.map(_connects, INTERNET_HOSTS))
    names = [host for (host, _), worked in zip(INTERNET_HOSTS, reached) if worked]
    if names:
        return Step("Internet", OK, f"Reached {' and '.join(names)}")
    return Step("Internet", FAILED, f"Could not reach {' or '.join(host for host, _ in INTERNET_HOSTS)}")


def check_web():
    connection = http.client.HTTPConnection(TEST_NAME, timeout=4)
    try:
        connection.request("GET", TEST_PATH, headers={"User-Agent": "NetworkToolkit", "Cache-Control": "no-cache"})
        response = connection.getresponse()
        body = response.read(4096)
    except (OSError, http.client.HTTPException):
        return Step("Web access", FAILED, "The test web page did not load.")
    finally:
        connection.close()
    if response.status == 200 and body.strip() == TEST_ANSWER:
        return Step("Web access", OK, "Web pages load normally")
    return Step("Web access", WARNING, "Another page came back: this network probably has a sign-in page.")


def check_vpn(adapters, vpn):
    if vpn:
        return Step("VPN", WARNING, f"Internet traffic goes through {vpn['name']}. It may hide local devices.")
    tunnels = [
        a["name"] for a in adapters if a["up"] and a["addresses"] and not _is_local(a)
        and re.search(_VPN_WORDS, f"{a['name']} {a['description']}", re.IGNORECASE)
    ]
    if tunnels:
        return Step("VPN", OK, f"{', '.join(tunnels)} connected, but not used for internet traffic")
    return Step("VPN", OK, "None in use")


def run_checks(on_step, stopped=lambda: False):
    """Calls on_step(Step) after each test. Returns all of them."""
    steps = []

    def add(step):
        steps.append(step)
        on_step(step)

    def skip(*names):
        for name in names:
            add(Step(name, SKIPPED, "Not tested"))

    adapters = read_adapters()
    adapter, vpn = choose_adapters(adapters, windows_net.route_index(INTERNET_HOSTS[0][0]))
    if adapter is None and vpn is None:
        add(check_adapter(None))
        skip("IP address", "Gateway", "DNS", "Internet", "Web access", "VPN")
        return steps
    if adapter is None:  # mobile broadband, say
        skip("Adapter", "IP address", "Gateway")
        servers = vpn["dns"]
    else:
        add(check_adapter(adapter))
        address = check_address(adapter)
        add(address)
        if address.state == OK:
            add(check_gateway(adapter))
        else:
            skip("Gateway")
        # With a VPN, Windows asks the VPN's DNS servers first.
        servers = (vpn and vpn["dns"]) or adapter["dns"]
    for check in (lambda: check_dns(servers), check_internet, check_web, lambda: check_vpn(adapters, vpn)):
        if stopped():
            break
        add(check())
    return steps


def conclusion(steps):
    """(state, what the results mean together)."""
    by_name = {step.name: step for step in steps}

    def state(name):
        return by_name[name].state if name in by_name else SKIPPED

    if state("Adapter") == FAILED:
        return FAILED, "This PC isn't connected. Check the cable and the switch port, or join a Wi-Fi network."
    if state("Web access") == WARNING:
        return WARNING, "The network works, but it probably wants you to sign in first. Open a web browser."
    if state("Internet") != OK and state("Web access") != OK:
        if state("IP address") == FAILED:
            if "DHCP" in by_name["IP address"].detail:
                return FAILED, "This PC got no address from DHCP. Check the cable, the VLAN and the DHCP server."
            return FAILED, "This PC has no usable IP address. Set one with Change IP Address (top right), or choose DHCP."
        if state("VPN") == WARNING:
            return FAILED, "No internet through the VPN. Disconnect it and check again."
        if state("Gateway") == FAILED:
            return FAILED, "The fault is between this PC and the router. Check the router, cabling and IP settings."
        return FAILED, "The local network works, but the internet doesn't. Check the router's internet connection."
    if state("DNS") == FAILED:
        return FAILED, "The internet works, but DNS doesn't, so names can't be looked up. Try another DNS server."
    if state("Internet") == FAILED:
        return WARNING, "Web pages load, but direct connections are blocked, probably by a firewall or proxy."
    if state("Web access") == FAILED:
        return WARNING, "The internet can be reached, but the test page didn't load. A firewall may be blocking it."
    if state("DNS") == WARNING:
        return WARNING, "Working, but one of the DNS servers isn't, which can make browsing slow."
    if state("Adapter") == WARNING:
        return WARNING, "Working, but the wired link is slow. Try another cable or switch port."
    if state("Gateway") == FAILED:
        return WARNING, "The internet works, although the gateway doesn't answer. That is usually harmless."
    if state("VPN") == WARNING:
        return OK, "Everything works, through a VPN."
    return OK, "Everything works."
