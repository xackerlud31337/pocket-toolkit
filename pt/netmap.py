"""Local network mapper: finds devices by scanning common TCP ports."""

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    554: "RTSP",
    631: "IPP",
    3389: "RDP",
    5000: "AirPlay/UPnP",
    7000: "AirPlay",
    8080: "HTTP-alt",
    9100: "Printing",
    62078: "iPhone sync",
}

MAX_ADDRESSES = 1024


def get_local_ip():
    """Return this device's IP address on the local network."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # A UDP "connect" sends no packets; it only makes the OS pick
        # the network interface it would use to reach the internet.
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    finally:
        sock.close()


def local_network(ip):
    """Assume a typical home network: the /24 block the IP belongs to."""
    return ipaddress.ip_network(f"{ip}/24", strict=False)


def scan_port(ip, port, timeout=0.5):
    """Return True if a TCP connection to ip:port succeeds."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_network(network, ports=COMMON_PORTS, workers=100, timeout=0.5):
    """Scan every host in the network. Returns {ip: [open ports]}."""
    targets = [(str(ip), port) for ip in network.hosts() for port in ports]
    found = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda t: scan_port(t[0], t[1], timeout), targets)
        for (ip, port), is_open in zip(targets, results):
            if is_open:
                found.setdefault(ip, []).append(port)
    return found


def lookup_names(ips, timeout=2.0):
    """Reverse-DNS lookup for each IP, giving up after `timeout` seconds."""
    names = {}

    def worker(ip):
        try:
            names[ip] = socket.gethostbyaddr(ip)[0]
        except OSError:
            pass

    threads = [
        threading.Thread(target=worker, args=(ip,), daemon=True) for ip in ips
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    return dict(names)


def guess_device(ports):
    """Guess what a device is from its open ports. First match wins."""
    ports = set(ports)
    if 62078 in ports:
        return "iPhone or iPad"
    if ports & {9100, 631}:
        return "printer"
    if 554 in ports:
        return "camera or media device"
    if 53 in ports and ports & {80, 443}:
        return "router"
    if 3389 in ports:
        return "Windows PC"
    if ports & {5000, 7000}:
        return "AirPlay device (Mac, Apple TV or speaker)"
    if ports & {445, 139}:
        return "computer or NAS (file sharing)"
    if 22 in ports:
        return "computer or server (SSH)"
    if 23 in ports:
        return "device with Telnet open (insecure)"
    if ports & {80, 443, 8080}:
        return "device with a web interface"
    return "unknown"


def run(network=None):
    try:
        own_ip = get_local_ip()
    except OSError:
        own_ip = None

    if network:
        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError:
            print(f"'{network}' is not a valid network, e.g. 192.168.1.0/24")
            return
    elif own_ip:
        net = local_network(own_ip)
    else:
        print("Could not detect your network. Are you connected to Wi-Fi?")
        print("You can set it yourself: ptk map --network 192.168.1.0/24")
        return

    if not net.is_private:
        print(f"{net} is not a private network. Refusing to scan it.")
        return
    if net.num_addresses > MAX_ADDRESSES:
        print(f"{net} is too large (max {MAX_ADDRESSES} addresses).")
        return

    print(f"Scanning {net} ({len(COMMON_PORTS)} ports per address) ...\n")
    start = time.monotonic()
    found = scan_network(net)
    names = lookup_names(found)
    elapsed = time.monotonic() - start

    for ip in sorted(found, key=ipaddress.ip_address):
        ports = ", ".join(str(port) for port in sorted(found[ip]))
        name = names.get(ip, "-")
        label = guess_device(found[ip])
        if ip == own_ip:
            label += " (this device)"
        print(f"{ip:<16}{name:<28}{ports:<22}{label}")

    count = len(found)
    plural = "device" if count == 1 else "devices"
    print(f"\n{count} {plural} found in {elapsed:.1f}s")
    print("Devices with no open ports are not shown.")