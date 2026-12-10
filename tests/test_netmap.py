import ipaddress
import socket

from pt import netmap


def test_local_network_is_the_slash_24():
    assert str(netmap.local_network("192.168.1.37")) == "192.168.1.0/24"


def test_guess_device_recognises_common_devices():
    assert netmap.guess_device([62078]) == "iPhone or iPad"
    assert netmap.guess_device([80, 9100]) == "printer"
    assert netmap.guess_device([53, 80, 443]) == "router"
    assert netmap.guess_device([80]) == "device with a web interface"
    assert netmap.guess_device([12345]) == "unknown"


def test_scan_port_finds_a_real_open_port():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    try:
        assert netmap.scan_port("127.0.0.1", port) is True
    finally:
        server.close()
    assert netmap.scan_port("127.0.0.1", port) is False


def test_scan_network_groups_open_ports_by_host(monkeypatch):
    open_ports = {("10.0.0.1", 80), ("10.0.0.1", 443), ("10.0.0.2", 22)}
    monkeypatch.setattr(
        netmap, "scan_port", lambda ip, port, timeout: (ip, port) in open_ports
    )

    network = ipaddress.ip_network("10.0.0.0/30")
    found = netmap.scan_network(network, ports=[22, 80, 443])

    assert found == {"10.0.0.1": [80, 443], "10.0.0.2": [22]}


def test_run_refuses_public_networks(monkeypatch, capsys):
    monkeypatch.setattr(netmap, "get_local_ip", lambda: "192.168.1.5")
    monkeypatch.setattr(netmap, "scan_network", fail_if_called)

    netmap.run("8.8.8.0/24")

    assert "Refusing to scan" in capsys.readouterr().out


def test_run_prints_found_devices(monkeypatch, capsys):
    monkeypatch.setattr(netmap, "get_local_ip", lambda: "192.168.1.5")
    monkeypatch.setattr(
        netmap,
        "scan_network",
        lambda net: {"192.168.1.1": [53, 80], "192.168.1.5": [22]},
    )
    monkeypatch.setattr(
        netmap, "lookup_names", lambda ips: {"192.168.1.1": "router.home"}
    )

    netmap.run()

    output = capsys.readouterr().out
    assert "Scanning 192.168.1.0/24" in output
    assert "router.home" in output
    assert "(this device)" in output
    assert "2 devices found" in output


def fail_if_called(network):
    raise AssertionError("scan_network must not run on a public network")