"""netguard.is_forbidden_ip — ichki manzil ta'rifining yagona ommaviy manbai
(aktiv plaginning ScopeGate'i ham shuni chaqiradi). Ta'rif o'zgarmagan."""
import inspect
import ipaddress

import pytest

from sergak.collectors import netguard


def test_single_definition_with_old_alias():
    assert netguard._is_forbidden is netguard.is_forbidden_ip
    assert "is_forbidden_ip(ip)" in inspect.getsource(netguard.check_url)


@pytest.mark.parametrize("ip,forbidden", [
    ("10.0.0.1", True), ("172.16.0.1", True), ("192.168.1.1", True), ("127.0.0.1", True),
    ("169.254.169.254", True), ("0.0.0.0", True), ("224.0.0.1", True), ("240.0.0.1", True),
    ("::1", True), ("fe80::1", True), ("fc00::1", True), ("::", True),
    ("93.184.216.34", False), ("8.8.8.8", False), ("2606:2800:220:1::1", False),
])
def test_definition(ip, forbidden, monkeypatch):
    assert netguard.is_forbidden_ip(ipaddress.ip_address(ip)) is forbidden
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(None, None, None, "", (ip, 443))])
    if forbidden:
        with pytest.raises(netguard.BlockedTarget, match="ichki tarmoq manzili bloklandi"):
            netguard.check_url("https://t.example/")
    else:
        netguard.check_url("https://t.example/")
