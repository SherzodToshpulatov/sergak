"""ScopeGate: DNS mahkamlash va ichki manzillar siyosati (soxta resolver, tarmoqsiz)."""
import inspect
import ipaddress

import pytest

from sergak.collectors import netguard
from sergak_active import scope as scope_mod
from sergak_active.scope import (OutOfScope, PinnedHost, PrivateAddressBlocked, ResolutionError,
                                 Scope, ScopeGate, ScopeGateError)

from conftest import FakeResolver


def gate(scope, resolver, **kw):
    return ScopeGate(Scope.parse(scope), resolver, **kw)


# --- resolver injeksiyasi ----------------------------------------------------

def test_resolver_is_mandatory_no_default():
    p = inspect.signature(ScopeGate.__init__).parameters["resolver"]
    assert p.default is inspect.Parameter.empty
    with pytest.raises(TypeError):
        ScopeGate(Scope.parse("example.uz"))
    with pytest.raises(TypeError, match="resolver"):
        ScopeGate(Scope.parse("example.uz"), None)
    with pytest.raises(TypeError, match="Scope"):
        ScopeGate("example.uz", lambda h: [])


def test_scope_module_has_no_dns_of_its_own():
    src = inspect.getsource(scope_mod)
    assert "socket" not in src and "getaddrinfo" not in src and "dns." not in src


# --- start: nishon va aniq host'lar -----------------------------------------

def test_start_pins_target_and_exact_hosts_once(resolver):
    g = gate("example.uz,www.example.uz,*.example.uz", resolver)
    assert g.start("example.uz") == {"example.uz": "93.184.216.34",
                                     "www.example.uz": "93.184.216.35"}
    assert sorted(resolver.calls) == ["example.uz", "www.example.uz"]   # wildcard — hali yo'q


def test_start_refuses_target_out_of_scope(resolver):
    g = gate("example.uz", resolver)
    with pytest.raises(OutOfScope, match=r"www\.example\.uz.*avtomatik kirmaydi"):
        g.start("www.example.uz")
    assert resolver.calls == [] and g.pinned() == {}                # DNS so'ralmagan


def test_start_with_wildcard_target(resolver):
    g = gate("*.example.uz", resolver)
    assert g.start("A.Example.UZ.") == {"a.example.uz": "93.184.216.36"}
    with pytest.raises(OutOfScope):
        gate("*.example.uz", resolver).start("example.uz")


# --- mahkamlash --------------------------------------------------------------

def test_pin_resolves_once_and_survives_dns_change(resolver):
    g = gate("example.uz", resolver)
    g.start("example.uz")
    first = g.pin("example.uz")
    assert first == PinnedHost("example.uz", "93.184.216.34", ("93.184.216.34",))
    resolver.answers["example.uz"] = ["10.0.0.5"]            # skan o'rtasida DNS o'zgardi
    for name in ("example.uz", "EXAMPLE.uz", "example.uz."):
        assert g.pin(name) is first
    assert g.start("example.uz") == {"example.uz": "93.184.216.34"}
    assert g.pinned() == {"example.uz": "93.184.216.34"}
    assert resolver.calls == ["example.uz"]                  # atigi bir marta


def test_wildcard_host_is_pinned_lazily_once(resolver):
    g = gate("example.uz,*.example.uz", resolver)
    g.start("example.uz")
    assert "a.example.uz" not in g.pinned()
    p = g.pin("a.example.uz")
    assert p.ip == "93.184.216.36"                           # ro'yxatdagi birinchisi
    assert p.addresses == ("93.184.216.36", "2606:2800:220:1::1")
    resolver.answers["a.example.uz"] = ["203.0.113.9"]
    assert g.pin("a.example.uz") is p
    assert resolver.calls.count("a.example.uz") == 1


def test_pin_out_of_scope_is_refused_without_dns(resolver):
    g = gate("example.uz", resolver)
    for host in ("www.example.uz", "evil.uz", "a.b.example.uz", "https://example.uz"):
        with pytest.raises(OutOfScope):
            g.pin(host)
    assert resolver.calls == []
    assert g.in_scope("example.uz") and not g.in_scope("evil.uz")


def test_pinned_returns_a_copy(resolver):
    g = gate("example.uz", resolver)
    g.start("example.uz")
    g.pinned()["example.uz"] = "10.0.0.1"
    g.pinned()["evil.uz"] = "10.0.0.2"
    assert g.pinned() == {"example.uz": "93.184.216.34"}


# --- resolve xatolari --------------------------------------------------------

@pytest.mark.parametrize("answer,why", [
    ([], "manzil topilmadi"), (None, "manzil topilmadi"),
    (OSError("Name or service not known"), "OSError: Name or service not known"),
    (TimeoutError("dns timeout"), "TimeoutError"),
    (["not-an-ip"], "yaroqsiz manzil"), ([None], "yaroqsiz manzil"),
])
def test_resolution_failure_stops_scan(answer, why):
    r = FakeResolver({"example.uz": answer})
    if answer is None:
        r = lambda host: None                                 # noqa: E731
    g = gate("example.uz", r)
    with pytest.raises(ResolutionError) as e:
        g.start("example.uz")
    assert "example.uz" in str(e.value) and why in str(e.value)
    assert g.pinned() == {} and isinstance(e.value, ScopeGateError)


def test_unresolvable_exact_scope_host_stops_scan(resolver):
    g = gate("example.uz,gone.example.uz", resolver)
    with pytest.raises(ResolutionError, match=r"gone\.example\.uz"):
        g.start("example.uz")


def test_failed_resolution_is_not_cached_as_pin():
    r = FakeResolver({"example.uz": OSError("vaqtinchalik")})
    g = gate("example.uz", r)
    with pytest.raises(ResolutionError):
        g.pin("example.uz")
    assert g.pinned() == {}


# --- ichki manzillar siyosati -----------------------------------------------

PRIVATE = ["10.0.0.5", "192.168.1.10", "172.16.0.1", "127.0.0.1", "169.254.169.254",
           "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1"]


@pytest.mark.parametrize("ip", PRIVATE)
def test_private_address_blocks_scan(ip):
    r = FakeResolver({"example.uz": [ip]})
    g = gate("example.uz", r)
    with pytest.raises(PrivateAddressBlocked) as e:
        g.start("example.uz")
    msg = str(e.value)
    assert "example.uz" in msg and str(ipaddress.ip_address(ip)) in msg
    assert "--allow-private" in msg and g.pinned() == {}


@pytest.mark.parametrize("ip", PRIVATE)
def test_allow_private_lets_scan_continue(ip):
    g = gate("example.uz", FakeResolver({"example.uz": [ip]}), allow_private=True)
    assert g.start("example.uz") == {"example.uz": str(ipaddress.ip_address(ip))}


def test_every_returned_address_is_checked():
    r = FakeResolver({"example.uz": ["93.184.216.34", "10.0.0.5"]})   # ikkinchisi ichki
    with pytest.raises(PrivateAddressBlocked, match=r"example\.uz -> 10\.0\.0\.5"):
        gate("example.uz", r).start("example.uz")
    g = gate("example.uz", r, allow_private=True)
    assert g.start("example.uz") == {"example.uz": "93.184.216.34"}


def test_ip_literal_is_not_resolved_but_policy_applies(resolver):
    with pytest.raises(PrivateAddressBlocked, match=r"127\.0\.0\.1"):
        gate("127.0.0.1", resolver).start("127.0.0.1")
    with pytest.raises(PrivateAddressBlocked):
        gate("::1", resolver).start("[::1]")
    assert gate("127.0.0.1", resolver, allow_private=True).start("127.0.0.1") == \
        {"127.0.0.1": "127.0.0.1"}
    assert gate("93.184.216.34", resolver).start("93.184.216.34") == \
        {"93.184.216.34": "93.184.216.34"}
    assert resolver.calls == []


def test_private_wildcard_host_blocked_on_first_use(resolver):
    resolver.answers["int.example.uz"] = ["192.168.0.7"]
    g = gate("example.uz,*.example.uz", resolver)
    g.start("example.uz")
    with pytest.raises(PrivateAddressBlocked, match=r"int\.example\.uz -> 192\.168\.0\.7"):
        g.pin("int.example.uz")
    assert "int.example.uz" not in g.pinned()


# --- ichki manzil ta'rifi: passiv bilan bitta manba --------------------------

def test_private_policy_comes_from_core_netguard(monkeypatch):
    assert scope_mod.netguard is netguard
    assert netguard._is_forbidden is netguard.is_forbidden_ip          # alias, nusxa emas
    assert "is_forbidden_ip(ip)" in inspect.getsource(netguard.check_url)
    src = inspect.getsource(scope_mod)
    assert "netguard.is_forbidden_ip(" in src
    assert "is_private" not in src and "is_loopback" not in src         # o'z qoidasi yo'q
    # Yadro ta'rifi o'zgarsa, darvoza ham shunga ergashadi:
    seen = []
    monkeypatch.setattr(netguard, "is_forbidden_ip", lambda ip: seen.append(str(ip)) or True)
    with pytest.raises(PrivateAddressBlocked):
        gate("example.uz", FakeResolver({"example.uz": ["93.184.216.34"]})).start("example.uz")
    assert seen == ["93.184.216.34"]
    monkeypatch.setattr(netguard, "is_forbidden_ip", lambda ip: False)
    assert gate("example.uz", FakeResolver({"example.uz": ["10.0.0.5"]})).start("example.uz")


@pytest.mark.parametrize("ip", PRIVATE + ["93.184.216.34", "2606:2800:220:1::1", "8.8.8.8"])
def test_gate_and_passive_check_url_agree(ip, monkeypatch):
    """Bir xil IP uchun passiv check_url va ScopeGate bir xil qaror qiladi."""
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(None, None, None, "", (ip, 443))])
    try:
        netguard.check_url("https://example.uz/")
        passive_blocked = False
    except netguard.BlockedTarget:
        passive_blocked = True
    try:
        gate("example.uz", FakeResolver({"example.uz": [ip]})).start("example.uz")
        active_blocked = False
    except PrivateAddressBlocked:
        active_blocked = True
    assert active_blocked == passive_blocked == netguard.is_forbidden_ip(ipaddress.ip_address(ip))
