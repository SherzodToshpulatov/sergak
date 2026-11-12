"""Scope tahlili va in_scope predikati (tarmoqsiz)."""
import pytest

from sergak import target as targets
from sergak_active.scope import Scope, ScopeError, ScopeGateError, normalize_host


def test_exact_host_does_not_include_www_or_subdomains():
    s = Scope.parse("example.uz")
    assert s.in_scope("example.uz")
    assert not s.in_scope("www.example.uz")
    assert not s.in_scope("a.example.uz")
    assert not s.in_scope("xexample.uz") and not s.in_scope("example.uz.evil.uz")
    assert not s.in_scope("uz")


def test_www_must_be_listed_explicitly():
    s = Scope.parse("example.uz, www.example.uz")
    assert s.hosts == {"example.uz", "www.example.uz"} and s.wildcards == frozenset()
    assert s.in_scope("www.example.uz") and not s.in_scope("api.example.uz")


def test_wildcard_is_one_level_and_excludes_apex():
    s = Scope.parse("*.example.uz")
    assert s.hosts == frozenset() and s.wildcards == {"example.uz"}
    assert s.in_scope("a.example.uz") and s.in_scope("www.example.uz")
    assert not s.in_scope("example.uz")                    # apex alohida berilmagan
    assert not s.in_scope("a.b.example.uz")                # faqat bitta daraja
    assert not s.in_scope(".example.uz")
    assert not s.in_scope("a.example.uz.evil.uz") and not s.in_scope("aexample.uz")
    both = Scope.parse("example.uz,*.example.uz")
    assert both.in_scope("example.uz") and both.in_scope("a.example.uz")
    assert not both.in_scope("a.b.example.uz")


@pytest.mark.parametrize("given,host", [
    ("Example.UZ", "example.uz"), ("example.uz.", "example.uz"),
    ("  example.uz  ", "example.uz"), ("bücher.example", "xn--bcher-kva.example"),
    ("127.0.0.1", "127.0.0.1"), ("[::1]", "::1"), ("0:0:0:0:0:0:0:1", "::1"),
])
def test_normalization_matches_core_target_parse(given, host):
    url_form = given.strip()
    if ":" in url_form and not url_form.startswith("["):
        url_form = f"[{url_form}]"                 # URL'da IPv6 qavs ichida yoziladi
    assert normalize_host(given) == host == targets.parse(url_form).host
    assert Scope.parse(given).hosts == {host}
    assert Scope.parse(host).in_scope(given)


def test_in_scope_normalizes_and_never_raises():
    s = Scope.parse("example.uz,*.example.uz,127.0.0.1")
    assert s.in_scope("EXAMPLE.uz.") and s.in_scope("A.Example.UZ")
    assert s.in_scope("127.0.0.1") and not s.in_scope("127.0.0.2")
    for bad in ("", "   ", "https://example.uz", "example.uz:443", "example.uz/x", "a b", None):
        assert s.in_scope(bad) is False


@pytest.mark.parametrize("bad,why", [
    ("", "bo'sh"), ("   ", "bo'sh"), (",", "bo'sh yozuv"), ("example.uz,", "bo'sh yozuv"),
    ("example.uz,,www.example.uz", "bo'sh yozuv"),
    ("https://example.uz", "sxemasiz"), ("example.uz/admin", "yo'l"),
    ("example.uz?x=1", "yo'l"), ("user@example.uz", "login"),
    ("example.uz:8443", "portsiz"), ("[::1]:8080", "portsiz"),
    ("exa mple.uz", "bo'shliq"), ("a..example.uz", "yaroqsiz host"),
    ("a.*.uz", "wildcard"), ("*example.uz", "wildcard"), ("*", "wildcard"),
    ("*.", "wildcard"), ("*.*.example.uz", "wildcard"), ("www.*", "wildcard"),
    ("*.uz", "public suffix"), ("*.co.uz", "public suffix"), ("*.com", "public suffix"),
    ("*.127.0.0.1", "IP manzil"),
])
def test_invalid_scope_is_a_clear_error(bad, why):
    with pytest.raises(ScopeError) as e:
        Scope.parse(bad)
    assert why in str(e.value), str(e.value)
    assert isinstance(e.value, (ScopeGateError, ValueError))


def test_one_bad_entry_rejects_whole_scope():
    with pytest.raises(ScopeError, match="public suffix"):
        Scope.parse("example.uz,*.uz")


def test_non_string_scope_is_rejected():
    with pytest.raises(ScopeError):
        Scope.parse(None)


def test_describe_lists_scope():
    assert Scope.parse("*.example.uz,www.example.uz,example.uz").describe() == \
        "example.uz, www.example.uz, *.example.uz"
