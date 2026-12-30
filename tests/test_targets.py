"""Target parsing, resolution, exclusion, family filtering, and de-duplication."""

from __future__ import annotations

import ipaddress
import socket
import threading

import pytest

from lupaxa.port_scanner.exceptions import InvalidTargetError, ResolutionError
from lupaxa.port_scanner.targets import DEFAULT_MAX_HOSTS, Host, Target, _lookup, parse_targets, resolve_targets
from tests.conftest import DnsMap


def addrs(include: object, exclude: object = (), **kw: object) -> list[str]:
    hosts, _ = resolve_targets(parse_targets(include), parse_targets(exclude), **kw)  # type: ignore[arg-type]
    return [str(h.address) for h in hosts]


def test_forms() -> None:
    assert addrs("192.0.2.1/30") == ["192.0.2.1", "192.0.2.2"]
    assert addrs("192.0.2.0/31") == ["192.0.2.0", "192.0.2.1"]
    assert addrs("192.0.2.9-192.0.2.10") == ["192.0.2.9", "192.0.2.10"]
    assert addrs("[2001:db8::1], 192.0.2.10, 192.0.2.9") == ["192.0.2.9", "192.0.2.10", "2001:db8::1"]
    assert parse_targets("My-Host.Example")[0].hostname == "my-host.example"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "a,,b",
        "10.1",
        "1234",
        "999.1.1.1",
        "https://example.com",
        "example.com:80",
        "fe80::1%eth0",
        "192.0.2.9-192.0.2.1",
        "192.0.2.1-2001:db8::1",
        "192.0.2.0/33",
        "-bad.example",
        "a" * 64 + ".example",
    ],
)
def test_invalid(raw: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_targets(raw)


@pytest.mark.parametrize("raw", ["https://example.com", "http://example.com/path"])
def test_url_error_is_not_cidr(raw: str) -> None:
    with pytest.raises(InvalidTargetError, match="URL") as caught:
        parse_targets(raw)
    assert "CIDR" not in str(caught.value)


def test_shared_and_missing(dns: DnsMap) -> None:
    dns.update({"a.example": ["192.0.2.1"], "b.example": ["192.0.2.1"]})
    hosts, errors = resolve_targets(parse_targets("a.example,b.example,missing.example"))
    assert hosts[0].targets == ("a.example", "b.example") and len(hosts) == 1
    assert errors[0].target == "missing.example"
    assert resolve_targets(parse_targets("missing.example"))[0] == ()
    with pytest.raises(ResolutionError, match="cannot resolve excluded target missing.example"):
        addrs("192.0.2.1", "missing.example")


def test_limits() -> None:
    with pytest.raises(InvalidTargetError):
        addrs("::/0")
    assert addrs("192.0.2.0/24", "192.0.2.0-192.0.2.200", max_hosts=54)[0] == "192.0.2.201"
    assert len(addrs("192.0.2.0/30,192.0.2.1", max_hosts=2)) == 2
    with pytest.raises(InvalidTargetError):
        addrs("192.0.2.1", "192.0.2.0/24")


def test_normalised_text() -> None:
    assert parse_targets("192.0.2.10")[0].text == "192.0.2.10"
    assert parse_targets("[2001:0db8::1]")[0].text == "2001:db8::1"
    assert parse_targets("192.0.2.1/30")[0].text == "192.0.2.0/30"
    assert parse_targets("192.0.2.10-192.0.2.12")[0].text == "192.0.2.10-192.0.2.12"
    assert parse_targets("My-Host.Example.")[0].text == "my-host.example"
    assert parse_targets("Bücher.Example")[0].text == "xn--bcher-kva.example"


def test_parse_allows_empty_and_deduplicates() -> None:
    assert parse_targets(()) == ()
    assert parse_targets([]) == ()
    parsed = parse_targets("192.0.2.1, 192.0.2.1")
    assert [target.text for target in parsed] == ["192.0.2.1"]
    parsed = parse_targets("[2001:db8::1], 2001:db8::1")
    assert [target.text for target in parsed] == ["2001:db8::1"]
    parsed = parse_targets(["Example.COM", "example.com."])
    assert [target.text for target in parsed] == ["example.com"]
    parsed = parse_targets(["192.0.2.2, 192.0.2.1", "192.0.2.1"])
    assert [target.text for target in parsed] == ["192.0.2.2", "192.0.2.1"]


@pytest.mark.parametrize(
    "spec",
    [None, b"192.0.2.1", bytearray(b"192.0.2.1"), {"192.0.2.1": 1}, [1], [None], [["192.0.2.1"]], True],
    ids=["none", "bytes", "bytearray", "mapping", "int-item", "none-item", "nested", "bool"],
)
def test_malformed_spec(spec: object) -> None:
    with pytest.raises(InvalidTargetError):
        parse_targets(spec)  # type: ignore[arg-type]


def test_family_literals() -> None:
    with pytest.raises(InvalidTargetError):
        parse_targets("2001:db8::1", family=4)
    with pytest.raises(InvalidTargetError):
        parse_targets("192.0.2.1", family=6)
    with pytest.raises(InvalidTargetError):
        parse_targets("192.0.2.0/30", family=6)
    with pytest.raises(InvalidTargetError):
        parse_targets("2001:db8::1-2001:db8::2", family=4)
    parsed = parse_targets("2001:db8::1")
    with pytest.raises(InvalidTargetError):
        resolve_targets(parsed, family=4)
    assert parse_targets("dual.example", family=4)[0].hostname == "dual.example"


def test_family_hostnames(dns: DnsMap) -> None:
    dns["dual.example"] = ["192.0.2.1", "2001:db8::1"]
    hosts, errors = resolve_targets(parse_targets("dual.example"), family=4)
    assert errors == ()
    assert [str(host.address) for host in hosts] == ["192.0.2.1"]
    hosts, errors = resolve_targets(parse_targets("dual.example"), family=6)
    assert [str(host.address) for host in hosts] == ["2001:db8::1"]
    dns["v6only.example"] = ["2001:db8::1"]
    hosts, errors = resolve_targets(parse_targets("v6only.example"), family=4)
    assert hosts == ()
    assert errors[0].target == "v6only.example"


def test_exclusion_other_family() -> None:
    assert addrs("192.0.2.1", "2001:db8::1") == ["192.0.2.1"]
    hosts, _ = resolve_targets(parse_targets("192.0.2.1"), parse_targets("2001:db8::/32"), family=4)
    assert [str(host.address) for host in hosts] == ["192.0.2.1"]


def test_exclusion_hostname_covers_resolved_addresses(dns: DnsMap) -> None:
    dns["skip.example"] = ["192.0.2.2", "2001:db8::1"]
    assert addrs("192.0.2.1-192.0.2.3,2001:db8::1", "skip.example") == ["192.0.2.1", "192.0.2.3"]


@pytest.mark.parametrize("prefix", range(29, 33))
def test_ipv4_cidr_intervals_match_hosts(prefix: int) -> None:
    network = ipaddress.IPv4Network(f"192.0.2.0/{prefix}", strict=False)
    target = parse_targets(str(network))[0]
    addresses = [ipaddress.IPv4Address(value) for value in range(target.first, target.last + 1)]
    assert addresses == list(network.hosts())
    assert target.block_first == int(network.network_address)
    assert target.block_last == int(network.broadcast_address)


@pytest.mark.parametrize("prefix", range(125, 129))
def test_ipv6_cidr_intervals_match_hosts(prefix: int) -> None:
    network = ipaddress.IPv6Network(f"2001:db8::/{prefix}", strict=False)
    target = parse_targets(str(network))[0]
    addresses = [ipaddress.IPv6Address(value) for value in range(target.first, target.last + 1)]
    assert addresses == list(network.hosts())
    assert target.block_first == int(network.network_address)
    assert target.block_last == int(network.broadcast_address)


def test_error_order_and_message(dns: DnsMap) -> None:
    dns["ok.example"] = ["192.0.2.1"]
    hosts, errors = resolve_targets(parse_targets("missing-a.example,ok.example,missing-b.example"))
    assert [str(host.address) for host in hosts] == ["192.0.2.1"]
    assert [error.target for error in errors] == ["missing-a.example", "missing-b.example"]
    assert errors[0].message == "Name or service not known"


def test_lookup_once_per_hostname(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def counting_lookup(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        calls.append(hostname)
        return [ipaddress.ip_address("192.0.2.1")]

    monkeypatch.setattr("lupaxa.port_scanner.targets._lookup", counting_lookup)
    hosts, errors = resolve_targets(parse_targets("same.example,192.0.2.2"), parse_targets("same.example"))
    assert calls == ["same.example"]
    assert [str(host.address) for host in hosts] == ["192.0.2.2"]
    assert errors == ()
    with pytest.raises(InvalidTargetError):
        resolve_targets(parse_targets("192.0.2.1"), parse_targets("192.0.2.1"))


def test_lookup_drops_scoped_and_percent(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: object, type: int = 0) -> list[tuple[object, ...]]:
        assert host == "example.com"
        assert type == socket.SOCK_STREAM
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 0, 0, 4)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    real_lookup = dns.real_lookup
    assert callable(real_lookup)
    result = real_lookup("example.com")
    assert [str(address) for address in result] == ["2001:db8::1", "192.0.2.1"]


def test_lookup_unicode_error_becomes_oserror(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(host: str, port: object, type: int = 0) -> list[tuple[object, ...]]:
        raise UnicodeError("bad name")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    real_lookup = dns.real_lookup
    assert callable(real_lookup)
    with pytest.raises(OSError):
        real_lookup("example.com")


def test_worker_propagates_unexpected_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        raise RuntimeError("lookup exploded")

    monkeypatch.setattr("lupaxa.port_scanner.targets._lookup", boom)
    with pytest.raises(RuntimeError, match="lookup exploded"):
        resolve_targets(parse_targets("a.example"))


def test_worker_propagates_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()

    def boom(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        started.set()
        raise KeyboardInterrupt

    monkeypatch.setattr("lupaxa.port_scanner.targets._lookup", boom)
    with pytest.raises(KeyboardInterrupt):
        resolve_targets(parse_targets("a.example"))
    assert started.wait(1)


def test_empty_lookup_is_target_error(dns: DnsMap) -> None:
    dns["empty.example"] = []
    hosts, errors = resolve_targets(parse_targets("empty.example,192.0.2.1"))
    assert [str(host.address) for host in hosts] == ["192.0.2.1"]
    assert errors[0].target == "empty.example"


def test_targets_listed_in_input_order() -> None:
    hosts, _ = resolve_targets(parse_targets("192.0.2.0/30,192.0.2.1,192.0.2.2"))
    by_address = {str(host.address): host.targets for host in hosts}
    assert by_address["192.0.2.1"] == ("192.0.2.0/30", "192.0.2.1")
    assert by_address["192.0.2.2"] == ("192.0.2.0/30", "192.0.2.2")


def test_default_max_hosts() -> None:
    value = int(ipaddress.IPv4Address("192.0.2.1"))
    assert DEFAULT_MAX_HOSTS == 65536
    assert parse_targets("192.0.2.1")[0] == Target(text="192.0.2.1", family=4, first=value, last=value, block_first=value, block_last=value)
    host = Host(address=ipaddress.IPv4Address("192.0.2.1"), targets=("192.0.2.1",))
    assert host.targets == ("192.0.2.1",)


def test_underscore_hostname() -> None:
    assert parse_targets("my_host.example")[0].hostname == "my_host.example"


def test_lookup_export_is_callable() -> None:
    assert callable(_lookup)


def test_many_point_targets_assign_without_dropping() -> None:
    spec = ",".join(f"192.0.2.{index}" for index in range(1, 21))
    hosts, errors = resolve_targets(parse_targets(spec))
    assert errors == ()
    assert [host.targets for host in hosts] == [(f"192.0.2.{index}",) for index in range(1, 21)]


def test_exclusion_cidr_covers_network_and_broadcast() -> None:
    with pytest.raises(InvalidTargetError):
        addrs("192.0.2.0,192.0.2.1,192.0.2.255", "192.0.2.0/24")


def test_mapped_literal_normalises_to_ipv4() -> None:
    parsed = parse_targets("::ffff:192.0.2.10")
    assert parsed[0].text == "192.0.2.10"
    assert parsed[0].family == 4
    assert addrs("::ffff:192.0.2.10") == ["192.0.2.10"]
    assert addrs("[::ffff:192.0.2.10]") == ["192.0.2.10"]
    assert addrs("::ffff:c000:20a") == ["192.0.2.10"]


def test_mapped_cidr_and_range_wholly_inside_normalise() -> None:
    parsed = parse_targets("::ffff:192.0.2.0/120")
    assert parsed[0].text == "192.0.2.0/24"
    assert parsed[0].family == 4
    assert addrs("::ffff:192.0.2.0/120") == [str(address) for address in ipaddress.IPv4Network("192.0.2.0/24").hosts()]
    parsed_range = parse_targets("::ffff:192.0.2.9-::ffff:192.0.2.10")
    assert parsed_range[0].text == "192.0.2.9-192.0.2.10"
    assert parsed_range[0].family == 4
    assert addrs("::ffff:192.0.2.9-::ffff:192.0.2.10") == ["192.0.2.9", "192.0.2.10"]


def test_mapped_literal_honours_family() -> None:
    assert parse_targets("::ffff:192.0.2.10", family=4)[0].text == "192.0.2.10"
    with pytest.raises(InvalidTargetError, match="Address family mismatch"):
        parse_targets("::ffff:192.0.2.10", family=6)


def test_ipv4_exclusion_covers_mapped_include() -> None:
    with pytest.raises(InvalidTargetError):
        addrs("::ffff:192.0.2.10", "192.0.2.10")
    assert addrs("::ffff:192.0.2.10,192.0.2.11", "192.0.2.10") == ["192.0.2.11"]


def test_mapped_exclusion_covers_ipv4_include() -> None:
    with pytest.raises(InvalidTargetError):
        addrs("192.0.2.10", "::ffff:192.0.2.10")
    remaining = addrs("192.0.2.0,192.0.2.1,192.0.2.10,192.0.2.255", "::ffff:192.0.2.8/125")
    assert remaining == ["192.0.2.0", "192.0.2.1", "192.0.2.255"]


def test_hostname_mapped_address_normalises(dns: DnsMap) -> None:
    dns["mapped.example"] = ["::ffff:192.0.2.10"]
    hosts, errors = resolve_targets(parse_targets("mapped.example"))
    assert errors == ()
    assert [str(host.address) for host in hosts] == ["192.0.2.10"]
    hosts, errors = resolve_targets(parse_targets("mapped.example"), family=4)
    assert [str(host.address) for host in hosts] == ["192.0.2.10"]
    hosts, errors = resolve_targets(parse_targets("mapped.example"), family=6)
    assert hosts == ()
    assert errors[0].target == "mapped.example"


def test_exclusion_overlapping_mapped_block_also_excludes_ipv4() -> None:
    with pytest.raises(InvalidTargetError):
        addrs("192.0.2.10", "::/0")
    remaining = addrs("192.0.2.9,192.0.2.10,192.0.2.11", "::ffff:192.0.2.11-::1:0:0:0")
    assert remaining == ["192.0.2.9", "192.0.2.10"]


def test_wider_include_normalises_mapped_addresses() -> None:
    remaining = addrs("::ffff:255.255.255.254-::1:0:0:1")
    assert remaining == ["255.255.255.254", "255.255.255.255", "::1:0:0:0", "::1:0:0:1"]
    hosts, _ = resolve_targets(parse_targets("::ffff:255.255.255.254-::1:0:0:0"))
    by_address = {str(host.address): host.targets for host in hosts}
    assert by_address["255.255.255.254"] == ("::ffff:255.255.255.254-::1:0:0:0",)
    assert by_address["::1:0:0:0"] == ("::ffff:255.255.255.254-::1:0:0:0",)


def test_lookup_drops_unparseable_sockaddr(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: object, type: int = 0) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-address", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("also-bad", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    real_lookup = dns.real_lookup
    assert callable(real_lookup)
    result = real_lookup("example.com")
    assert [str(address) for address in result] == ["192.0.2.1"]


def test_lookup_normalises_mapped_sockaddr(dns: DnsMap, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: object, type: int = 0) -> list[tuple[object, ...]]:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:192.0.2.1", 0, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    real_lookup = dns.real_lookup
    assert callable(real_lookup)
    result = real_lookup("example.com")
    assert [str(address) for address in result] == ["192.0.2.1"]
