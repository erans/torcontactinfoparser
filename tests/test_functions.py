import argparse
import io
import json
import os
import sys

import pytest

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import torcontactinfo
from torcontactinfo import TorContactInfoParser


# name: (valid value, expected parsed value, invalid value)
FIELD_CASES = {
    "email": ("user[]example.com", "user@example.com", "not-an-email"),
    "url": ("https://example.com", "https://example.com", "abc"),
    "proof": ("uri-rsa", "uri-rsa", "URI-RSA"),
    "ciissversion": ("3", "3", "4"),
    "pgp": ("A" * 40, "A" * 40, "A" * 39),
    "abuse": ("abuse[]example.com", "abuse@example.com", "111"),
    "keybase": ("keybaseuser", "keybaseuser", "bad!"),
    "twitter": ("user_1", "user_1", "a" * 16),
    "mastodon": ("https://mastodon.social/@user", "https://mastodon.social/@user", "x" * 255),
    "matrix": ("@user:matrix.org", "@user:matrix.org", "x" * 255),
    "xmpp": ("user[]example.com", "user@example.com", "nope"),
    "otr3": ("a" * 40, "a" * 40, "A" * 40),
    "hoster": ("example.com", "example.com", "bad_host"),
    "cost": ("12.50USD", "12.50USD", "12.50usd"),
    "uplinkbw": ("500", "500", "abc"),
    "trafficacct": ("500", "500", "500GiB"),
    "memory": ("4096", "4096", "x" * 11),
    "cpu": ("Intel_Xeon-1", "Intel_Xeon-1", "bad$cpu"),
    "virtualization": ("kvm", "kvm", "KVM"),
    "donationurl": ("https://example.com/donate", "https://example.com/donate", "x" * 255),
    "btc": ("a" * 26, "a" * 26, "a" * 25),
    "zec": ("abc123", "abc123", "bad!"),
    "xmr": ("a" * 20, "a" * 20, "a" * 100),
    "offlinemasterkey": ("y", "y", "x"),
    "signingkeylifetime": ("365", "365", "1234567"),
    "sandbox": ("y", "y", "yes"),
    "os": ("Linux", "Linux", "x" * 21),
    "tls": ("openssl", "openssl", "TLS"),
    "aesni": ("y", "y", "x"),
    "autoupdate": ("y", "y", "x"),
    "confmgmt": ("ansible", "ansible", "ans1ble"),
    "dnslocation": ("us,de", "us,de", "US,DE"),
    "dnsqname": ("n", "n", "x"),
    "dnssec": ("y", "y", "x"),
    "dnslocalrootzone": ("y", "y", "x"),
}


def test_field_table_matches_parser_table():
    assert set(FIELD_CASES) == set(TorContactInfoParser._supported_fields_parsers)


def make_contact(name, value):
    if name == "ciissversion":
        return "ciissversion:{}".format(value)
    return "ciissversion:2 {}:{}".format(name, value)


@pytest.mark.parametrize("name", sorted(FIELD_CASES))
def test_field_accepts_valid_value(name):
    valid, expected, _ = FIELD_CASES[name]
    result = TorContactInfoParser().parse(make_contact(name, valid))
    assert result[name] == expected


@pytest.mark.parametrize("name", sorted(FIELD_CASES))
def test_field_rejects_invalid_value(name):
    _, _, invalid = FIELD_CASES[name]
    result = TorContactInfoParser().parse(make_contact(name, invalid))
    assert result[name] is None


def test_parse_string_value_bounds_and_wildcard():
    parser = TorContactInfoParser()
    parse = parser._parse_string_value

    assert parse("abc", 3, 3, "[a-z]+") == "abc"
    assert parse("ab", 3, 5, "[a-z]+") is None
    assert parse("abcdef", 3, 5, "[a-z]+") is None
    assert parse("abc", 3, 5, "[a-z]+", raise_exception=True) == "abc"
    assert parse("anything goes!", 0, 50, "*") == "anything goes!"


@pytest.mark.parametrize("value,min_len,max_len,valid_chars,message", [
    ("ab", 3, 5, "[a-z]+", "too short"),
    ("abcdef", 3, 5, "[a-z]+", "too long"),
    ("ABC", 3, 5, "[a-z]+", "doesn't match valid chars"),
])
def test_parse_string_value_raises(value, min_len, max_len, valid_chars, message):
    with pytest.raises(ValueError, match=message):
        TorContactInfoParser()._parse_string_value(
            value, min_len, max_len, valid_chars, raise_exception=True, field_name="test"
        )


def test_parse_string_value_raise_exception_reports_field_name():
    with pytest.raises(ValueError, match="'url' is too short"):
        TorContactInfoParser().parse("ciissversion:2 url:abc", raise_exception_on_invalid_value=True)


def test_parse_email_value_direct():
    parser = TorContactInfoParser()

    assert parser._parse_email_value("a[]b.com", "email", False, True) == "a@b.com"
    assert parser._parse_email_value("a[]b.com", "email", False, False) == "a[]b.com"
    assert parser._parse_email_value("a@b.com", "email", False, False) == "a[]b.com"
    assert parser._parse_email_value("", "email", False, True) is None
    assert parser._parse_email_value("invalid", "email", False, True) is None


def test_parse_returns_none_without_ciissversion():
    assert TorContactInfoParser().parse("email:a[]b.com url:https://example.com") is None


def test_parse_ignores_unknown_fields_and_tokens():
    result = TorContactInfoParser().parse("ciissversion:2 unknown:value nocolon")
    assert result == {"ciissversion": "2"}


def test_parse_keeps_first_of_duplicate_fields():
    result = TorContactInfoParser().parse(
        "ciissversion:2 url:example.com url:example2.com"
    )
    assert result["url"] == "example.com"


def test_parse_ignores_unparseable_values_when_raising_disabled():
    result = TorContactInfoParser().parse("ciissversion:2 twitter:" + "a" * 16)
    assert result["twitter"] is None


def test_cmd_parse_flat_json(capsys):
    opts = argparse.Namespace(contact=["ciissversion:2", "email:a[]b.com"], pretty=False, json=False)
    torcontactinfo.cmd_parse(opts)
    assert json.loads(capsys.readouterr().out) == {"ciissversion": "2", "email": "a@b.com"}


def test_cmd_parse_reads_stdin(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("ciissversion:2 email:a[]b.com"))
    opts = argparse.Namespace(contact=None, pretty=False, json=False)
    torcontactinfo.cmd_parse(opts)
    assert json.loads(capsys.readouterr().out) == {"ciissversion": "2", "email": "a@b.com"}


def test_cmd_parse_empty_contact_list_reads_stdin(capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("ciissversion:2 url:https://example.com"))
    opts = argparse.Namespace(contact=[], pretty=False, json=False)
    torcontactinfo.cmd_parse(opts)
    assert json.loads(capsys.readouterr().out) == {
        "ciissversion": "2",
        "url": "https://example.com",
    }


def test_cmd_parse_pretty_json(capsys):
    opts = argparse.Namespace(contact=["ciissversion:2", "email:a[]b.com"], pretty=True, json=True)
    torcontactinfo.cmd_parse(opts)
    out = capsys.readouterr().out
    assert '"email": "a@b.com"' in out


def test_cmd_parse_pretty_dict(capsys):
    opts = argparse.Namespace(contact=["ciissversion:2", "email:a[]b.com"], pretty=True, json=False)
    torcontactinfo.cmd_parse(opts)
    out = capsys.readouterr().out
    assert "a@b.com" in out


class FakeResponse:
    def __init__(self, relays):
        self._relays = relays

    def json(self):
        return {"relays": self._relays}


@pytest.fixture
def onionoo(monkeypatch):
    calls = []

    def fake_get(url, *args, **kwargs):
        calls.append(url)
        return FakeResponse([
            {"contact": "ciissversion:2 email:a[]b.com"},
            {"contact": "email:no-version[]example.com"},
            {"contact": ""},
            {},
        ])

    monkeypatch.setattr("requests.get", fake_get)
    return calls


def test_cmd_scan_skips_unusable_contacts(capsys, onionoo):
    opts = argparse.Namespace(json=False, pretty=False)
    torcontactinfo.cmd_scan(opts)
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "a@b.com" in lines[0]
    assert onionoo == ["https://onionoo.torproject.org/details"]


def test_cmd_scan_json_output(capsys, onionoo):
    opts = argparse.Namespace(json=True, pretty=False)
    torcontactinfo.cmd_scan(opts)
    out = capsys.readouterr().out
    assert json.loads(out) == {"ciissversion": "2", "email": "a@b.com"}


def test_cmd_scan_pretty_output(capsys, onionoo):
    opts = argparse.Namespace(json=True, pretty=True)
    torcontactinfo.cmd_scan(opts)
    out = capsys.readouterr().out
    assert '"email": "a@b.com"' in out


def test_main_parse_subcommand(capsys, monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["torcontactinfo.py", "parse", "-np", "-j", "ciissversion:2", "email:a[]b.com"],
    )
    torcontactinfo.main()
    assert json.loads(capsys.readouterr().out) == {"ciissversion": "2", "email": "a@b.com"}


def test_main_scan_subcommand_flags(monkeypatch):
    captured = {}

    def fake_scan(opts):
        captured["opts"] = opts

    monkeypatch.setattr(torcontactinfo, "cmd_scan", fake_scan)
    monkeypatch.setattr(sys, "argv", ["torcontactinfo.py", "scan", "-p", "-j"])
    torcontactinfo.main()
    assert captured["opts"].pretty is True
    assert captured["opts"].json is True


def test_main_defaults_to_scan(monkeypatch):
    captured = {}

    def fake_scan(opts):
        captured["opts"] = opts

    monkeypatch.setattr(torcontactinfo, "cmd_scan", fake_scan)
    monkeypatch.setattr(sys, "argv", ["torcontactinfo.py"])
    torcontactinfo.main()
    assert captured["opts"].pretty is False
    assert captured["opts"].json is False
