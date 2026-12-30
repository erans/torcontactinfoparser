import os
import sys
import pytest
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from torcontactinfo import TorContactInfoParser

def test_torcontact_info_multiple_same_named_fields():
    parser = TorContactInfoParser()

    value = "ciissversion:2 url:example.com url:example2.com"
    result = parser.parse(value)
    assert result["url"] == "example.com"


def test_email_address_validation():
    parser = TorContactInfoParser()

    # Valid email
    value = "ciissversion:2 email:test[]example.com"
    result = parser.parse(value)
    assert result["email"] == "test@example.com"

    # Valid email, check deobfuscation
    result = parser.parse(value, deobfuscate_email=False)
    assert result["email"] == "test[]example.com"

    # Invalid email
    value = "ciissversion:2 email:111"
    result = parser.parse(value)
    assert result["email"] is None

    # Invalid email
    value = "ciissversion:2 email:someone[]somewhere.co.uk"
    result = parser.parse(value)
    assert result["email"] == "someone@somewhere.co.uk"


def test_confmgmt_and_dnslocation():
    parser = TorContactInfoParser()

    result = parser.parse(
        "ciissversion:3 confmgmt:ansible dnslocation:us,de"
    )

    assert result["confmgmt"] == "ansible"
    assert result["dnslocation"] == "us,de"


def test_cmd_scan_skips_contact_without_ciissversion(
    monkeypatch, capsys
):
    import sys
    from types import SimpleNamespace
    from torcontactinfo import cmd_scan

    class FakeResponse:
        def json(self):
            return {
                "relays": [
                    {"contact": "email:test@example.com"},
                    {"contact": "ciissversion:3 confmgmt:puppet"}
                ]
            }

    fake_requests = SimpleNamespace(
        get=lambda url: FakeResponse()
    )

    monkeypatch.setitem(sys.modules, "requests", fake_requests)

    opts = SimpleNamespace(json=False, pretty=False)

    cmd_scan(opts)

    output = capsys.readouterr().out

    assert "puppet" in output
def test_confmgmt_and_dnslocation_multi_char_values():
    parser = TorContactInfoParser()

    result = parser.parse("ciissversion:3 confmgmt:ansible dnslocation:us,de")
    assert result["confmgmt"] == "ansible"
    assert result["dnslocation"] == "us,de"

    # invalid chars still rejected
    result = parser.parse("ciissversion:3 confmgmt:ans1ble dnslocation:US,DE")
    assert result["confmgmt"] is None
    assert result["dnslocation"] is None


def test_cmd_scan_skips_contacts_without_ciissversion(monkeypatch):
    import argparse
    import torcontactinfo

    class FakeResponse:
        def json(self):
            return {"relays": [{"contact": "email:a[]b.com"}, {"contact": ""}, {}]}

    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse())
    opts = argparse.Namespace(json=False, pretty=False)
    torcontactinfo.cmd_scan(opts)
