"""Keeps the benign samples clean, so nobody's real details end up in the repo."""

import ipaddress
import json
import re
from importlib import resources

import pytest

BENIGN = json.loads(resources.files("trustnolog.data").joinpath("benign.json").read_text("utf-8"))
FIELDS = [k for k in BENIGN if not k.startswith("_")]
IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
EMAIL_DOMAIN = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


@pytest.mark.parametrize("field", FIELDS)
def test_no_duplicates_or_stray_spaces(field):
    values = BENIGN[field]
    assert len(set(values)) == len(values)
    assert all(v and v == v.strip() for v in values)


@pytest.mark.parametrize("field", FIELDS)
def test_email_addresses_use_example_domains(field):
    for value in BENIGN[field]:
        for domain in EMAIL_DOMAIN.findall(value):
            if IP.fullmatch(domain):
                continue  # user@address, covered by the next test
            assert domain.endswith(".example") or domain in ("example.com", "example.org"), value


# User agents are left out because their version numbers look like addresses.
@pytest.mark.parametrize("field", ["username", "cmdline", "dns_query"])
def test_no_public_ip_addresses(field):
    for value in BENIGN[field]:
        for ip in IP.findall(value):
            assert not ipaddress.ip_address(ip).is_global, value
