"""Issue #312: ipv6 CONNECT proxy must parse bracketed IPv6 and gate targets."""

import importlib.util
import ipaddress
import os
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "ipv6_proxy.py"


def _load_module():
    # ipv6_proxy computes PORT from sys.argv at import; pin argv so pytest
    # arguments do not blow up int() during load.
    with patch.object(sys, "argv", ["ipv6_proxy.py"]):
        spec = importlib.util.spec_from_file_location("ipv6_proxy_312", MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


class ParseTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module()

    def test_bracketed_ipv6_literal(self):
        self.assertEqual(self.mod.parse_target("[::1]:443"), ("::1", 443))

    def test_plain_hostname(self):
        self.assertEqual(self.mod.parse_target("example.com:443"),
                         ("example.com", 443))

    def test_plain_ipv4(self):
        self.assertEqual(self.mod.parse_target("127.0.0.1:8080"),
                         ("127.0.0.1", 8080))

    def test_malformed_target_rejected(self):
        for bad in ("", "example.com", "example.com:notaport", "[::1]"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.mod.parse_target(bad)


class AllowlistTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module()

    def test_loopback_rejected_by_default(self):
        for host in ("127.0.0.1", "::1", "localhost"):
            with self.subTest(host=host):
                self.assertFalse(self.mod.is_allowed(host))

    def test_alternate_loopback_spellings_rejected_by_default(self):
        # #312 R1: numeric/legacy/trailing-dot spellings still resolve to
        # loopback; the gate must deny them, not fail open.
        for host in ("127.1", "2130706433", "0x7f000001", "127.0.0.1.",
                     "0177.0.0.1"):
            with self.subTest(host=host):
                self.assertFalse(self.mod.is_allowed(host))

    def test_private_link_local_and_metadata_literals_rejected_by_default(self):
        # Audit: the gate used to deny only loopback, leaving the whole
        # private/link-local/metadata SSRF surface reachable.
        for host in (
            "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254",
            "0.0.0.0", "::", "fd00::1", "fe80::1", "fd00:ec2::254",
        ):
            with self.subTest(host=host):
                self.assertFalse(self.mod.is_allowed(host))

    def test_legacy_private_spellings_rejected_by_default(self):
        for host in ("10.1", "0x0a000001", "012.1"):
            with self.subTest(host=host):
                self.assertFalse(self.mod.is_allowed(host))

    def test_metadata_hostnames_rejected_by_default(self):
        for host in ("metadata", "metadata.google.internal"):
            with self.subTest(host=host):
                self.assertFalse(self.mod.is_allowed(host))

    def test_public_host_allowed_by_default(self):
        with patch.object(self.mod, "_resolved_addresses",
                          return_value=["93.184.216.34"]):
            self.assertTrue(self.mod.is_allowed("example.com"))

    def test_hostname_resolving_to_private_address_rejected(self):
        for addresses in (["127.0.0.1"], ["10.0.0.7"],
                          ["93.184.216.34", "169.254.169.254"]):
            with self.subTest(addresses=addresses), \
                    patch.object(self.mod, "_resolved_addresses",
                                 return_value=addresses):
                self.assertFalse(self.mod.is_allowed("rebind.example"))

    def test_unresolvable_hostname_denied(self):
        # Audit: an unresolvable name used to pass the gate; resolution
        # failure must fail closed instead.
        with patch.object(self.mod, "_resolved_addresses", return_value=[]):
            self.assertFalse(self.mod.is_allowed("does-not-resolve.example"))

    def test_allowlist_limits_destinations(self):
        with patch.dict(os.environ, {self.mod.ALLOW_ENV: "example.com"}), \
                patch.object(self.mod, "_resolved_addresses",
                             return_value=["93.184.216.34"]):
            self.assertTrue(self.mod.is_allowed("example.com"))
            self.assertTrue(self.mod.is_allowed("api.example.com"))
            self.assertFalse(self.mod.is_allowed("evil.test"))

    def test_explicit_allowlist_can_permit_loopback(self):
        with patch.dict(os.environ, {self.mod.ALLOW_ENV: "127.0.0.1"}):
            self.assertTrue(self.mod.is_allowed("127.0.0.1"))

    def test_explicit_allowlist_can_permit_private_destinations(self):
        with patch.dict(os.environ,
                        {self.mod.ALLOW_ENV: "192.168.1.10,internal.example"}):
            self.assertTrue(self.mod.is_allowed("192.168.1.10"))
            self.assertFalse(self.mod.is_allowed("example.com"))
        # A hostname entry is scope, not a private-address bypass.
        with patch.dict(os.environ,
                        {self.mod.ALLOW_ENV: "192.168.1.10,internal.example"}), \
                patch.object(self.mod, "_resolved_addresses",
                             return_value=["192.168.1.10"]):
            self.assertFalse(self.mod.is_allowed("api.internal.example"))
        with patch.dict(os.environ,
                        {self.mod.ALLOW_ENV: "192.168.1.10,internal.example"}), \
                patch.object(self.mod, "_resolved_addresses",
                             return_value=["93.184.216.34"]):
            self.assertTrue(self.mod.is_allowed("api.internal.example"))

    def test_allowlisted_cidr_is_an_explicit_private_opt_in(self):
        with patch.dict(os.environ, {self.mod.ALLOW_ENV: "192.168.0.0/16"}):
            self.assertTrue(self.mod.is_allowed("192.168.1.10"))
            self.assertFalse(self.mod.is_allowed("10.0.0.5"))


class ResolutionSafetyTests(unittest.TestCase):
    """Audit regressions: resolve once, fail closed, no allowlist bypass."""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module()

    @staticmethod
    def _infos(address, port=443):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    def test_rebinding_resolves_once_and_dials_validated_address(self):
        # Resolver answers public first, private second: the old gate-then-
        # dial flow validated the first answer and connected to the second.
        responses = [self._infos("93.184.216.34"), self._infos("169.254.169.254")]
        with patch.object(self.mod.socket, "getaddrinfo",
                          side_effect=responses) as resolver:
            targets = self.mod.resolve_target("rebind.example", 443)
        self.assertEqual([target[4][0] for target in targets],
                         ["93.184.216.34"])
        self.assertEqual(resolver.call_count, 1)

    def test_dial_never_resolves_again(self):
        with patch.object(self.mod, "_resolved_addresses",
                          return_value=["93.184.216.34"]):
            targets = self.mod.resolve_target("rebind.example", 443)
        dialed = []

        class FakeSocket:
            def __init__(self, *args):
                pass

            def settimeout(self, *args):
                pass

            def connect(self, addr):
                dialed.append(addr)

            def getpeername(self):
                return dialed[-1]

            def close(self):
                pass

        handler = object.__new__(self.mod.Ipv6ConnectHandler)
        with patch.object(self.mod.socket, "socket", FakeSocket), \
                patch.object(self.mod.socket, "getaddrinfo",
                             side_effect=AssertionError("dial resolved again")):
            sock = handler._dial(targets)
        self.assertIsNotNone(sock)
        self.assertEqual(dialed, [("93.184.216.34", 443)])

    def test_resolution_failure_denied(self):
        with patch.object(self.mod.socket, "getaddrinfo",
                          side_effect=socket.gaierror("no such host")):
            self.assertFalse(self.mod.is_allowed("does-not-resolve.example"))
            self.assertIsNone(
                self.mod.resolve_target("does-not-resolve.example", 443))

    def test_allowlisted_suffix_cannot_reach_private_address(self):
        with patch.dict(os.environ, {self.mod.ALLOW_ENV: "example.com"}), \
                patch.object(self.mod, "_resolved_addresses",
                             return_value=["169.254.169.254"]):
            self.assertFalse(self.mod.is_allowed("attacker.example.com"))
            self.assertIsNone(
                self.mod.resolve_target("attacker.example.com", 443))

    def test_allowlisted_suffix_allowed_when_resolution_is_public(self):
        with patch.dict(os.environ, {self.mod.ALLOW_ENV: "example.com"}), \
                patch.object(self.mod, "_resolved_addresses",
                             return_value=["93.184.216.34"]):
            self.assertTrue(self.mod.is_allowed("api.example.com"))

    def test_malformed_idna_denied(self):
        def malformed(host, port, *args, **kwargs):
            raise UnicodeEncodeError("idna", "xn--", 0, 1, "invalid label")

        with patch.object(self.mod.socket, "getaddrinfo", side_effect=malformed):
            self.assertEqual(self.mod._resolved_addresses("xn--.example"), [])
            self.assertFalse(self.mod.is_allowed("xn--.example"))
            self.assertIsNone(self.mod.resolve_target("xn--.example", 443))


if __name__ == "__main__":
    unittest.main()
