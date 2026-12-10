"""Descriptions over SAMR, the guest-session fallback and domain discovery from the SMB NTLM challenge."""
import struct

from test_userenum import args, patch

from userenum import _msrpc as rpc
from userenum import _ntlm as ntlm
from userenum import cli


def test_descriptions_with_passwords(monkeypatch):
    patch(monkeypatch)
    monkeypatch.setattr(cli.rpc, "samr_display_users", lambda p, d, limit: [
        (1103, "alice", 0x10, "", "Alice"), (1106, "helpdesk", 0x10, "temp password: Helpdesk1", ""),
        (1104, "svc_sql", 0x10, "SQL service account", "")])
    rows, findings, _ = cli.audit("10.0.0.10", args(no_descriptions=False))
    by = {f.check: f for f in findings}
    f = by["userenum-description-password"]
    assert f.severity == "high" and f.evidence["accounts"] == ["helpdesk"] and "Helpdesk1" not in f.detail
    users = {r["name"]: r for r in rows if r["kind"] == "user"}
    assert users["svc_sql"]["detail"] == "description: SQL service account"


def test_guest_fallback(monkeypatch):
    patch(monkeypatch)
    sessions = []

    class Conn:
        def close(self):
            pass

    def session(self, guest=False):
        sessions.append(guest)
        return Conn() if guest else None
    monkeypatch.setattr(cli.Audit, "session", session)
    rows, findings, _ = cli.audit("10.0.0.10", args(no_guest=False))
    assert sessions == [False, True]
    by = {f.check: f for f in findings}
    assert "userenum-samr-guest" in by and "guest sessions" in by["userenum-samr-guest"].title
    assert "userenum-samr-null" not in by


def test_ntlm_discovery_when_no_cldap(monkeypatch):
    patch(monkeypatch, samr=False, lsa=False, roast=())
    monkeypatch.setattr(cli.L, "cldap_ping", lambda *a, **k: None)
    ch = ntlm.Challenge.__new__(ntlm.Challenge)
    monkeypatch.setattr(ch, "as_dict", lambda: {"netbios_name": "FS01", "netbios_domain": "CORP", "dns_name": "fs01.corp.local",
                                                 "dns_domain": "corp.local", "forest": "corp.local", "os_version": ""}, raising=False)
    monkeypatch.setattr(cli.ni, "via_smb", lambda host, port, timeout: ch)
    rows, _, _ = cli.audit("10.0.0.20", args(no_kerberos=True, no_cldap=True))
    dom = [r for r in rows if r["kind"] == "domain"]
    assert dom and dom[0]["source"] == "ntlm" and dom[0]["name"] == "corp.local" and "fs01.corp.local" in dom[0]["detail"]


def test_display_information_parsing():
    def ustr(s):
        return struct.pack("<HHI", len(s) * 2, len(s) * 2, 0x20004 if s else 0)

    def body(s):
        d = s.encode("utf-16-le")
        out = struct.pack("<III", len(s), 0, len(s)) + d
        return out + bytes(-len(out) % 4)
    ents = [(1, 1106, 0x10, "helpdesk", "temp password: x", ""), (2, 1107, 0x10, "bob", "", "Bob B")]
    stub = struct.pack("<II", 100, 100) + struct.pack("<H", 1) + b"\x00\x00" + struct.pack("<II", len(ents), 0x20000)
    stub += struct.pack("<I", len(ents))
    for idx, rid, uac, a, c, f in ents:
        stub += struct.pack("<III", idx, rid, uac) + ustr(a) + ustr(c) + ustr(f)
    for idx, rid, uac, a, c, f in ents:
        for x in (a, c, f):
            if x:
                stub += body(x)
    stub += struct.pack("<I", 0)

    class P:
        def call(self, op, data):
            assert op == 40
            return stub
    assert rpc.samr_display_users(P(), b"\x00" * 20) == [(1106, "helpdesk", 0x10, "temp password: x", ""), (1107, "bob", 0x10, "", "Bob B")]
