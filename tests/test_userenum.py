import argparse
import struct

from userenum import _krb as krb
from userenum import _ldap as L
from userenum import _msrpc as rpc
from userenum import cli

SID = "S-1-5-21-1-2-3"


# -- NDR / MS-RPC ------------------------------------------------------------------------------------------------

def test_sid_roundtrip():
    w = rpc.W().sid(SID + "-500")
    assert rpc.R(w.bytes()).sid() == SID + "-500"


def test_ustr_roundtrip():
    w = rpc.W().ustr_hdr("LAB").ustr_body("LAB")
    r = rpc.R(w.bytes())
    ln, ptr = r.ustr_hdr()
    assert ln == 6 and ptr and r.ustr_body() == "LAB"


def lookup_response(names, status=rpc.STATUS_SOME_NOT_MAPPED):
    """LsarLookupSids reply: one referenced domain LAB, names = [(use, name)]."""
    w = rpc.W().ptr().u32(1).ptr().u32(1)
    w.u32(1).ustr_hdr("LAB").ptr()
    w.ustr_body("LAB").sid(SID)
    w.u32(len(names)).ptr().u32(len(names))
    for use, name in names:
        w.u16(use).ustr_hdr(name).u32(0)
    for _, name in names:
        w.ustr_body(name)
    w.u32(sum(1 for u, _ in names if u not in (7, 8))).u32(status)
    return w.bytes()


class FakePipe:
    def __init__(self, replies):
        self.replies, self.calls = replies, []

    def call(self, opnum, stub):
        self.calls.append(opnum)
        r = self.replies[opnum]
        return r(stub) if callable(r) else r


def test_lsa_lookup_parse_and_batches():
    sids = [SID + "-%d" % r for r in range(1000, 1150)]

    def reply(stub):
        n = struct.unpack_from("<I", stub, 20)[0]
        return lookup_response([(1, "alice")] + [(8, "")] * (n - 1))
    p = FakePipe({15: reply})
    out = rpc.lsa_lookup_sids(p, b"\x00" * 20, sids)
    assert p.calls == [15, 15]                                   # 150 SIDs -> two requests of at most 100
    assert out == {SID + "-1000": ("LAB\\alice", "user"), SID + "-1100": ("LAB\\alice", "user")}


def test_lsa_none_mapped():
    p = FakePipe({15: struct.pack("<II", 0, 0) + struct.pack("<I", rpc.STATUS_NONE_MAPPED)})
    assert rpc.lsa_lookup_sids(p, b"\x00" * 20, [SID + "-9999"]) == {}


def enum_response(entries, status=0):
    w = rpc.W().u32(7).ptr().u32(len(entries)).ptr().u32(len(entries))
    for rid, name in entries:
        w.u32(rid).ustr_hdr(name)
    for _, name in entries:
        w.ustr_body(name)
    return w.u32(len(entries)).u32(status).bytes()


def test_samr_users_pages():
    pages = [enum_response([(500, "Administrator"), (501, "Guest")], rpc.STATUS_MORE_ENTRIES), enum_response([(1103, "alice")])]
    p = FakePipe({13: lambda stub: pages.pop(0)})
    assert rpc.samr_users(p, b"\x00" * 20) == [(500, "Administrator"), (501, "Guest"), (1103, "alice")]


def test_samr_access_denied():
    p = FakePipe({57: b"\x00" * 20 + struct.pack("<I", rpc.STATUS_ACCESS_DENIED)})
    try:
        rpc.samr_connect(p)
        assert False
    except rpc.RPCError as e:
        assert e.status == rpc.STATUS_ACCESS_DENIED


def test_password_policy():
    def li(v):
        return struct.pack("<q", v)
    pw = rpc.W().ptr().u16(1).u16(7).u16(24).u32(1).raw(li(-42 * 864000000000)).raw(li(-864000000000)).u32(0).bytes()
    lock = rpc.W().ptr().u16(12).raw(b"\x00\x00").raw(li(-30 * 600000000)).raw(li(-30 * 600000000)).u16(5).align(4).u32(0).bytes()
    p = FakePipe({8: lambda stub: pw if stub[-2:] == b"\x01\x00" else lock})
    pol = rpc.samr_password_policy(p, b"\x00" * 20)
    assert pol == {"min_length": 7, "history": 24, "properties": 1, "max_age_days": 42.0, "min_age_days": 1.0,
                   "lockout_duration_min": 30.0, "lockout_window_min": 30.0, "lockout_threshold": 5}


# -- CLDAP -------------------------------------------------------------------------------------------------------

def dns_name(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"


def test_parse_netlogon_with_compression():
    body = struct.pack("<HHI", 23, 0, 0x13FD) + b"\x00" * 16
    forest = dns_name("corp.local")
    off = len(body)
    body += forest + b"\xc0" + bytes([off])                         # domain -> pointer to forest
    body += b"\x03dc1\xc0" + bytes([off])                           # dc1.corp.local
    body += dns_name("CORP") + dns_name("DC1") + dns_name("alice") + dns_name("HQ") + dns_name("HQ")
    nl = L.parse_netlogon(body)
    assert nl["forest"] == "corp.local" and nl["domain"] == "corp.local" and nl["dc_host"] == "dc1.corp.local"
    assert nl["netbios_domain"] == "CORP" and nl["user"] == "alice" and nl["dc_site"] == "HQ" and nl["status"] == "found"
    assert L.parse_netlogon(struct.pack("<H", 25) + b"\x00" * 22)["status"] == "user unknown"


# -- the audit -----------------------------------------------------------------------------------------------------

def args(**kw):
    a = argparse.Namespace(domain="", users=None, users_out=None, max_names=5000, max_users=50000, rid_max=3000, rid_gap=1000,
                           no_smb=False, no_cldap=False, no_kerberos=False, timeout=1, quiet=True, no_guest=True, no_descriptions=True)
    a.__dict__.update(kw)
    return a


def patch(monkeypatch, samr=True, lsa=True, known=("administrator", "alice", "roast"), roast=("roast",)):
    def ping(host, domain="", user="", **kw):
        base = {"opcode": 23, "status": "found", "domain": "corp.local", "netbios_domain": "CORP", "dc_host": "dc1.corp.local",
                "dc_site": "HQ", "forest": "corp.local"}
        if user and user.lower() not in known:
            base.update(opcode=25, status="user unknown")
        return base
    monkeypatch.setattr(cli.L, "cldap_ping", ping)

    class Conn:
        def close(self):
            pass
    monkeypatch.setattr(cli.Audit, "session", lambda self, guest=False: Conn())

    class P:
        def __init__(self, c, name, *a):
            if (name == "samr" and not samr) or (name == "lsarpc" and not lsa):
                raise rpc.RPCError(rpc.STATUS_ACCESS_DENIED, "bind")

        def close(self):
            pass
    monkeypatch.setattr(cli.rpc, "Pipe", P)
    monkeypatch.setattr(cli.rpc, "samr_connect", lambda p: b"h")
    monkeypatch.setattr(cli.rpc, "samr_domains", lambda p, h: ["CORP", "Builtin"])
    monkeypatch.setattr(cli.rpc, "samr_lookup_domain", lambda p, h, n: SID)
    monkeypatch.setattr(cli.rpc, "samr_open_domain", lambda p, h, s: b"d")
    monkeypatch.setattr(cli.rpc, "samr_users", lambda p, d, limit: [(500, "Administrator"), (1103, "alice"), (1104, "WS01$")])
    monkeypatch.setattr(cli.rpc, "samr_password_policy", lambda p, d: {"min_length": 7, "lockout_threshold": 0})
    monkeypatch.setattr(cli.rpc, "samr_close", lambda p, h: None)
    monkeypatch.setattr(cli.rpc, "lsa_open", lambda p: b"h")
    monkeypatch.setattr(cli.rpc, "lsa_account_domain", lambda p, h: ("CORP", SID))

    def lookup(p, h, sids):
        names = {500: ("CORP\\Administrator", "user"), 512: ("CORP\\Domain Admins", "group"), 1103: ("CORP\\alice", "user"),
                 1500: ("CORP\\bob", "user")}
        return {s: names[int(s.rsplit("-", 1)[1])] for s in sids if int(s.rsplit("-", 1)[1]) in names}
    monkeypatch.setattr(cli.rpc, "lsa_lookup_sids", lookup)
    monkeypatch.setattr(cli.rpc, "lsa_close", lambda p, h: None)

    class NoLDAP:
        def __init__(self, *a, **k):
            raise OSError("refused")
    monkeypatch.setattr(cli.L, "LDAP", NoLDAP)

    def probe(host, user, realm, timeout=5):
        if user.lower() in roast:
            return krb.Reply("as-rep")
        return krb.Reply("error", 25 if user.lower() in known else 6)
    monkeypatch.setattr(cli.krb, "probe", probe)


def test_everything_open(monkeypatch, tmp_path):
    patch(monkeypatch)
    lst = tmp_path / "n.txt"
    lst.write_text("\n".join(["administrator", "alice", "roast", "nobody"]))
    rows, findings, names = cli.audit("10.0.0.10", args(users=str(lst)))
    by = {f.check: f for f in findings}
    assert set(by) == {"userenum-samr-null", "userenum-rid-cycling", "userenum-cldap", "userenum-asrep"}
    assert "no account lockout" in by["userenum-samr-null"].detail
    assert by["userenum-asrep"].evidence["accounts"] == ["roast"]
    assert by["userenum-rid-cycling"].evidence["names"] == 4
    users = {r["name"]: r for r in rows if r["kind"] == "user"}
    assert users["alice"]["source"] == "cldap, kerberos, lsa, samr" and users["alice"]["rid"] == 1103
    assert users["bob"]["source"] == "lsa"
    assert users["roast"]["detail"] == "no pre-auth"
    assert "WS01$" in users and "WS01$" not in names
    assert [r for r in rows if r["kind"] == "domain"][0]["name"] == "corp.local"


def test_locked_down_dc(monkeypatch):
    patch(monkeypatch, samr=False, lsa=False, roast=())
    rows, findings, _ = cli.audit("10.0.0.10", args())
    assert {f.check for f in findings} == {"userenum-cldap"}
    assert {r["kind"] for r in rows if "refused" in r.get("detail", "")} == {"samr", "lsa"}


def test_kerberos_only(monkeypatch):
    patch(monkeypatch, samr=False, lsa=False, roast=())
    _, findings, names = cli.audit("10.0.0.10", args(no_cldap=True))
    by = {f.check: f for f in findings}
    assert set(by) == {"userenum-kerberos"} and by["userenum-kerberos"].evidence["confirmed"] == ["administrator"]


def test_user_list_and_out_file(monkeypatch, tmp_path):
    patch(monkeypatch, samr=False, lsa=False, roast=())
    lst = tmp_path / "names.txt"
    lst.write_text("# comment\nalice\nnobody\nalice\n")
    rows, _, names = cli.audit("10.0.0.10", args(users=str(lst), no_kerberos=True))
    assert names == ["alice"]


def test_rid_cycling_stops_after_gap(monkeypatch):
    patch(monkeypatch, samr=False)
    seen = []
    orig = cli.rpc.lsa_lookup_sids
    monkeypatch.setattr(cli.rpc, "lsa_lookup_sids", lambda p, h, sids: seen.append(len(sids)) or orig(p, h, sids))
    rows, _, _ = cli.audit("10.0.0.10", args(rid_gap=500, no_kerberos=True, no_cldap=True))
    # 498-529, then batches of 100 from 1000: hits at 1103 and 1500, stops at 2100 (600 RIDs past the last hit)
    assert len(seen) == 1 + 11
    assert "bob" in {r["name"] for r in rows if r["kind"] == "user"}
    seen.clear()
    rows, _, _ = cli.audit("10.0.0.10", args(rid_gap=300, no_kerberos=True, no_cldap=True))
    assert "bob" not in {r["name"] for r in rows if r["kind"] == "user"} and len(seen) == 1 + 5


def test_description_passwords_are_masked():
    from userenum.cli import mask_description
    m = mask_description("temp password: Helpdesk1")
    assert "Helpdesk1" not in m and m.startswith("temp")
