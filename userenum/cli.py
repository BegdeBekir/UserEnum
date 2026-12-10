"""UserEnum — what a domain controller tells about its accounts to someone without credentials: the user list over
SAMR null sessions, RID cycling through LSA, anonymous LDAP, the password / lockout policy, and which candidate names
exist (CLDAP netlogon pings, Kerberos) — including accounts that skip Kerberos pre-authentication.

Read-only. No password is ever tried: name checks are LDAP pings and AS-REQs without pre-authentication data."""
from __future__ import annotations

import functools
import re
import struct

from . import __version__
from . import _core as core
from . import _krb as krb
from . import _ldap as L
from . import _msrpc as rpc
from . import _ntlminfo as ni
from . import _smb as smb

DEFAULT_NAMES = ["administrator", "admin", "guest", "krbtgt", "test", "test1", "user", "user1", "backup", "scanner", "sql", "sqlsvc",
                 "svc_sql", "svc_backup", "svc_scan", "helpdesk", "support", "service", "operator", "printer", "it", "itadmin",
                 "sysadmin", "webadmin", "ftp", "mail", "exchange", "sccm", "vpn", "wifi", "temp", "training", "demo", "audit",
                 "auditor", "monitor", "nagios", "zabbix", "veeam", "jenkins", "git", "ldap", "adm", "root"]


PW_WORDS = re.compile(r"(pass(word|wd|wort)?|pwd|pw\s*[:=]|kennwort|parola|şifre|sifre|contraseña|mot de passe|senha|\bpw\b|"
                      r"credential)", re.I)



def mask_description(text: str) -> str:
    """Masks a description that mentions a password (same rule as ADPosture): every word keeps its first two characters."""
    return re.sub(r"([:=]\s*|\s)(\S{2})\S+", r"\1\2***", text)

class Audit:
    def __init__(self, host: str, args) -> None:
        self.host, self.args = host, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.users: dict = {}           # lower name -> {"name", "sources": set, "rid", "notes": set}
        self.domain = args.domain or ""
        self.netbios = ""
        self.policy: dict = {}
        self.label = "null"             # SMB session the SAMR / LSA reads used: "null" or "guest"

    def find(self, port, check, title, sev, detail, fix, ev=None):
        self.findings.append(core.Finding(self.host, port, check, title, sev, detail, ev or {}, fix))

    def add(self, name: str, source: str, rid=None, note: str = "") -> None:
        name = name.split("\\")[-1]
        u = self.users.setdefault(name.lower(), {"name": name, "sources": set(), "rid": rid, "notes": set()})
        u["sources"].add(source)
        if rid is not None:
            u["rid"] = rid
        if note:
            u["notes"].add(note)

    # -- discovery ---------------------------------------------------------------------------------------------------
    def discover(self) -> None:
        nl = L.cldap_ping(self.host, self.domain, timeout=self.args.timeout)
        if nl and nl.get("domain"):
            self.domain = self.domain if "." in self.domain else nl["domain"]
            self.netbios = nl.get("netbios_domain", "")
            self.rows.append({"host": self.host, "kind": "domain", "name": nl["domain"], "detail": "NetBIOS %s, DC %s, site %s, forest %s" % (
                nl.get("netbios_domain"), nl.get("dc_host"), nl.get("dc_site"), nl.get("forest")), "source": "cldap"})
            return
        try:
            with L.LDAP(self.host, timeout=self.args.timeout) as c:
                root = c.rootdse(["defaultNamingContext", "dnsHostName"])
                dom = L.dn_to_domain(root.get("defaultNamingContext"))
                if dom:
                    self.domain = self.domain if "." in self.domain else dom
                    self.rows.append({"host": self.host, "kind": "domain", "name": dom, "detail": "DC %s (rootDSE)" % root.get("dnsHostName"),
                                      "source": "ldap"})
        except (OSError, L.LDAPError, IndexError, ValueError) as e:
            core.debug("%s: rootDSE: %s" % (self.host, e))
        if not self.netbios and not self.args.no_smb:
            ch = ni.via_smb(self.host, 445, self.args.timeout)
            if ch:
                d = ch.as_dict()
                if d.get("dns_domain") and "." not in self.domain:
                    self.domain = d["dns_domain"]
                self.netbios = d.get("netbios_domain") or self.netbios
                self.rows.append({"host": self.host, "kind": "domain", "name": d.get("dns_domain") or d.get("netbios_domain") or "",
                                  "detail": "NetBIOS %s, host %s (SMB NTLM challenge)" % (d.get("netbios_domain"),
                                                                                       d.get("dns_name") or d.get("netbios_name")),
                                  "source": "ntlm"})

    # -- SMB null session --------------------------------------------------------------------------------------------
    def session(self, guest: bool = False):
        try:
            c = smb.SMB2(self.host, 445, self.args.timeout)
            c.negotiate((0x0202, 0x0210, 0x0300, 0x0302, 0x0311))
            c.login("guest" if guest else "", "", "")
            return c
        except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
            core.debug("%s: %s session: %s" % (self.host, "guest" if guest else "null", e))
            return None

    def samr(self, c) -> None:
        try:
            p = rpc.Pipe(c, "samr", rpc.SAMR_UUID, rpc.SAMR_VER)
        except (rpc.RPCError, smb.SMBError, OSError, ConnectionError) as e:
            self.rows.append({"host": self.host, "kind": "samr", "name": "null session", "detail": "refused (%s)" % e, "source": "samr"})
            return
        try:
            h = rpc.samr_connect(p)
            domains = [d for d in rpc.samr_domains(p, h) if d.lower() != "builtin"]
            for dom in domains[:2]:
                sid = rpc.samr_lookup_domain(p, h, dom)
                dh = rpc.samr_open_domain(p, h, sid)
                users = rpc.samr_users(p, dh, self.args.max_users)
                if not self.args.no_descriptions:
                    self.descriptions(p, dh)
                try:
                    self.policy = rpc.samr_password_policy(p, dh)
                except (rpc.RPCError, smb.SMBError, struct.error, IndexError):
                    self.policy = {}
                rpc.samr_close(p, dh)
                for rid, name in users:
                    self.add(name, "samr", rid)
                self.netbios = self.netbios or dom
                if users:
                    pol = self.policy_text()
                    self.find(445, "userenum-samr-" + self.label, "SAMR lists %d accounts to %s sessions" % (
                        len(users), "anonymous" if self.label == "null" else "guest"), "high",
                              "An SMB %s session on %s enumerates every account of %s over SAMR%s. That is the target list "
                              "for password spraying and AS-REP / Kerberoast attempts, without any account." % (
                                  self.label, self.host, dom, "; the password policy came with it (%s)" % pol if pol else ""),
                              "Enable 'Network access: Do not allow anonymous enumeration of SAM accounts and shares', remove "
                              "Anonymous Logon / Everyone from Pre-Windows 2000 Compatible Access, and restrict null sessions.",
                              {"count": len(users), "domain": dom, "policy": self.policy})
            rpc.samr_close(p, h)
        except (rpc.RPCError, smb.SMBError, OSError, ConnectionError, struct.error, IndexError) as e:
            self.rows.append({"host": self.host, "kind": "samr", "name": "null session", "detail": "refused (%s)" % e, "source": "samr"})
        finally:
            p.close()

    def descriptions(self, p, dh) -> None:
        """Account descriptions over SAMR (SamrQueryDisplayInformation): passwords left in them are readable by the same session."""
        try:
            disp = rpc.samr_display_users(p, dh, self.args.max_users)
        except (rpc.RPCError, smb.SMBError, OSError, ConnectionError, struct.error, IndexError) as e:
            core.debug("%s: display information: %s" % (self.host, e))
            return
        hits = []
        for rid, name, _uac, desc, full in disp:
            if desc:
                secret = bool(PW_WORDS.search(desc))
                shown = desc if not secret or getattr(self.args, "show_secrets", False) else mask_description(desc)
                self.add(name, "samr", rid, "description: " + shown[:80])
                if secret:
                    hits.append("%s: %s" % (name, shown[:120]))
        if hits:
            self.find(445, "userenum-description-password", "%d account description(s) mention a password" % len(hits), "high",
                      "Readable over SAMR from a %s session on %s, without any account: %s." % (self.label, self.host, "; ".join(hits[:20])),
                      "Remove passwords from descriptions, change those passwords, and block anonymous SAMR enumeration.",
                      {"accounts": [h.split(":", 1)[0] for h in hits]})

    def lsa(self, c) -> None:
        try:
            p = rpc.Pipe(c, "lsarpc", rpc.LSA_UUID, rpc.LSA_VER)
        except (rpc.RPCError, smb.SMBError, OSError, ConnectionError) as e:
            self.rows.append({"host": self.host, "kind": "lsa", "name": "null session", "detail": "refused (%s)" % e, "source": "lsa"})
            return
        try:
            h = rpc.lsa_open(p)
            dom, sid = rpc.lsa_account_domain(p, h)
            if not sid:
                return
            found, rid, last_hit = {}, 1000, 1000
            found.update(rpc.lsa_lookup_sids(p, h, ["%s-%d" % (sid, r) for r in range(498, 530)]))
            while rid <= self.args.rid_max and rid - last_hit <= self.args.rid_gap:
                batch = ["%s-%d" % (sid, r) for r in range(rid, min(rid + 100, self.args.rid_max + 1))]
                res = rpc.lsa_lookup_sids(p, h, batch)
                if res:
                    last_hit = max(int(s.rsplit("-", 1)[1]) for s in res)
                found.update(res)
                rid += 100
            users = [(int(s.rsplit("-", 1)[1]), n) for s, (n, use) in found.items() if use in ("user", "computer")]
            for r, n in users:
                self.add(n, "lsa", r)
            if found:
                self.find(445, "userenum-rid-cycling", "Anonymous RID cycling through LSA: %d names" % len(found), "high",
                          "An SMB null session may translate SIDs of %s (%s) into names: walking the RIDs returned %d accounts "
                          "and %d groups. 'Allow anonymous SID/Name translation' is effectively on." % (
                              dom, sid, len(users), len(found) - len(users)),
                          "Disable 'Network access: Allow anonymous SID/Name translation' on the DCs (and keep Anonymous out of "
                          "Pre-Windows 2000 Compatible Access).", {"domain_sid": sid, "names": len(found)})
            rpc.lsa_close(p, h)
        except (rpc.RPCError, smb.SMBError, OSError, ConnectionError, struct.error, IndexError) as e:
            self.rows.append({"host": self.host, "kind": "lsa", "name": "null session", "detail": "refused (%s)" % e, "source": "lsa"})
        finally:
            p.close()

    # -- anonymous LDAP ----------------------------------------------------------------------------------------------
    def ldap(self) -> None:
        if not self.domain:
            return
        try:
            with L.LDAP(self.host, timeout=self.args.timeout) as c:
                c.bind_anonymous()
                ents = c.search(L.domain_dn(self.domain), "(&(objectCategory=person)(objectClass=user))", ["sAMAccountName"],
                                size_limit=self.args.max_users)
        except (OSError, L.LDAPError, IndexError, ValueError) as e:
            core.debug("%s: anonymous LDAP: %s" % (self.host, e))
            return
        names = [e.get("sAMAccountName") for e in ents if e.get("sAMAccountName")]
        for n in names:
            self.add(n, "ldap")
        if names:
            self.find(389, "userenum-ldap-anonymous", "Anonymous LDAP lists %d user accounts" % len(names), "high",
                      "An anonymous LDAP bind on %s can search user objects of %s." % (self.host, self.domain),
                      "Reset dSHeuristics (no anonymous operations) and remove Anonymous Logon from Pre-Windows 2000 "
                      "Compatible Access.", {"count": len(names)})

    # -- name checks -------------------------------------------------------------------------------------------------
    def candidates(self) -> list:
        names = list(DEFAULT_NAMES)
        if self.args.users:
            with open(self.args.users, encoding="utf-8", errors="replace") as f:
                names = [x.strip() for x in f if x.strip() and not x.startswith("#")]
        return list(dict.fromkeys(names))[:self.args.max_names]

    def names(self) -> None:
        if not self.domain:
            self.rows.append({"host": self.host, "kind": "names", "name": "-", "detail": "domain unknown (give -d): name checks skipped",
                              "source": ""})
            return
        cands = self.candidates()
        confirmed = []
        if not self.args.no_cldap:
            for n in cands:
                r = L.cldap_ping(self.host, self.domain, n, timeout=self.args.timeout)
                if r and r.get("opcode") == 23:
                    confirmed.append(n)
                    self.add(n, "cldap")
            if confirmed:
                self.find(389, "userenum-cldap", "CLDAP netlogon pings confirm account names (%d of %d tried)" % (len(confirmed), len(cands)),
                          "info", "LDAP pings over UDP 389 answer differently for existing and unknown accounts. They need no "
                          "credentials and do not produce the Kerberos failure events (4768) that a Kerberos user enumeration "
                          "leaves: an attacker can validate a name list quietly. This is how Active Directory works; the "
                          "names found are in the results.", "Nothing to fix; detect bursts of LDAP pings with distinct User= "
                          "values (network monitoring), and keep the lockout policy and MFA in place against the spraying that follows.",
                          {"confirmed": confirmed})
        krb_names = [n for n in (confirmed if not self.args.no_cldap else cands)]
        krb_names += [u["name"] for u in self.users.values() if u["name"] not in krb_names and not u["name"].endswith("$")]
        if self.args.no_kerberos or not krb_names:
            return
        realm = self.domain.upper()
        roast, seen = [], []
        for n in krb_names[:self.args.max_names]:
            try:
                r = krb.probe(self.host, n, realm, timeout=self.args.timeout)
            except (OSError, ValueError, struct.error):
                continue
            if r.exists:
                seen.append(n)
                self.add(n, "kerberos")
            if r.roastable:
                roast.append(n)
                self.add(n, "kerberos", note="no pre-auth")
        if roast:
            self.find(88, "userenum-asrep", "%d account(s) do not require Kerberos pre-authentication" % len(roast), "high",
                      "The KDC returns an AS-REP for %s without any proof of the password: the reply is encrypted with the "
                      "account's key and can be cracked offline (AS-REP roasting) by anyone on the network." % ", ".join(roast),
                      "Enable Kerberos pre-authentication on these accounts (clear DONT_REQ_PREAUTH) and give them long passwords.",
                      {"accounts": roast})
        if self.args.no_cldap and seen:
            self.find(88, "userenum-kerberos", "Kerberos confirms account names (%d of %d tried)" % (len(seen), len(krb_names)), "info",
                      "AS-REQs without pre-authentication tell existing accounts from unknown ones (Kerberos user "
                      "enumeration); each probe logs event 4768 with a failure code on the DC.",
                      "Inherent to Kerberos; detect bursts of 4768 failures with code 0x6 and keep lockout / MFA in place.",
                      {"confirmed": seen})

    def policy_text(self) -> str:
        p = self.policy
        if not p:
            return ""
        thr = p.get("lockout_threshold")
        return "minimum length %s, %s" % (p.get("min_length"), "no account lockout" if thr == 0 else
                                          "lockout after %s attempts within %s min" % (thr, p.get("lockout_window_min")))

    def run(self) -> None:
        self.discover()
        if not self.args.no_smb:
            c = self.session()
            if c:
                try:
                    self.samr(c)
                    self.lsa(c)
                finally:
                    c.close()
            else:
                self.rows.append({"host": self.host, "kind": "smb", "name": "null session", "detail": "SMB null session refused",
                                  "source": ""})
            if not self.users and not self.args.no_guest:
                g = self.session(guest=True)
                if g:
                    self.label = "guest"
                    try:
                        self.samr(g)
                        self.lsa(g)
                    finally:
                        g.close()
        self.ldap()
        self.names()
        if self.policy:
            self.rows.append({"host": self.host, "kind": "policy", "name": "password policy", "detail": self.policy_text(),
                              "source": "samr", "policy": self.policy})
        for u in sorted(self.users.values(), key=lambda x: (x["rid"] or 1 << 30, x["name"].lower())):
            self.rows.append({"host": self.host, "kind": "user", "name": u["name"], "rid": u["rid"], "source": ", ".join(sorted(u["sources"])),
                              "detail": ", ".join(sorted(u["notes"]))})


def audit(host: str, args):
    a = Audit(host, args)
    a.run()
    return a.rows, a.findings, [u["name"] for u in a.users.values() if not u["name"].endswith("$")]


async def run(args) -> int:
    targets = core.build_targets(args, services=("ldap", "kerberos", "smb"), ports=(389, 88, 445))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("userenum", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, False, "dcs")
    names = set()
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
            names |= set(r[2])
    if args.users_out:
        with open(args.users_out, "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(names, key=str.lower)) + ("\n" if names else ""))
        core.info("userenum: %d account names written to %s" % (len(names), args.users_out), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("kind", "KIND"), ("name", "NAME"), ("rid", "RID"), ("source", "SOURCE"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("userenum", "What a DC reveals about its accounts without credentials: SAMR null sessions, LSA RID "
                         "cycling, anonymous LDAP, password policy, and name checks (CLDAP pings, Kerberos, AS-REP roastable).",
                         __version__, epilog="examples:\n  userenum 10.0.0.10\n  userenum 10.0.0.10 -d corp.local --users names.txt "
                                             "--users-out valid.txt")
    g = p.add_argument_group("options")
    g.add_argument("-d", "--domain", default="", help="DNS domain (found with a CLDAP ping when left out)")
    g.add_argument("--users", help="candidate names to check, one per line (default: a short built-in list)")
    g.add_argument("--users-out", help="write every user account name found to this file (plain list for other tools; no computer accounts)")
    g.add_argument("--max-names", type=int, default=5000, help="most candidate names checked (default %(default)s)")
    g.add_argument("--max-users", type=int, default=50000, help="most accounts read from SAMR / LDAP (default %(default)s)")
    g.add_argument("--rid-max", type=int, default=20000, help="highest RID tried when cycling (default %(default)s)")
    g.add_argument("--rid-gap", type=int, default=1000, help="stop cycling after this many RIDs without a name (default %(default)s)")
    g.add_argument("--no-smb", action="store_true", help="skip the SAMR / LSA null-session checks")
    g.add_argument("--no-guest", action="store_true", help="do not retry SAMR / LSA with the guest account when the null session gets nothing")
    g.add_argument("--no-descriptions", action="store_true", help="do not read account descriptions over SAMR")
    g.add_argument("--show-secrets", action="store_true", help="show descriptions that mention a password unmasked")
    g.add_argument("--no-cldap", action="store_true", help="check names with Kerberos only (logs 4768 events)")
    g.add_argument("--no-kerberos", action="store_true", help="no AS-REQs (no AS-REP roastable check)")
    p.set_defaults(timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
