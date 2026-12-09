"""VirtAudit — the hypervisor layer, without credentials.

VMware ESXi and vCenter answer the vSphere API's RetrieveServiceContent call anonymously with their exact product,
version and build; VirtAudit compares that with the support dates and the fix builds of the bugs ransomware crews
use against hypervisors (OpenSLP / ESXiArgs, the vCenter DCERPC overflow, the "ESX Admins" AD group). It also checks
the ESXi services that should be off (OpenSLP, SSH, CIM) and recognises Proxmox VE (with its version and support
status), Hyper-V, XenServer / XCP-ng and Nutanix Prism."""
from __future__ import annotations

import asyncio
import os
import re
import socket
import struct
from datetime import date

from . import __version__
from . import _core as core
from . import _http as http

SOAP = ('<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soap:Body>'
        '<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this>'
        '</RetrieveServiceContent></soap:Body></soap:Envelope>')

# end of general support per major.minor (VMware / Broadcom lifecycle)
VSPHERE_EOL = {(5, 5): date(2018, 9, 19), (6, 0): date(2020, 3, 12), (6, 5): date(2022, 10, 15), (6, 7): date(2022, 10, 15),
               (7, 0): date(2025, 10, 2), (8, 0): date(2027, 10, 11)}
PROXMOX_EOL = {4: date(2018, 6, 30), 5: date(2020, 7, 31), 6: date(2022, 7, 31), 7: date(2024, 7, 31)}

# first fixed build per ESXi / vCenter major.minor; a branch without a fix (None) is affected in every build
OPENSLP_FIX = {(6, 5): 17167537, (6, 7): 17167734, (7, 0): 17325551}            # CVE-2021-21974 (ESXiArgs), Feb 2021
ESX_ADMINS_FIX = {(7, 0): None, (8, 0): 24022510}                                 # CVE-2024-37085, ESXi 8.0 U3
VCENTER_DCERPC_FIX = {(7, 0): 24322018, (8, 0): 24321653}                         # CVE-2024-38812 / 38813 (7.0 U3t, 8.0 U2e / U3d)

# Older pre-authentication vCenter advisories, each exploited in the wild: {branch: first fixed build}. Only the listed
# branches were affected; a branch outside the table is judged by the end-of-life and DCERPC checks instead.
VCENTER_ADVISORIES = [
    ("virt-vcenter-cve-2021-21972", "CVE-2021-21972", "vROps plugin unauthenticated file upload (VMSA-2021-0002)",
     {(6, 5): 17590285, (6, 7): 17138064, (7, 0): 17327517}, "6.5 U3n / 6.7 U3l / 7.0 U1c"),
    ("virt-vcenter-cve-2021-21985", "CVE-2021-21985", "vSAN Health plugin remote code execution (VMSA-2021-0010)",
     {(6, 5): 17994927, (6, 7): 18010531, (7, 0): 17958471}, "6.5 U3p / 6.7 U3n / 7.0 U2b"),
    ("virt-vcenter-cve-2021-22005", "CVE-2021-22005", "Analytics service arbitrary file upload (VMSA-2021-0020)",
     {(6, 7): 18485166, (7, 0): 18356314}, "6.7 U3o / 7.0 U2c"),
    ("virt-vcenter-log4shell", "CVE-2021-44228", "Log4Shell in vCenter services (VMSA-2021-0028)",
     {(6, 5): 19261680, (6, 7): 19300125, (7, 0): 19234570}, "6.5 U3s / 6.7 U3q / 7.0 U3c"),
]
# VMSA-2025-0004 (CVE-2025-22224 / 22225 / 22226): VM escape from a guest with local admin, exploited in the wild.
ESXI_VMSA_2025_0004 = {(7, 0): 24585291, (8, 0): 24585383}                         # 7.0 U3s, 8.0 U3d (8.0 U2d 24585300)


def tag(xml: str, name: str) -> str:
    m = re.search(r"<%s>([^<]*)</%s>" % (name, name), xml)
    return m.group(1).strip() if m else ""


def vsphere_about(host: str, port: int, timeout: float) -> dict | None:
    try:
        r = http.request(host, port, "/sdk", "POST", {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "urn:vim25/6.0"},
                         SOAP.encode(), tls=True, timeout=timeout)
    except (OSError, ValueError):
        return None
    if r.status != 200 or "<about>" not in r.text:
        return None
    a = r.text.split("<about>", 1)[1].split("</about>", 1)[0]
    return {k: tag(a, k) for k in ("name", "fullName", "version", "build", "apiType", "apiVersion", "productLineId", "osType", "instanceUuid")}


def slp_request(xid: int) -> bytes:
    lang = b"en"
    body = struct.pack(">HH", 0, 0xFFFF) + struct.pack(">H", 7) + b"DEFAULT"
    total = 14 + len(lang) + len(body)
    return bytes([2, 9]) + total.to_bytes(3, "big") + b"\x00\x00" + b"\x00\x00\x00" + struct.pack(">HH", xid, len(lang)) + lang + body


def parse_slp(data: bytes) -> list | None:
    if len(data) < 18 or data[0] != 2 or data[1] != 10:
        return None
    off = 14 + struct.unpack_from(">H", data, 12)[0]
    err, ln = struct.unpack_from(">HH", data, off)
    if err:
        return []
    return [t for t in data[off + 4:off + 4 + ln].decode("latin-1").split(",") if t]


def slp_probe(host: str, timeout: float) -> tuple[str, list] | None:
    """OpenSLP SrvTypeRqst over UDP, then TCP: -> (transport, service types) or None."""
    xid = int.from_bytes(os.urandom(2), "big")
    req = slp_request(xid)
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        u.sendto(req, (host, 427))
        types = parse_slp(u.recvfrom(4096)[0])
        u.close()
        if types is not None:
            return "udp", types
    except OSError:
        pass
    try:
        with socket.create_connection((host, 427), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(req)
            types = parse_slp(s.recv(4096))
            return ("tcp", types) if types is not None else ("tcp", [])
    except OSError:
        return None


def tcp_banner(host: str, port: int, timeout: float) -> str | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(min(timeout, 2))
            try:
                return s.recv(256).decode("latin-1", "replace").strip()
            except socket.timeout:
                return ""
    except OSError:
        return None


def web_title(host: str, port: int, timeout: float, path: str = "/") -> tuple[str, str] | None:
    try:
        r = http.request(host, port, path, tls=True, timeout=timeout)
    except (OSError, ValueError):
        return None
    m = re.search(r"<title>([^<]*)</title>", r.text, re.I)
    return (m.group(1).strip() if m else ""), r.text


def probe(host: str, args) -> list:
    t = args.timeout
    rows = []
    for port in args.https_ports:
        a = vsphere_about(host, port, t)
        if not a:
            continue
        kind = "vcenter" if a["apiType"] == "VirtualCenter" else "esxi"
        product = "VMware vCenter Server" if kind == "vcenter" else (a["name"] or a["fullName"])
        row = {"host": host, "port": port, "kind": kind, "product": product, "version": a["version"],
               "build": a["build"], "api": a["apiVersion"], "detail": a["fullName"]}
        if kind == "esxi" and not args.no_services:
            slp = slp_probe(host, t)
            row["slp"] = "%s (%s)" % (slp[0], ", ".join(slp[1]) or "no types") if slp else ""
            ssh = tcp_banner(host, 22, t)
            row["ssh"] = ssh if ssh is not None else ""
            row["_ssh"] = ssh is not None
            row["cim"] = tcp_banner(host, 5989, t) is not None
        if kind == "vcenter" and not args.no_services:
            row["vami"] = tcp_banner(host, 5480, t) is not None
        rows.append(row)
        break
    if not rows:
        for port in args.https_ports:
            w = web_title(host, port, t)
            if w and re.search(r"XenServer|XCP-ng|Citrix Hypervisor", w[0] + w[1][:4000]):
                m = re.search(r"(XenServer|XCP-ng|Citrix Hypervisor)[^<\d]*(\d+\.\d+(?:\.\d+)?)?", w[1])
                rows.append({"host": host, "port": port, "kind": "xen", "product": m.group(1) if m else "XenServer",
                             "version": (m.group(2) or "") if m else "", "build": "", "detail": w[0]})
                break
    if not args.no_proxmox:
        w = web_title(host, 8006, t)
        if w and "Proxmox" in w[0] + w[1][:2000]:
            m = re.search(r"pvemanagerlib\.js\?ver=([\d.]+-\d+)", w[1])
            rows.append({"host": host, "port": 8006, "kind": "proxmox", "product": "Proxmox VE", "version": m.group(1) if m else "",
                         "build": "", "detail": w[0]})
    w = web_title(host, 9440, t) if not args.no_nutanix else None
    if w and re.search(r"Nutanix|Prism", w[0] + w[1][:4000]):
        rows.append({"host": host, "port": 9440, "kind": "nutanix", "product": "Nutanix Prism", "version": "", "build": "", "detail": w[0]})
    if not args.no_hyperv and tcp_banner(host, 2179, min(t, 3)) is not None:
        rows.append({"host": host, "port": 2179, "kind": "hyper-v", "product": "Hyper-V (VMConnect)", "version": "", "build": "",
                     "detail": "TCP 2179 open: Hyper-V Virtual Machine Management console service"})
    return rows


def mm(version: str):
    m = re.match(r"(\d+)\.(\d+)", version or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def fixed_before(table: dict, branch, build: int):
    """True when ``build`` predates the fix of its branch (or the branch never got one)."""
    if branch not in table:
        return branch is not None and branch < min(table) if table else False
    fix = table[branch]
    return fix is None or build < fix


def affected(table: dict, branch, build: int) -> bool:
    """True only for a listed branch with a build below its fix."""
    return bool(build) and branch in table and build < table[branch]


def findings_for(row: dict, today: date) -> list[core.Finding]:
    out, host, port = [], row["host"], row["port"]
    kind, br = row["kind"], mm(row.get("version", ""))
    build = int(row["build"]) if str(row.get("build", "")).isdigit() else 0
    name = {"esxi": "ESXi", "vcenter": "vCenter Server"}.get(kind, row["product"])
    if kind in ("esxi", "vcenter") and br:
        eol = VSPHERE_EOL.get(br) or (date(2018, 9, 19) if br < (5, 5) else None)
        if eol and eol <= today:
            out.append(core.Finding(host, port, "virt-%s-end-of-life" % kind, "%s %s is out of support (since %s)" % (name, row["version"], eol.isoformat()),
                                    "critical" if br < (7, 0) else "high",
                                    "%s %s build %s: general support for vSphere %d.%d ended on %s, so no further security "
                                    "fixes are published for it. Hypervisors are a prime ransomware target: one compromised "
                                    "host encrypts every virtual machine on it." % (name, row["version"], row["build"], br[0], br[1], eol.isoformat()),
                                    {"version": row["version"], "build": row["build"]},
                                    "Upgrade to a supported vSphere release (8.0 U3 or later) or isolate the management interfaces."))
        if kind == "vcenter" and build and fixed_before(VCENTER_DCERPC_FIX, br, build):
            out.append(core.Finding(host, port, "virt-vcenter-dcerpc", "vCenter %s build %s: DCERPC heap overflow (CVE-2024-38812)" % (row["version"], build),
                                    "critical", "vCenter builds before 7.0 U3t / 8.0 U2e / 8.0 U3d carry CVE-2024-38812 (heap overflow in "
                                    "the DCERPC implementation, remote code execution without credentials, exploited in the wild) "
                                    "and CVE-2024-38813 (privilege escalation to root); the earlier CVE-2023-34048 sits in the same code.",
                                    {"build": build, "fixed_in": "7.0 U3t (24322018), 8.0 U2e (24321653), 8.0 U3d (24322831)"},
                                    "Update vCenter to 8.0 U3d or later (7.0 U3t on 7.0), and allow port 443 only from administrators."))
        if kind == "vcenter" and build:
            for check, cve, what, table, fixed in VCENTER_ADVISORIES:
                if affected(table, br, build):
                    out.append(core.Finding(host, port, check, "vCenter %s build %s: %s, %s" % (row["version"], build, cve, what.split(" (")[0]),
                                            "critical", "vCenter %s build %s predates the fix for %s — %s, reachable over HTTPS "
                                            "without credentials and used in real intrusions. The first fixed builds are %s." % (
                                                row["version"], build, cve, what, fixed),
                                            {"build": build, "cve": cve, "fixed_in": fixed},
                                            "Update vCenter to a current build (8.0 U3 or later) and allow port 443 only from administrators."))
        if kind == "esxi" and affected(ESXI_VMSA_2025_0004, br, build):
            out.append(core.Finding(host, port, "virt-esxi-vm-escape", "ESXi %s build %s: VM escape CVE-2025-22224/22225/22226" % (row["version"], build),
                                    "high", "ESXi builds before 7.0 U3s / 8.0 U3d (8.0 U2d) carry VMSA-2025-0004: a VMCI heap overflow, "
                                    "an arbitrary write and an information leak that together let an administrator inside any guest "
                                    "run code on the hypervisor and reach every other VM. Exploited in the wild since early 2025.",
                                    {"build": build, "fixed_in": "7.0 U3s (24585291), 8.0 U2d (24585300), 8.0 U3d (24585383)"},
                                    "Patch ESXi (8.0 U3d or later); there is no workaround."))
        if kind == "esxi":
            slp = row.get("slp", "")
            if slp:
                old = build and br in OPENSLP_FIX and build < OPENSLP_FIX[br] or (br and br < (6, 5))
                out.append(core.Finding(host, 427, "virt-esxi-openslp", "OpenSLP answers on ESXi %s%s" % (
                    row["version"], " (build older than the CVE-2021-21974 fix)" if old else ""), "critical" if old else "high",
                    "The ESXi service location daemon answers a service-type request over %s. OpenSLP is the entry point of the "
                    "ESXiArgs ransomware campaign (CVE-2021-21974, CVE-2020-3992, CVE-2019-5544: heap overflows, code execution "
                    "as root without credentials)%s; VMware disables it by default since 7.0 U2c and asks to keep it off."
                    % (slp.split(" ")[0], "" if old else " — this build has the 2021 fix, but the service keeps the attack surface open"),
                    {"slp": slp, "build": row["build"]},
                    "Stop and disable slpd: '/etc/init.d/slpd stop; esxcli network firewall ruleset set -r CIMSLP -e 0; "
                    "chkconfig slpd off', and patch the host."))
            if build and fixed_before(ESX_ADMINS_FIX, br, build):
                out.append(core.Finding(host, port, "virt-esxi-esx-admins", "ESXi %s build %s trusts the AD group 'ESX Admins' (CVE-2024-37085)" % (row["version"], build),
                                        "medium", "If this host is joined to Active Directory, any member of a domain group named "
                                        "'ESX Admins' — a group anyone with the right to create groups can create — gets full "
                                        "administrator rights on it. Ransomware operators used this in 2024. Fixed in ESXi 8.0 U3; "
                                        "7.0 never got a fix.", {"build": build},
                                        "Update to ESXi 8.0 U3+, or set Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd to "
                                        "false and change esxAdminsGroup; check that no 'ESX Admins' group exists in AD."))
            if row.get("_ssh"):
                out.append(core.Finding(host, 22, "virt-esxi-ssh", "SSH is enabled on ESXi", "low",
                                        "The ESXi shell is reachable over SSH (%s). It is off by default and should only be on "
                                        "during maintenance: with a stolen root password it gives direct access to every "
                                        "datastore." % (row.get("ssh") or "open port"), {"banner": row.get("ssh", "")},
                                        "Stop the TSM-SSH service and set its policy to 'Start and stop manually'; enable lockdown mode."))
            if row.get("cim"):
                out.append(core.Finding(host, 5989, "virt-esxi-cim", "ESXi CIM server (sfcbd) reachable", "low",
                                        "The CIM / WBEM service listens on 5989. It is a frequent source of ESXi vulnerabilities "
                                        "and is needed only for hardware monitoring tools.", {"port": 5989},
                                        "Disable sfcbd-watchdog if no monitoring tool uses it, or limit the CIMHttpsServer firewall rule."))
    if kind == "proxmox":
        m = re.match(r"(\d+)", row.get("version", ""))
        if m:
            eol = PROXMOX_EOL.get(int(m.group(1))) or (date(2018, 6, 30) if int(m.group(1)) < 4 else None)
            if eol and eol <= today:
                out.append(core.Finding(host, 8006, "virt-proxmox-end-of-life", "Proxmox VE %s is out of support (since %s)" % (row["version"], eol.isoformat()),
                                        "high", "Proxmox VE %s and the Debian release under it no longer get security updates." % row["version"],
                                        {"version": row["version"]}, "Upgrade to a supported Proxmox VE release (pve7to8 / pve8to9)."))
    for k in ("_ssh",):
        row.pop(k, None)
    return out


async def run(args) -> int:
    today = date.fromisoformat(args.date) if args.date else date.today()
    args.https_ports = core.parse_ports(args.ports) if args.ports else [443]
    targets = core.build_targets(args, services=("https", "vmware-auth", "svrloc", "ssl/http"), ports=(443, 902, 427, 8006, 9440, 2179))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("virtaudit", __version__, targets=len(hosts))
    core.info("virtaudit: %d host(s)" % len(hosts), args.quiet)
    found = await core.run_all(hosts, lambda h: asyncio.to_thread(probe, h, args), args.concurrency, args.rate, not args.quiet, "hosts")
    rows = [r for rs in found if rs for r in rs]
    for r in rows:
        report.findings.extend(findings_for(r, today))
    report.results = sorted(rows, key=lambda r: (r["host"], r["port"]))
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("product", "PRODUCT"), ("version", "VERSION"), ("build", "BUILD"), ("slp", "SLP"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("virtaudit", "Find VMware ESXi / vCenter, Proxmox VE, Hyper-V, XenServer and Nutanix hosts and judge "
                         "them without credentials: exact build, end of support, OpenSLP, the vCenter DCERPC overflow, the "
                         "'ESX Admins' bypass, services that should be off.", __version__,
                         epilog="examples:\n  virtaudit 10.0.0.0/24\n  virtaudit --from portprobe.json -o virt.json\n"
                                "  virtaudit esx01.corp.local --no-services")
    g = p.add_argument_group("checks")
    g.add_argument("-p", "--ports", help="HTTPS ports for the vSphere API (default 443)")
    g.add_argument("--no-services", action="store_true", help="skip the ESXi SLP / SSH / CIM and vCenter VAMI checks")
    g.add_argument("--no-proxmox", action="store_true", help="do not look for Proxmox VE on 8006")
    g.add_argument("--no-nutanix", action="store_true", help="do not look for Nutanix Prism on 9440")
    g.add_argument("--no-hyperv", action="store_true", help="do not check the Hyper-V VMConnect port 2179")
    g.add_argument("--date", help="judge end of support as of this date (YYYY-MM-DD), default today")
    p.set_defaults(concurrency=32, timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
