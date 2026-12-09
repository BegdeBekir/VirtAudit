import argparse
import struct
from datetime import date

from virtaudit import _http as http
from virtaudit import cli

TODAY = date(2026, 12, 9)


def slp_reply(req, types=b"service:VMwareInfrastructure,service:wbem", err=0):
    xid = req[10:12]
    body = struct.pack(">HH", err, len(types)) + types
    total = 16 + len(body)
    return bytes([2, 10]) + total.to_bytes(3, "big") + b"\x00" * 5 + xid + struct.pack(">H", 2) + b"en" + body


def test_slp_request_and_reply():
    req = cli.slp_request(0x1234)
    assert req[:2] == b"\x02\x09" and int.from_bytes(req[2:5], "big") == len(req) and req[10:12] == b"\x12\x34"
    assert req.endswith(b"\x00\x07DEFAULT")
    assert cli.parse_slp(slp_reply(req)) == ["service:VMwareInfrastructure", "service:wbem"]
    assert cli.parse_slp(slp_reply(req, err=3)) == []
    assert cli.parse_slp(b"HTTP/1.1 400 Bad") is None


ABOUT = ("<soapenv:Envelope><soapenv:Body><RetrieveServiceContentResponse><returnval><about><name>VMware ESXi</name>"
         "<fullName>VMware ESXi 6.7.0 build-15160138</fullName><version>6.7.0</version><build>15160138</build>"
         "<apiType>HostAgent</apiType><apiVersion>6.7.3</apiVersion></about></returnval></RetrieveServiceContentResponse>"
         "</soapenv:Body></soapenv:Envelope>")


def test_vsphere_about(monkeypatch):
    seen = {}

    def req(host, port, path, method, headers, body, **kw):
        seen.update(path=path, method=method, body=body)
        return http.Response(200, "", [], ABOUT.encode())
    monkeypatch.setattr(cli.http, "request", req)
    a = cli.vsphere_about("h", 443, 1)
    assert a["build"] == "15160138" and a["apiType"] == "HostAgent" and a["version"] == "6.7.0"
    assert seen["path"] == "/sdk" and seen["method"] == "POST" and b"RetrieveServiceContent" in seen["body"]


def row(kind, version, build, **kw):
    r = {"host": "h", "port": 443, "kind": kind, "product": "x", "version": version, "build": str(build)}
    r.update(kw)
    return r


def checks(r, today=TODAY):
    return {f.check: f for f in cli.findings_for(r, today)}


def test_old_esxi_with_slp_is_critical():
    f = checks(row("esxi", "6.7.0", 15160138, slp="udp (service:wbem)"))
    assert f["virt-esxi-openslp"].severity == "critical" and f["virt-esxi-end-of-life"].severity == "critical"
    assert "virt-esxi-esx-admins" in f


def test_patched_esxi_8():
    assert checks(row("esxi", "8.0.3", 24585383)) == {}                            # 8.0 U3d
    f = checks(row("esxi", "8.0.2", 22380479, slp="tcp (no types)", _ssh=True, ssh="SSH-2.0-OpenSSH_9.3", cim=True))
    assert set(f) == {"virt-esxi-openslp", "virt-esxi-esx-admins", "virt-esxi-ssh", "virt-esxi-cim", "virt-esxi-vm-escape"}
    assert f["virt-esxi-openslp"].severity == "high"


def test_esxi_7_before_and_after_support():
    assert "virt-esxi-end-of-life" not in checks(row("esxi", "7.0.3", 21424296), date(2025, 1, 1))
    assert checks(row("esxi", "7.0.3", 21424296))["virt-esxi-end-of-life"].severity == "high"


def test_vcenter_dcerpc():
    assert "virt-vcenter-dcerpc" in checks(row("vcenter", "8.0.3", 24305161))       # 8.0 U3c
    assert checks(row("vcenter", "8.0.3", 24322831)) == {}                           # 8.0 U3d
    assert set(checks(row("vcenter", "6.7.0", 19299595))) == {"virt-vcenter-end-of-life", "virt-vcenter-dcerpc",
                                                                     "virt-vcenter-log4shell"}


def test_proxmox():
    assert checks(row("proxmox", "7.4-3", "", port=8006))["virt-proxmox-end-of-life"].severity == "high"
    assert checks(row("proxmox", "8.2-4", "", port=8006)) == {}


def test_fixed_before():
    assert cli.fixed_before(cli.ESX_ADMINS_FIX, (7, 0), 99999999) is True
    assert cli.fixed_before(cli.ESX_ADMINS_FIX, (6, 5), 1) is True
    assert cli.fixed_before(cli.ESX_ADMINS_FIX, (9, 0), 1) is False


def test_probe(monkeypatch):
    a = {"name": "VMware VirtualCenter", "fullName": "VMware vCenter Server 8.0.2 build-22617221", "version": "8.0.2",
         "build": "22617221", "apiType": "VirtualCenter", "apiVersion": "8.0.2.0"}
    monkeypatch.setattr(cli, "vsphere_about", lambda h, p, t: a)
    monkeypatch.setattr(cli, "tcp_banner", lambda h, p, t: "" if p in (5480, 2179) else None)
    pages = {8006: ("pve - Proxmox Virtual Environment", '<script src="/pve2/js/pvemanagerlib.js?ver=6.4-13">'), 9440: None}
    monkeypatch.setattr(cli, "web_title", lambda h, p, t, path="/": pages.get(p))
    args = argparse.Namespace(timeout=1, https_ports=[443], no_services=False, no_proxmox=False, no_nutanix=False, no_hyperv=False)
    rows = cli.probe("10.0.0.5", args)
    assert [(r["kind"], r["port"]) for r in rows] == [("vcenter", 443), ("proxmox", 8006), ("hyper-v", 2179)]
    assert rows[0]["product"] == "VMware vCenter Server" and rows[0]["vami"] is True and rows[1]["version"] == "6.4-13"


def test_probe_nothing(monkeypatch):
    monkeypatch.setattr(cli, "vsphere_about", lambda h, p, t: None)
    monkeypatch.setattr(cli, "tcp_banner", lambda h, p, t: None)
    monkeypatch.setattr(cli, "web_title", lambda h, p, t, path="/": ("IIS Windows Server", "<html></html>"))
    args = argparse.Namespace(timeout=1, https_ports=[443], no_services=False, no_proxmox=False, no_nutanix=False, no_hyperv=False)
    assert cli.probe("10.0.0.5", args) == []


def test_vcenter_old_advisories():
    f = checks(row("vcenter", "7.0.1", 17004997))                                    # 7.0 U1a
    assert {"virt-vcenter-cve-2021-21972", "virt-vcenter-cve-2021-21985", "virt-vcenter-cve-2021-22005",
            "virt-vcenter-log4shell"} <= set(f)
    assert f["virt-vcenter-cve-2021-21972"].severity == "critical" and "7.0 U1c" in f["virt-vcenter-cve-2021-21972"].detail
    f = checks(row("vcenter", "6.7.0", 18485185))                                    # 6.7 U3o: only Log4Shell left
    assert "virt-vcenter-log4shell" in f and not any(k.startswith("virt-vcenter-cve-2021") for k in f)
    assert not any("cve-2021" in k or "log4shell" in k for k in checks(row("vcenter", "8.0.1", 21560480)))
    assert "virt-vcenter-cve-2021-22005" not in checks(row("vcenter", "6.5.0", 17417220))   # 6.5 was not affected


def test_esxi_vm_escape():
    assert checks(row("esxi", "7.0.3", 24411414))["virt-esxi-vm-escape"].severity == "high"
    assert "virt-esxi-vm-escape" not in checks(row("esxi", "7.0.3", 24585291))
    assert "virt-esxi-vm-escape" not in checks(row("esxi", "6.7.0", 15160138))      # 6.7 is judged by end-of-life


def test_affected():
    assert cli.affected({(7, 0): 10}, (7, 0), 9) and not cli.affected({(7, 0): 10}, (7, 0), 10)
    assert not cli.affected({(7, 0): 10}, (8, 0), 1) and not cli.affected({(7, 0): 10}, (7, 0), 0)
