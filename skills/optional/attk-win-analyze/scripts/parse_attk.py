#!/usr/bin/env python3
"""
ATTK Windows Log Parser - Extract suspicious items for LLM analysis.

Usage: python parse_attk.py <zip_path> [--output <output_path>]

Parses assessreport.xml, detectreport.xml, scanreport.xml from ATTK zip,
filters suspicious items, and outputs a condensed analysis-ready text.
"""

import zipfile
import xml.etree.ElementTree as ET
import json
import sys
import os
import argparse
import time
import subprocess
import shutil
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path

try:
    import urllib.request
    import urllib.error
    HAS_URLLIB = True
except ImportError:
    HAS_URLLIB = False


# ============================================================
# Whitelist / Known-Good Patterns
# ============================================================

KNOWN_SIGNERS = {
    "Microsoft Windows",
    "Microsoft Corporation",
    "Microsoft Windows Hardware Compatibility Publisher",
    "Microsoft Windows Software Compatibility Publisher",
}

# Legitimate software signers - not suspicious by default
COMMON_SIGNERS = {
    "VMware, Inc.",
    "Realtek Semiconductor Corp.",
    "Intel(R) Embedded Subsystems and IP Blocks Group",
    "Intel Corporation",
    "Google LLC",
    "Mozilla Corporation",
}

# Known system processes that are expected to run as SYSTEM
SYSTEM_PROCESSES = {
    "svchost.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "smss.exe", "System",
    "spoolsv.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe",
    "taskhostw.exe", "RuntimeBroker.exe", "SearchIndexer.exe",
    "WmiPrvSE.exe", "dllhost.exe", "conhost.exe", "msdtc.exe",
    "LogonUI.exe", "ctfmon.exe", "SecurityHealthService.exe",
    "MsMpEng.exe", "NisSrv.exe", "audiodg.exe", "dasHost.exe",
}

# Suspicious path patterns
SUSPICIOUS_PATHS = [
    "\\Temp\\", "\\tmp\\", "\\AppData\\Local\\Temp\\",
    "\\Recycle", "$Recycle", "\\ProgramData\\",
    "\\Users\\Public\\", "\\Downloads\\",
    "\\AppData\\Roaming\\", "\\AppData\\Local\\",
]

# High-risk file extensions
SUSPICIOUS_EXTENSIONS = {
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".bat", ".cmd", ".scr", ".pif", ".hta", ".cpl",
}

# Suspicious autorun locations (high-value for attackers)
HIGH_VALUE_AUTORUN_LOCATIONS = [
    "CurrentVersion\\Run",
    "CurrentVersion\\RunOnce",
    "CurrentVersion\\RunServices",
    "Winlogon\\Shell",
    "Winlogon\\Userinit",
    "Active Setup\\Installed Components",
    # "Explorer\\Shell Folders" - excluded: too noisy, mostly legitimate paths
    # "Explorer\\User Shell Folders" - excluded: same reason
    "Image File Execution Options",
    "Command Processor\\AutoRun",
    "ScheduledTasks",
    "CurrentVersion\\Explorer\\SharedTaskScheduler",
    "Browser Helper Objects",
    "ShellServiceObjectDelayLoad",
    "Winsock2\\",
    "AppInit_DLLs",
    "Print\\Monitors",
    "SecurityProviders",
    "LSA\\Authentication Packages",
    "LSA\\Notification Packages",
    "LSA\\Security Packages",
    "NetworkProvider\\Order",
    "BootVerificationProgram",
    "Session Manager\\BootExecute",
]

# Security-related policies
SECURITY_POLICIES = [
    "DisableWindowsUpdateAccess",
    "DisableAntiSpyware",
    "DisableAntiVirus",
    "DisableFirewall",
    "DisableRealtimeMonitoring",
    "DisableRegistryTools",
    "DisableTaskMgr",
    "DisableCMD",
    "NoAutoUpdate",
    "EnableLUA",  # UAC
    "ConsentPromptBehaviorAdmin",
    "LocalAccountTokenFilterPolicy",
    "RestrictRemoteClients",
    "WDigest",  # Plaintext password storage
]


class ATTKParser:
    def __init__(self, zip_path):
        self.zip_path = zip_path
        self.z = zipfile.ZipFile(zip_path)
        self.file_index = {}  # FileId -> file info dict
        self.pid_to_process = {}  # PID -> process info
        self.results = {
            "system_info": {},
            "suspicious_processes": [],
            "suspicious_files": [],
            "suspicious_autoruns": [],
            "suspicious_registries": [],
            "network_connections": [],
            "security_policy_issues": [],
            "detections": [],
            "scan_findings": [],
            "wmi_persistence": [],
            "network_shares": [],
            "all_hashes": [],
            "sha1_to_path": {},
            "statistics": {},
        }

    def parse_all(self):
        """Main entry: parse all relevant XMLs and extract suspicious items."""
        # Parse assessreport.xml (main)
        assess_xml = self._read_xml("irobot/Log/assessreport.xml")
        if assess_xml is None:
            print("[ERROR] assessreport.xml not found in zip!", file=sys.stderr)
            return self.results

        root = ET.fromstring(assess_xml)

        # Build indexes first
        self._build_file_index(root)
        self._build_process_index(root)

        # Extract system info
        self._parse_system_info(root)

        # Analyze each section
        self._analyze_processes(root)
        self._analyze_files(root)
        self._analyze_autoruns(root)
        self._analyze_registries(root)
        self._analyze_ports(root)
        self._analyze_policies(root)
        self._analyze_wmi(root)
        self._analyze_network_shares(root)

        # Parse detection/scan reports
        self._parse_detect_report()
        self._parse_scan_report()

        # Cross-reference detections with file index
        self._cross_reference()

        # Compute statistics
        self._compute_stats(root)

        return self.results

    # ============================================================
    # XML Reading
    # ============================================================

    def _read_xml(self, inner_path):
        """Read XML content from zip, try common path variations."""
        for path in [inner_path, inner_path.replace("/", "\\")]:
            try:
                return self.z.read(path).decode("utf-8", errors="replace")
            except KeyError:
                continue
        return None

    # ============================================================
    # Index Building
    # ============================================================

    def _build_file_index(self, root):
        """Build FileId -> file info lookup."""
        files_node = root.find("Files")
        if files_node is None:
            return
        seen_hashes = set()
        for idx, f in enumerate(files_node):
            fid = str(idx)  # FileId is positional
            info = {
                "path": (f.findtext("Path") or "").strip(),
                "size": (f.findtext("Size") or "").strip(),
                "signer": (f.findtext("Signer") or "").strip(),
                "sha1": (f.findtext("SHA1") or "").strip(),
                "md5": (f.findtext("MD5") or "").strip(),
                "rootkit_info": (f.findtext("RootkitInfo") or "").strip(),
                "product_name": (f.findtext("ProductName") or "").strip(),
                "company": (f.findtext("CompanyName") or "").strip(),
                "file_desc": (f.findtext("FileDescription") or "").strip(),
                "create_time": (f.findtext("CreateTime") or "").strip(),
                "last_write": (f.findtext("LastWriteTime") or "").strip(),
                "census_score": (f.findtext("CensusScore") or "").strip(),
            }
            self.file_index[fid] = info
            sha1 = info.get("sha1", "").upper()
            if sha1 and sha1 != "N/A" and sha1 not in seen_hashes:
                seen_hashes.add(sha1)
                self.results["all_hashes"].append(sha1)
            if sha1 and sha1 != "N/A" and sha1 not in self.results["sha1_to_path"]:
                self.results["sha1_to_path"][sha1] = info.get("path", "")

    def _build_process_index(self, root):
        """Build PID -> process info lookup."""
        procs = root.find("Processes")
        if procs is None:
            return
        for proc in procs:
            pid = (proc.findtext("PID") or "").strip()
            self.pid_to_process[pid] = {
                "pid": pid,
                "ppid": (proc.findtext("ParentPID") or "").strip(),
                "cmdline": (proc.findtext("CommandLine") or "").strip(),
                "username": (proc.findtext("UserName") or "").strip(),
                "file_id": (proc.findtext("FileId") or "").strip(),
            }

    # ============================================================
    # System Information
    # ============================================================

    def _parse_system_info(self, root):
        si = root.find("SystemInformation")
        if si is None:
            return
        self.results["system_info"] = {
            "computer_name": (si.findtext("ComputerName") or "").strip(),
            "os": self._get_os_string(si),
            "username": (si.findtext(".//UserName") or "").strip(),
            "user_sid": (si.findtext(".//UserSID") or "").strip(),
            "user_groups": [g.text for g in si.findall(".//Group") if g.text],
            "drives": [(d.text, d.get("Type", "")) for d in si.findall(".//Drive")],
        }

    def _get_os_string(self, si):
        os_node = si.find("OperatingSystem")
        if os_node is None:
            return "Unknown"
        major = os_node.findtext("Major") or ""
        minor = os_node.findtext("Minor") or ""
        build = os_node.findtext("Build") or ""
        return f"Windows {major}.{minor} Build {build}"

    # ============================================================
    # Process Analysis
    # ============================================================

    def _analyze_processes(self, root):
        procs = root.find("Processes")
        if procs is None:
            return

        for proc in procs:
            pid = (proc.findtext("PID") or "").strip()
            ppid = (proc.findtext("ParentPID") or "").strip()
            cmdline = (proc.findtext("CommandLine") or "").strip()
            username = (proc.findtext("UserName") or "").strip()
            file_id = (proc.findtext("FileId") or "").strip()

            exe_name = os.path.basename(cmdline.strip('"').split(" ")[0]) if cmdline else ""
            reasons = []

            # Check: SYSTEM process from unusual path
            if "SYSTEM" in username:
                if exe_name and exe_name not in SYSTEM_PROCESSES:
                    file_info = self.file_index.get(file_id, {})
                    path = file_info.get("path", cmdline)
                    if not self._is_system_path(path):
                        reasons.append("SYSTEM privilege from non-system path")

            # Check: process from suspicious paths
            for sp in SUSPICIOUS_PATHS:
                if sp.lower() in cmdline.lower():
                    reasons.append(f"Running from suspicious path ({sp.strip(chr(92))})")
                    break

            # Check: suspicious parent-child relationships
            parent = self.pid_to_process.get(ppid, {})
            parent_cmd = parent.get("cmdline", "")
            parent_exe = os.path.basename(parent_cmd.strip('"').split(" ")[0]) if parent_cmd else ""

            # Office spawning cmd/powershell
            office_apps = {"WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE"}
            shell_apps = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
            if parent_exe.upper() in office_apps and exe_name.lower() in shell_apps:
                reasons.append(f"Shell spawned by Office app ({parent_exe} -> {exe_name})")

            # Check: encoded/obfuscated command lines
            if any(x in cmdline.lower() for x in [
                "-encodedcommand", "-enc ", "frombase64", "iex(",
                "invoke-expression", "downloadstring", "downloadfile",
                "hidden", "-w hidden", "-windowstyle hidden",
                "bypass", "-ep bypass", "-executionpolicy bypass",
                "reflection.assembly", "net.webclient",
            ]):
                reasons.append("Suspicious command-line pattern (possible obfuscation/download)")

            # Check: rundll32 with unusual args
            if "rundll32" in exe_name.lower():
                if any(x in cmdline.lower() for x in ["javascript:", "http:", "https:", "shell32"]):
                    reasons.append("Rundll32 with suspicious arguments")

            # Check: regsvr32 proxy execution
            if "regsvr32" in exe_name.lower() and ("/s" in cmdline.lower() or "/i:" in cmdline.lower()):
                reasons.append("Regsvr32 possible proxy execution")

            # Check: mshta execution
            if "mshta" in exe_name.lower():
                reasons.append("MSHTA execution (possible script proxy)")

            # Check: certutil abuse
            if "certutil" in exe_name.lower() and any(x in cmdline.lower() for x in [
                "-urlcache", "-decode", "-encode", "http"
            ]):
                reasons.append("Certutil possible abuse (download/decode)")

            # Check: bitsadmin abuse
            if "bitsadmin" in exe_name.lower() and "transfer" in cmdline.lower():
                reasons.append("Bitsadmin possible download abuse")

            if reasons:
                file_info = self.file_index.get(file_id, {})
                self.results["suspicious_processes"].append({
                    "pid": pid,
                    "ppid": ppid,
                    "parent_cmd": parent_cmd[:200],
                    "cmdline": cmdline[:500],
                    "username": username,
                    "file_path": file_info.get("path", ""),
                    "signer": file_info.get("signer", ""),
                    "sha1": file_info.get("sha1", ""),
                    "reasons": reasons,
                })

    # ============================================================
    # File Analysis
    # ============================================================

    def _analyze_files(self, root):
        files_node = root.find("Files")
        if files_node is None:
            return

        for idx, f in enumerate(files_node):
            path = (f.findtext("Path") or "").strip()
            signer = (f.findtext("Signer") or "").strip()
            rootkit = (f.findtext("RootkitInfo") or "").strip()
            sha1 = (f.findtext("SHA1") or "").strip()
            md5 = (f.findtext("MD5") or "").strip()
            size = (f.findtext("Size") or "").strip()
            census = (f.findtext("CensusScore") or "0").strip()

            reasons = []

            # Rootkit detection
            if rootkit and rootkit.lower() != "normal":
                reasons.append(f"RootkitInfo: {rootkit}")

            # Unsigned executable in system/program paths
            ext = os.path.splitext(path)[1].lower()
            if not signer and ext in (".exe", ".dll", ".sys", ".drv"):
                if self._is_system_path(path):
                    reasons.append("Unsigned PE in system path")

            # Suspicious extension in suspicious location
            if ext in SUSPICIOUS_EXTENSIONS:
                for sp in SUSPICIOUS_PATHS:
                    if sp.lower() in path.lower():
                        reasons.append(f"Script file in suspicious path")
                        break

            # Double extension (e.g., document.pdf.exe)
            # Exclude legitimate naming patterns like Namespace.Component.Service.exe
            basename = os.path.basename(path)
            parts = basename.split(".")
            if len(parts) >= 3:
                if parts[-1].lower() in ("exe", "scr", "pif", "bat", "cmd"):
                    # Check if middle parts look like a real file extension being hidden
                    deceptive_exts = {
                        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
                        "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4",
                        "avi", "zip", "rar", "txt", "rtf", "csv",
                    }
                    has_deceptive = any(p.lower() in deceptive_exts for p in parts[1:-1])
                    if has_deceptive:
                        reasons.append(f"Double extension (deceptive): {basename}")
                    # Skip: PascalCase.Component.exe patterns are normal Windows naming

            # Hidden/system files that are executables
            attrs = (f.findtext("Attributes") or "").strip()
            if "H" in attrs and ext in (".exe", ".dll", ".bat", ".cmd", ".ps1"):
                reasons.append("Hidden executable")

            # High census score (if available and meaningful)
            try:
                if int(census) > 50:
                    reasons.append(f"High CensusScore: {census}")
            except (ValueError, TypeError):
                pass

            # Suspicious file names - exact filename match to avoid false positives
            fname_lower = basename.lower()
            # Exact full filename matches
            EXACT_TOOL_NAMES = {
                "mimikatz.exe", "mimikatz.dll", "mimilib.dll",
                "lazagne.exe", "procdump.exe", "procdump64.exe",
                "psexec.exe", "psexec64.exe", "paexec.exe",
                "nc.exe", "nc64.exe", "ncat.exe", "netcat.exe",
                "cobaltstrike.jar", "beacon.exe", "beacon.dll",
                "payload.exe", "payload.dll", "payload.bin",
                "webshell.asp", "webshell.aspx", "webshell.php", "webshell.jsp",
                "shell.php", "cmd.php", "eval.php",
                "frpc.exe", "frps.exe", "frpc.ini",
                "nps.exe", "npc.exe",
                "ew.exe", "lcx.exe", "htran.exe", "tunna.exe",
                "fscan.exe", "fscan64.exe",
                "cs.exe", "cobalt.exe",
                "sharphound.exe", "bloodhound.exe",
                "rubeus.exe", "seatbelt.exe",
                "winpeas.exe", "linpeas.sh",
                "chisel.exe", "chisel64.exe",
                "godzilla.jar", "behinder.jar",
                "potato.exe", "sweetpotato.exe", "juicypotato.exe",
                "certify.exe", "whisker.exe",
            }
            # Substring matches - only for distinctive enough patterns
            SUBSTR_TOOL_NAMES = [
                "mimikatz", "cobaltstrike", "meterpreter",
                "powersploit", "empire.exe", "havoc.",
            ]
            if fname_lower in EXACT_TOOL_NAMES:
                reasons.append(f"Known attack tool: {fname_lower}")
            else:
                for pattern in SUBSTR_TOOL_NAMES:
                    if pattern in fname_lower:
                        reasons.append(f"Known attack tool pattern: {pattern}")
                        break

            if reasons:
                self.results["suspicious_files"].append({
                    "path": path,
                    "size": size,
                    "signer": signer,
                    "sha1": sha1,
                    "md5": md5,
                    "rootkit_info": rootkit,
                    "create_time": (f.findtext("CreateTime") or "").strip(),
                    "last_write": (f.findtext("LastWriteTime") or "").strip(),
                    "reasons": reasons,
                })

    # ============================================================
    # Autorun Analysis
    # ============================================================

    def _analyze_autoruns(self, root):
        autoruns = root.find("Autoruns")
        if autoruns is None:
            return

        for ar in autoruns:
            location = (ar.findtext("Location") or "").strip()
            launch = (ar.findtext("LaunchString") or "").strip()
            group_id = (ar.findtext("GroupId") or "").strip()
            file_id = (ar.findtext("FileId") or "").strip()
            item_name = (ar.findtext("ItemName") or "").strip()

            if not launch:
                continue

            reasons = []
            file_info = self.file_index.get(file_id, {})
            signer = file_info.get("signer", "")

            # Skip Start Menu entries entirely - these are just shortcuts,
            # the actual files are already analyzed in the Files section.
            # Start Menu shortcuts rarely provide additional security value.
            if group_id == "Start Menu":
                continue

            # High-value autorun location + not Microsoft signed
            if signer not in KNOWN_SIGNERS:
                for hvl in HIGH_VALUE_AUTORUN_LOCATIONS:
                    if hvl.lower() in location.lower():
                        # Further filter: skip known common software
                        if signer not in COMMON_SIGNERS:
                            reasons.append(f"Non-MS autorun in {hvl}")
                        break

            # Autorun pointing to suspicious path - only for high-value locations
            # (Run/RunOnce, Services, Scheduled Tasks, IFEO, etc.)
            # Skip Shell Folders / Winsock / Browser Extensions as these are mostly noise
            high_value_groups = {"Logon", "Services", "Scheduled Tasks", "BITS Jobs"}
            if group_id in high_value_groups:
                is_run_key = any(x in location.lower() for x in [
                    "currentversion\\run", "winlogon", "active setup",
                    "image file execution", "appinit", "scheduledtasks",
                    "session manager", "lsa\\",
                ])
                if is_run_key:
                    for sp in SUSPICIOUS_PATHS:
                        if sp.lower() in launch.lower():
                            reasons.append(f"Autorun target in suspicious path")
                            break

            # Autorun with script execution
            # But skip Windows-native file type associations (Image Hijacks)
            # and standard scheduled tasks that use rundll32 with MS-signed DLLs
            launch_lower = launch.lower()
            is_script_proxy = any(x in launch_lower for x in [
                "powershell", "cmd /c", "cmd.exe /c", "wscript", "cscript",
                "mshta", "rundll32", "regsvr32",
            ])
            if is_script_proxy:
                # Filter out noise: MS-signed rundll32 in Image Hijacks / Scheduled Tasks
                is_ms_signed_proxy = (
                    signer in KNOWN_SIGNERS
                    and group_id in ("Image Hijacks", "Scheduled Tasks", "Desktop")
                    and any(x in launch_lower for x in ["rundll32", "wscript", "powershell"])
                )
                if not is_ms_signed_proxy:
                    reasons.append("Autorun executes via script/proxy")

            # Unsigned autorun executable
            if not signer and file_id and file_info.get("path"):
                ext = os.path.splitext(file_info["path"])[1].lower()
                if ext in (".exe", ".dll"):
                    reasons.append("Unsigned autorun executable")

            if reasons:
                self.results["suspicious_autoruns"].append({
                    "location": location,
                    "item_name": item_name,
                    "launch_string": launch[:500],
                    "group_id": group_id,
                    "file_path": file_info.get("path", ""),
                    "signer": signer,
                    "sha1": file_info.get("sha1", ""),
                    "reasons": reasons,
                })

    # ============================================================
    # Registry Analysis
    # ============================================================

    def _analyze_registries(self, root):
        registries = root.find("Registries")
        if registries is None:
            return

        for reg in registries:
            key = (reg.findtext("Key") or "").strip()
            value = (reg.findtext("Value") or "").strip()

            reasons = []

            # Image File Execution Options (debugger hijack)
            if "Image File Execution Options" in key and "debugger" in key.lower():
                reasons.append("IFEO debugger hijack")

            # AppInit_DLLs
            if "AppInit_DLLs" in key and value:
                reasons.append("AppInit_DLLs set (DLL injection vector)")

            # Disabled security features
            for pol in SECURITY_POLICIES:
                if pol.lower() in key.lower():
                    reasons.append(f"Security policy: {pol}")
                    break

            # WDigest UseLogonCredential
            if "wdigest" in key.lower() and "uselogoncredential" in key.lower():
                reasons.append("WDigest plaintext credential storage")

            # LSA security packages
            if "lsa" in key.lower() and any(x in key.lower() for x in [
                "authentication packages", "notification packages", "security packages"
            ]):
                reasons.append("LSA security package modification")

            if reasons:
                self.results["suspicious_registries"].append({
                    "key": key,
                    "value": value[:300],
                    "reasons": reasons,
                })

    # ============================================================
    # Network / Port Analysis
    # ============================================================

    def _analyze_ports(self, root):
        ports = root.find("Ports")
        if ports is None:
            return

        for port in ports:
            ptype = (port.findtext("Type") or "").strip()
            pid = (port.findtext("PID") or "").strip()
            local_addr = (port.findtext("LocalAddress") or "").strip()
            local_port = (port.findtext("LocalPort") or "").strip()
            remote_addr = (port.findtext("RemoteAddress") or "").strip()
            remote_port = (port.findtext("RemotePort") or "").strip()
            state = (port.findtext("State") or "").strip()

            proc = self.pid_to_process.get(pid, {})
            reasons = []

            # External ESTABLISHED connections
            if state == "ESTABLISHED" and remote_addr not in ("127.0.0.1", "0.0.0.0", "::1", "::"):
                reasons.append("Established external connection")

            # Suspicious listening ports
            if state == "LISTENING" and local_addr in ("0.0.0.0", "::"):
                suspicious_ports = {4444, 5555, 6666, 7777, 8888, 9999,
                                    1234, 31337, 12345, 54321, 6667, 6697,
                                    3389, 4443, 8443, 8080, 1080, 10808}
                try:
                    if int(local_port) in suspicious_ports:
                        reasons.append(f"Listening on suspicious port {local_port}")
                except ValueError:
                    pass

                # Non-system process listening
                if proc:
                    cmdline = proc.get("cmdline", "")
                    exe_name = os.path.basename(cmdline.strip('"').split(" ")[0]) if cmdline else ""
                    if exe_name and not self._is_system_path(cmdline):
                        file_id = proc.get("file_id", "")
                        fi = self.file_index.get(file_id, {})
                        if fi.get("signer", "") not in KNOWN_SIGNERS:
                            reasons.append(f"Non-system process listening")

            if reasons:
                self.results["network_connections"].append({
                    "type": ptype,
                    "pid": pid,
                    "local": f"{local_addr}:{local_port}",
                    "remote": f"{remote_addr}:{remote_port}",
                    "state": state,
                    "process_cmdline": proc.get("cmdline", "")[:300],
                    "process_user": proc.get("username", ""),
                    "reasons": reasons,
                })

    # ============================================================
    # Policy Analysis
    # ============================================================

    def _analyze_policies(self, root):
        policies = root.find("Policies")
        if policies is None:
            return

        for pol in policies:
            location = (pol.findtext("Location") or "").strip()
            value = (pol.findtext("Value") or "").strip()

            reasons = []
            for sp in SECURITY_POLICIES:
                if sp.lower() in location.lower():
                    reasons.append(f"Security policy: {sp} = {value}")
                    break

            if reasons:
                self.results["security_policy_issues"].append({
                    "location": location,
                    "value": value,
                    "reasons": reasons,
                })

    # ============================================================
    # WMI Persistence
    # ============================================================

    def _analyze_wmi(self, root):
        wmi = root.find("WMIObjects")
        if wmi is None:
            return
        for obj in wmi:
            # WMI event subscriptions are a persistence mechanism
            data = {}
            for sub in obj:
                text = (sub.text or "").strip()
                if text:
                    data[sub.tag] = text[:300]
            if data:
                self.results["wmi_persistence"].append(data)

    # ============================================================
    # Network Shares
    # ============================================================

    def _analyze_network_shares(self, root):
        shares = root.find("NetworkShare")
        if shares is None:
            return
        for share in shares:
            name = (share.findtext("ShareName") or "").strip()
            stype = (share.findtext("ShareType") or "").strip()
            path = (share.findtext("SharePath") or "").strip()
            uses = (share.findtext("CurrentUses") or "0").strip()

            # Non-default shares or shares with active connections
            is_default = name in ("ADMIN$", "C$", "D$", "E$", "F$", "IPC$", "print$")
            if not is_default or (uses and int(uses) > 0):
                self.results["network_shares"].append({
                    "name": name,
                    "type": stype,
                    "path": path,
                    "current_uses": uses,
                })

    # ============================================================
    # Detection & Scan Reports
    # ============================================================

    def _parse_detect_report(self):
        xml_content = self._read_xml("irobot/Log/detectreport.xml")
        if xml_content is None:
            return
        root = ET.fromstring(xml_content)
        records = root.find("Records")
        if records is None:
            return

        for rec in records:
            engine = (rec.findtext("Engine") or "").strip()
            detection = (rec.findtext("Detection") or "").strip()
            reserved = (rec.findtext("Reserved") or "").strip()  # often contains path
            entry_id = (rec.findtext("EntryId") or "").strip()

            self.results["detections"].append({
                "engine": engine,
                "detection": detection,
                "path_or_info": reserved[:500],
                "entry_id": entry_id,
            })

    def _parse_scan_report(self):
        xml_content = self._read_xml("irobot/Log/scanreport.xml")
        if xml_content is None:
            return
        root = ET.fromstring(xml_content)
        entries = root.find("Entries")
        if entries is None:
            return

        for entry in entries:
            item_type = (entry.findtext("ItemType") or "").strip()
            path = (entry.findtext("Path") or "").strip()
            threat_type = (entry.findtext("ThreatType") or "").strip()
            threat_risk = (entry.findtext("ThreatRisk") or "").strip()
            threat_score = (entry.findtext("ThreatScore") or "").strip()
            action = (entry.findtext("Action") or "").strip()
            detection = (entry.findtext("Detection") or "").strip()
            sha1 = (entry.findtext("SHA1") or "").strip()
            detection_src = (entry.findtext("DetectionSrc") or "").strip()

            # Only include items with actual threats (not just info)
            if threat_risk.lower() not in ("low", "") or action.lower() != "pass":
                self.results["scan_findings"].append({
                    "path": path,
                    "item_type": item_type,
                    "threat_type": threat_type,
                    "threat_risk": threat_risk,
                    "threat_score": threat_score,
                    "action": action,
                    "detection": detection,
                    "detection_src": detection_src,
                    "sha1": sha1,
                })

    # ============================================================
    # Cross-reference
    # ============================================================

    def _cross_reference(self):
        """Enrich detections with file info from file index."""
        # Build path-to-file lookup
        path_index = {}
        for fid, info in self.file_index.items():
            if info["path"]:
                path_index[info["path"].lower()] = info

        # Enrich scan findings
        for finding in self.results["scan_findings"]:
            path = finding.get("path", "").lower()
            if path in path_index:
                fi = path_index[path]
                finding["signer"] = fi.get("signer", "")
                finding["file_sha1"] = fi.get("sha1", "")

    # ============================================================
    # Statistics
    # ============================================================

    def _compute_stats(self, root):
        files_node = root.find("Files")
        procs_node = root.find("Processes")
        autoruns_node = root.find("Autoruns")
        ports_node = root.find("Ports")
        regs_node = root.find("Registries")

        # Signer distribution
        signer_counts = Counter()
        unsigned_count = 0
        if files_node is not None:
            for f in files_node:
                s = (f.findtext("Signer") or "").strip()
                if s:
                    signer_counts[s] += 1
                else:
                    unsigned_count += 1

        self.results["statistics"] = {
            "total_files": len(list(files_node)) if files_node is not None else 0,
            "total_processes": len(list(procs_node)) if procs_node is not None else 0,
            "total_autoruns": len(list(autoruns_node)) if autoruns_node is not None else 0,
            "total_ports": len(list(ports_node)) if ports_node is not None else 0,
            "total_registries": len(list(regs_node)) if regs_node is not None else 0,
            "unsigned_files": unsigned_count,
            "top_signers": dict(signer_counts.most_common(10)),
            "total_detections": len(self.results["detections"]),
            "total_scan_findings": len(self.results["scan_findings"]),
        }

    # ============================================================
    # Helpers
    # ============================================================

    def _is_system_path(self, path):
        """Check if path is a standard system/program location."""
        path_lower = path.lower().strip('"')
        system_prefixes = [
            "c:\\windows\\",
            "c:\\program files\\",
            "c:\\program files (x86)\\",
            "%windir%",
            "%systemroot%",
        ]
        return any(path_lower.startswith(p) for p in system_prefixes)


# ============================================================
# VirusTotal Integration
# ============================================================

def detect_vt_backend():
    """Choose VT backend: local vtsc first, fallback to API key."""
    vtsc_path = shutil.which("vtsc")
    if vtsc_path:
        return {"backend": "vtsc", "path": vtsc_path}

    api_key = load_vt_key()
    if api_key:
        return {"backend": "api", "api_key": api_key}

    return None

def load_vt_key():
    """Load VT API key from the VT_API_KEY environment variable, then ~/.re-env/.env, then the legacy ~/.claude/.env."""
    key = os.environ.get("VT_API_KEY", "").strip()
    if key:
        return key
    for env_path in (Path.home() / ".re-env" / ".env", Path.home() / ".claude" / ".env"):
        if not env_path.exists():
            continue
        with open(env_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("VT_API_KEY=") and not line.startswith("#"):
                    return line.split("=", 1)[1].strip()
    return None


def select_vt_candidates(results, max_count=10):
    """Select top candidates for VT lookup based on suspicion level.

    Priority order:
    1. Unsigned files running as processes (especially SYSTEM)
    2. Unsigned autorun executables not in Program Files
    3. Files flagged HIGH by prioritize_items
    4. Unsigned files in suspicious paths

    Returns list of dicts with sha1, path, reason.
    """
    results = prioritize_items(results)
    candidates = []  # (priority_score, sha1, path, reason)
    seen_sha1 = set()

    def add(score, sha1, path, reason):
        if not sha1 or sha1 in seen_sha1 or sha1 == "N/A":
            return
        seen_sha1.add(sha1)
        candidates.append((score, sha1, path, reason))

    # Priority 1: Suspicious processes - unsigned, SYSTEM, or non-system path
    for p in results.get("suspicious_processes", []):
        if not p.get("signer") or p.get("signer") == "UNSIGNED":
            add(100, p.get("sha1"), p.get("file_path") or p.get("cmdline", "")[:200],
                f"Unsigned process (PID:{p['pid']}, User:{p['username']})")
        elif p.get("priority") == "HIGH":
            add(90, p.get("sha1"), p.get("file_path", ""),
                f"HIGH priority process (PID:{p['pid']})")

    # Priority 2: Unsigned autorun executables (non-Program Files)
    for a in results.get("suspicious_autoruns", []):
        if not a.get("signer") or a.get("signer") == "UNSIGNED":
            file_path = a.get("file_path", "").lower()
            is_prog = any(file_path.startswith(p) for p in [
                "c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\"
            ])
            score = 70 if not is_prog else 40
            add(score, a.get("sha1"), a.get("file_path", ""),
                f"Unsigned autorun ({a.get('group_id', '')})")

    # Priority 3: HIGH files
    for f in results.get("suspicious_files", []):
        if f.get("priority") == "HIGH":
            add(60, f.get("sha1"), f.get("path", ""),
                f"HIGH priority file: {'; '.join(f.get('reasons', []))}")

    # Priority 4: Unsigned files in suspicious user paths
    for f in results.get("suspicious_files", []):
        path_lower = f.get("path", "").lower()
        if (not f.get("signer") or f.get("signer") == "UNSIGNED"):
            if any(x in path_lower for x in ["\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\"]):
                add(50, f.get("sha1"), f.get("path", ""), "Unsigned file in user path")

    # Sort by priority score descending, take top N
    candidates.sort(key=lambda x: -x[0])
    return [{"sha1": c[1], "path": c[2], "reason": c[3]} for c in candidates[:max_count]]


def query_vt(sha1, api_key):
    """Query VirusTotal for a single SHA1 hash. Returns dict or None."""
    if not HAS_URLLIB:
        return None
    url = f"https://www.virustotal.com/api/v3/files/{sha1}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "sha1": sha1,
                "found": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "undetected": stats.get("undetected", 0),
                "harmless": stats.get("harmless", 0),
                "total_engines": sum(stats.values()),
                "popular_threat_name": attrs.get("popular_threat_classification", {}).get("suggested_threat_label", ""),
                "reputation": attrs.get("reputation", 0),
                "type_description": attrs.get("type_description", ""),
                "file_size": attrs.get("size", 0),
                "first_submission": attrs.get("first_submission_date", 0),
                "last_analysis_date": attrs.get("last_analysis_date", 0),
                "names": attrs.get("names", [])[:5],
                "vt_link": f"https://www.virustotal.com/gui/file/{sha1}",
            }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"sha1": sha1, "found": False, "vt_link": f"https://www.virustotal.com/gui/file/{sha1}"}
        elif e.code == 429:
            return {"sha1": sha1, "error": "Rate limit exceeded (429)"}
        else:
            return {"sha1": sha1, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"sha1": sha1, "error": str(e)[:100]}


def query_vtsc_batch(sha1_list, vtsc_path="vtsc", timeout=120, chunk_size=500, retry_rounds=2, retry_delay=2):
    """Query local vtsc service with hashes over stdin."""
    if not sha1_list:
        return {}

    results = {}
    pending = [s.upper() for s in sha1_list if s]

    def parse_vtsc_output(lines, current_results):
        parsed_sha1s = set()
        for line in lines:
            line = line.strip()
            if not line:
                continue
            parts = line.split(":")
            if len(parts) < 2:
                continue
            sha1 = parts[0].strip().upper()
            if len(sha1) != 40 or any(c not in "0123456789ABCDEF" for c in sha1):
                continue
            parsed_sha1s.add(sha1)

            status = parts[1].strip().lower()
            if status == "unknown":
                current_results[sha1] = {
                    "sha1": sha1,
                    "found": False,
                    "vt_link": f"https://www.virustotal.com/gui/file/{sha1}",
                    "source": "vtsc",
                }
                continue

            mal = 0
            total = 0
            try:
                ratio = parts[1].strip()
                if "/" in ratio:
                    mal_str, total_str = ratio.split("/", 1)
                    mal = int(mal_str.strip())
                    total = int(total_str.strip())
                else:
                    mal = int(parts[1].strip())
                    total = int(parts[2].strip()) if len(parts) > 2 and parts[2].strip() else 0
            except ValueError:
                current_results[sha1] = {
                    "sha1": sha1,
                    "error": f"Unrecognized vtsc output: {line[:120]}",
                    "source": "vtsc",
                }
                continue

            current_results[sha1] = {
                "sha1": sha1,
                "found": True,
                "malicious": mal,
                "suspicious": 0,
                "undetected": max(total - mal, 0),
                "harmless": 0,
                "total_engines": total,
                "vt_link": f"https://www.virustotal.com/gui/file/{sha1}",
                "source": "vtsc",
            }
        return parsed_sha1s

    total_rounds = max(retry_rounds, 0) + 1
    for round_idx in range(total_rounds):
        if not pending:
            break
        if round_idx > 0:
            print(f"[VT] vtsc retry round {round_idx}/{retry_rounds} for {len(pending)} unresolved hashes", file=sys.stderr)
            if retry_delay > 0:
                time.sleep(retry_delay)

        next_pending = []
        for start in range(0, len(pending), chunk_size):
            chunk = pending[start:start + chunk_size]
            payload = "\n".join(chunk) + "\n"
            try:
                proc = subprocess.run(
                    [vtsc_path, "-p"],
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
            except Exception as e:
                for sha1 in chunk:
                    results[sha1] = {"sha1": sha1, "error": f"vtsc execution failed: {str(e)[:100]}", "source": "vtsc"}
                next_pending.extend(chunk)
                continue

            parsed_sha1s = parse_vtsc_output((proc.stdout or "").splitlines() + (proc.stderr or "").splitlines(), results)
            for sha1 in chunk:
                if sha1 not in parsed_sha1s:
                    results[sha1] = {
                        "sha1": sha1,
                        "error": "No parsed result returned by vtsc",
                        "source": "vtsc",
                    }
                    next_pending.append(sha1)
        pending = next_pending

    for sha1 in sha1_list:
        sha1 = sha1.upper()
        if sha1 not in results:
            results[sha1] = {
                "sha1": sha1,
                "error": "No parsed result returned by vtsc",
                "source": "vtsc",
            }

    return results


def summarize_vt_results(vt_results):
    """Summarize VT result counts."""
    return {
        "malicious_count": sum(1 for v in vt_results if v.get("malicious", 0) >= 5),
        "suspicious_count": sum(1 for v in vt_results if v.get("found") and 0 < v.get("malicious", 0) < 5),
        "clean_count": sum(1 for v in vt_results if v.get("found") and v.get("malicious", 0) == 0 and v.get("suspicious", 0) == 0),
        "not_found_count": sum(1 for v in vt_results if v.get("found") is False),
        "error_count": sum(1 for v in vt_results if v.get("error")),
    }


def run_vt_lookups(results, vt_backend, max_queries=10):
    """Run VT lookups. vtsc queries all hashes; API queries selected suspicious hashes."""
    candidates = select_vt_candidates(results, max_count=max_queries)
    backend_name = vt_backend.get("backend")
    if backend_name == "vtsc":
        print(f"[VT] Using local vtsc backend: {vt_backend.get('path', 'vtsc')}", file=sys.stderr)
        sha1s = [s.upper() for s in results.get("all_hashes", []) if s]
        print(f"[VT] Querying all hashes via vtsc: {len(sha1s)} hashes", file=sys.stderr)
        batch_results = query_vtsc_batch(sha1s, vtsc_path=vt_backend.get("path", "vtsc"))
        vt_summary = {
            "backend": "vtsc",
            "queried_count": len(sha1s),
            "display_count": 0,
        }
        vt_summary.update(summarize_vt_results(list(batch_results.values())))
        vt_results = []
        if not candidates:
            return vt_results, vt_summary
        for c in candidates:
            sha1 = c["sha1"].upper()
            result = dict(batch_results.get(sha1, {"sha1": sha1, "error": "Missing vtsc result", "source": "vtsc"}))
            result["query_path"] = c["path"]
            result["query_reason"] = c["reason"]
            vt_results.append(result)
        vt_summary["display_count"] = len(vt_results)
        return vt_results, vt_summary

    if not candidates:
        return [], {"backend": "api", "queried_count": 0, "display_count": 0, **summarize_vt_results([])}

    vt_results = []
    for i, c in enumerate(candidates):
        print(f"  [VT {i+1}/{len(candidates)}] Querying {c['sha1'][:16]}... ({c['path'][-60:]})", file=sys.stderr)
        result = query_vt(c["sha1"], vt_backend["api_key"])
        if result:
            result["source"] = "api"
            result["query_path"] = c["path"]
            result["query_reason"] = c["reason"]
            vt_results.append(result)

    vt_summary = {
        "backend": "api",
        "queried_count": len(vt_results),
        "display_count": len(vt_results),
    }
    vt_summary.update(summarize_vt_results(vt_results))
    return vt_results, vt_summary


def format_vt_results(vt_results, vt_summary=None):
    """Format VT results as text for output."""
    if not vt_results and not vt_summary:
        return ""

    vt_summary = vt_summary or {}
    queried_count = vt_summary.get("queried_count", len(vt_results))
    display_count = vt_summary.get("display_count", len(vt_results))
    backend = vt_summary.get("backend", "")
    lines = [
        f"\n{'='*60}",
        f"## VirusTotal Lookup Results ({display_count} shown / {queried_count} queried)",
        f"{'='*60}",
    ]
    if backend:
        lines.append(f"Backend: {backend}")
    if vt_summary:
        lines.append(
            f"Summary: malicious={vt_summary.get('malicious_count', 0)}, "
            f"suspicious={vt_summary.get('suspicious_count', 0)}, "
            f"clean={vt_summary.get('clean_count', 0)}, "
            f"not_found={vt_summary.get('not_found_count', 0)}, "
            f"errors={vt_summary.get('error_count', 0)}"
        )
    for vt in vt_results:
        sha1 = vt.get("sha1", "")
        path = vt.get("query_path", "")
        reason = vt.get("query_reason", "")
        link = vt.get("vt_link", "")

        lines.append(f"\n[VT] {path}")
        lines.append(f"  SHA1: {sha1}")
        lines.append(f"  Query reason: {reason}")
        if vt.get("source"):
            lines.append(f"  Source: {vt['source']}")

        if vt.get("error"):
            lines.append(f"  Result: ERROR - {vt['error']}")
        elif not vt.get("found"):
            lines.append(f"  Result: NOT FOUND in VT database (never submitted)")
        else:
            mal = vt.get("malicious", 0)
            sus = vt.get("suspicious", 0)
            total = vt.get("total_engines", 0)
            threat = vt.get("popular_threat_name", "")

            if mal >= 5:
                verdict = f"🔴 MALICIOUS ({mal}/{total} engines)"
            elif mal > 0 or sus > 0:
                verdict = f"🟡 SUSPICIOUS ({mal}+{sus}/{total} engines)"
            else:
                verdict = f"🟢 CLEAN (0/{total} engines)"

            lines.append(f"  Result: {verdict}")
            if threat:
                lines.append(f"  Threat: {threat}")
            if vt.get("names"):
                lines.append(f"  Known names: {', '.join(vt['names'][:3])}")
            lines.append(f"  Type: {vt.get('type_description', 'N/A')}")
            lines.append(f"  Reputation: {vt.get('reputation', 'N/A')}")

        lines.append(f"  Link: {link}")

    return "\n".join(lines)


# ============================================================
# Output Formatter
# ============================================================

def prioritize_items(results):
    """Assign priority (HIGH/MEDIUM/LOW) to each item for compact output."""
    # High-priority process patterns
    high_proc_keywords = [
        "SYSTEM privilege", "Shell spawned by Office",
        "obfuscation", "download", "proxy execution",
        "MSHTA", "Certutil", "Bitsadmin",
    ]
    for p in results["suspicious_processes"]:
        if any(k.lower() in " ".join(p["reasons"]).lower() for k in high_proc_keywords):
            p["priority"] = "HIGH"
        elif not p.get("signer"):
            p["priority"] = "HIGH"
        else:
            p["priority"] = "MEDIUM"

    # High-priority file patterns
    for f in results["suspicious_files"]:
        reasons_str = " ".join(f["reasons"]).lower()
        if any(x in reasons_str for x in ["rootkit", "known tool", "double extension", "hidden executable"]):
            f["priority"] = "HIGH"
        elif not f.get("signer") and any(x in f.get("path", "").lower() for x in [
            "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\"
        ]):
            f["priority"] = "HIGH"
        elif "unsigned pe in system path" in reasons_str:
            f["priority"] = "MEDIUM"
        else:
            f["priority"] = "LOW"

    # High-priority autorun patterns
    for a in results["suspicious_autoruns"]:
        reasons_str = " ".join(a["reasons"]).lower()
        launch = a.get("launch_string", "").lower()
        file_path = a.get("file_path", "").lower()
        is_program_dir = any(file_path.startswith(p) for p in [
            "c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\"
        ])
        if any(x in reasons_str for x in ["script/proxy"]):
            a["priority"] = "HIGH"
        elif "unsigned autorun" in reasons_str and not is_program_dir:
            a["priority"] = "HIGH"
        elif "suspicious path" in reasons_str:
            a["priority"] = "HIGH"
        elif "non-ms autorun" in reasons_str:
            a["priority"] = "MEDIUM"
        elif "unsigned autorun" in reasons_str:
            a["priority"] = "MEDIUM"
        else:
            a["priority"] = "LOW"

    return results


def format_output(results, compact=False):
    """Format results as structured text for LLM consumption."""
    results = prioritize_items(results)
    lines = []

    def section(title, items, formatter, compact_limit=None):
        if not items:
            return
        lines.append(f"\n{'='*60}")
        lines.append(f"## {title} ({len(items)} items)")
        lines.append(f"{'='*60}")
        # Check if items have priority assigned
        has_priority = any(i.get("priority") for i in items)
        if compact and has_priority:
            # Show HIGH first, then MEDIUM summary, skip LOW
            high = [i for i in items if i.get("priority") == "HIGH"]
            medium = [i for i in items if i.get("priority") == "MEDIUM"]
            low = [i for i in items if i.get("priority") == "LOW"]
            if high:
                lines.append(f"\n### [HIGH PRIORITY] ({len(high)} items)")
                for item in high:
                    lines.append(formatter(item))
                    lines.append("")
            if medium:
                limit = compact_limit or 15
                lines.append(f"\n### [MEDIUM PRIORITY] ({len(medium)} items, showing top {min(limit, len(medium))})")
                for item in medium[:limit]:
                    lines.append(formatter(item))
                    lines.append("")
                if len(medium) > limit:
                    lines.append(f"  ... and {len(medium) - limit} more MEDIUM items")
            if low:
                lines.append(f"\n### [LOW PRIORITY] ({len(low)} items - omitted in compact mode)")
        else:
            # No priority or not compact: show all items
            for item in items:
                lines.append(formatter(item))
                lines.append("")

    # System Info
    si = results["system_info"]
    lines.append("=" * 60)
    lines.append("## System Information")
    lines.append("=" * 60)
    lines.append(f"Computer: {si.get('computer_name', 'N/A')}")
    lines.append(f"OS: {si.get('os', 'N/A')}")
    lines.append(f"User: {si.get('username', 'N/A')} (SID: {si.get('user_sid', 'N/A')})")
    groups = si.get("user_groups", [])
    if groups:
        lines.append(f"Groups: {', '.join(groups[:10])}")
    lines.append("")

    # Statistics
    stats = results["statistics"]
    lines.append("=" * 60)
    lines.append("## Statistics Overview")
    lines.append("=" * 60)
    lines.append(f"Files: {stats.get('total_files', 0)} (unsigned: {stats.get('unsigned_files', 0)})")
    lines.append(f"Processes: {stats.get('total_processes', 0)}")
    lines.append(f"Autoruns: {stats.get('total_autoruns', 0)}")
    lines.append(f"Ports: {stats.get('total_ports', 0)}")
    lines.append(f"Registries: {stats.get('total_registries', 0)}")
    lines.append(f"Engine Detections: {stats.get('total_detections', 0)}")
    lines.append(f"Scan Findings (non-low): {stats.get('total_scan_findings', 0)}")
    lines.append("")

    # Suspicious Processes
    section("Suspicious Processes", results["suspicious_processes"],
            lambda p: (
                f"[PID:{p['pid']}] {p['cmdline'][:200]}\n"
                f"  User: {p['username']} | Parent PID: {p['ppid']}\n"
                f"  Parent: {p['parent_cmd'][:150]}\n"
                f"  File: {p['file_path']} | Signer: {p['signer'] or 'UNSIGNED'}\n"
                f"  SHA1: {p['sha1']}\n"
                f"  >> REASONS: {'; '.join(p['reasons'])}"
            ))

    # Suspicious Files
    section("Suspicious Files", results["suspicious_files"],
            lambda f: (
                f"[FILE] {f['path']}\n"
                f"  Size: {f['size']} | Signer: {f['signer'] or 'UNSIGNED'}\n"
                f"  SHA1: {f['sha1']} | MD5: {f['md5']}\n"
                f"  RootkitInfo: {f['rootkit_info']} | Created: {f['create_time']} | Modified: {f['last_write']}\n"
                f"  >> REASONS: {'; '.join(f['reasons'])}"
            ))

    # Suspicious Autoruns
    section("Suspicious Autoruns", results["suspicious_autoruns"],
            lambda a: (
                f"[{a['group_id']}] {a['location']}\n"
                f"  Item: {a['item_name']}\n"
                f"  Launch: {a['launch_string'][:300]}\n"
                f"  File: {a['file_path']} | Signer: {a['signer'] or 'UNSIGNED'}\n"
                f"  SHA1: {a['sha1']}\n"
                f"  >> REASONS: {'; '.join(a['reasons'])}"
            ))

    # Suspicious Registries
    section("Suspicious Registries", results["suspicious_registries"],
            lambda r: (
                f"[REG] {r['key']}\n"
                f"  Value: {r['value']}\n"
                f"  >> REASONS: {'; '.join(r['reasons'])}"
            ))

    # Network Connections
    section("Network Connections", results["network_connections"],
            lambda n: (
                f"[{n['type']}] {n['local']} -> {n['remote']} ({n['state']})\n"
                f"  PID: {n['pid']} | User: {n['process_user']}\n"
                f"  Process: {n['process_cmdline'][:200]}\n"
                f"  >> REASONS: {'; '.join(n['reasons'])}"
            ))

    # Security Policies
    section("Security Policy Issues", results["security_policy_issues"],
            lambda p: (
                f"[POLICY] {p['location']}\n"
                f"  Value: {p['value']}\n"
                f"  >> REASONS: {'; '.join(p['reasons'])}"
            ))

    # WMI Persistence
    if results["wmi_persistence"]:
        lines.append(f"\n{'='*60}")
        lines.append(f"## WMI Persistence ({len(results['wmi_persistence'])} items)")
        lines.append(f"{'='*60}")
        for wmi in results["wmi_persistence"]:
            for k, v in wmi.items():
                lines.append(f"  {k}: {v}")
            lines.append("")

    # Detections (summarized - group by detection type)
    if results["detections"]:
        det_groups = defaultdict(list)
        for d in results["detections"]:
            path = d["path_or_info"].strip()
            det_groups[d["detection"]].append(path)
        lines.append(f"\n{'='*60}")
        lines.append(f"## Engine Detections ({len(results['detections'])} total)")
        lines.append(f"{'='*60}")
        for det_type, paths in sorted(det_groups.items(), key=lambda x: -len(x[1])):
            # Filter out empty paths for display
            non_empty = [p for p in paths if p]
            empty_count = len(paths) - len(non_empty)
            lines.append(f"\n[{det_type}] ({len(paths)} hits{f', {empty_count} without path info' if empty_count else ''})")
            for p in non_empty[:10]:  # limit display to 10 with actual paths
                lines.append(f"  - {p[:200]}")
            remaining = len(non_empty) - 10
            if remaining > 0:
                lines.append(f"  ... and {remaining} more with paths")

    # Scan Findings (non-low risk)
    section("Scan Findings (Medium+ Risk)", results["scan_findings"],
            lambda s: (
                f"[{s['threat_risk']}] {s['path']}\n"
                f"  Type: {s['threat_type']} | Detection: {s['detection']}\n"
                f"  Score: {s['threat_score']} | Action: {s['action']}\n"
                f"  SHA1: {s['sha1']}"
            ))

    # Network Shares
    if results["network_shares"]:
        lines.append(f"\n{'='*60}")
        lines.append(f"## Non-default Network Shares")
        lines.append(f"{'='*60}")
        for s in results["network_shares"]:
            lines.append(f"  {s['name']} -> {s['path']} ({s['type']}, uses: {s['current_uses']})")

    return "\n".join(lines)


# ============================================================
# Main
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="ATTK Windows Log Parser")
    parser.add_argument("zip_path", help="Path to ATTK zip file")
    parser.add_argument("--output", "-o", help="Output file path (default: stdout)")
    parser.add_argument("--json", action="store_true", help="Output as JSON instead of text")
    parser.add_argument("--compact", action="store_true", help="Compact output: prioritize HIGH items, summarize rest")
    parser.add_argument("--vt", action="store_true", help="Enable VirusTotal lookups for top suspicious files")
    parser.add_argument("--vt-max", type=int, default=10, help="Max VT queries (default: 10, max: 10)")
    args = parser.parse_args()

    if not os.path.exists(args.zip_path):
        print(f"[ERROR] File not found: {args.zip_path}", file=sys.stderr)
        sys.exit(1)

    # Cap VT queries
    vt_max = min(args.vt_max, 10)

    attk = ATTKParser(args.zip_path)
    results = attk.parse_all()

    # VT lookups
    vt_output = ""
    if args.vt:
        vt_backend = detect_vt_backend()
        if not vt_backend:
            print("[WARN] Neither local vtsc nor VT_API_KEY found; skipping VT lookups", file=sys.stderr)
        else:
            print(f"[VT] Starting VirusTotal lookups (max {vt_max} queries)...", file=sys.stderr)
            vt_results, vt_summary = run_vt_lookups(results, vt_backend, max_queries=vt_max)
            results["vt_results"] = vt_results
            results["vt_summary"] = vt_summary
            vt_output = format_vt_results(vt_results, vt_summary=vt_summary)
            mal_count = vt_summary.get("malicious_count", 0)
            sus_count = vt_summary.get("suspicious_count", 0)
            clean_count = vt_summary.get("clean_count", 0)
            not_found = vt_summary.get("not_found_count", 0)
            print(f"[VT] Done: {mal_count} malicious, {sus_count} suspicious, {clean_count} clean, {not_found} not in VT", file=sys.stderr)

    if args.json:
        output = json.dumps(results, ensure_ascii=False, indent=2)
    else:
        output = format_output(results, compact=args.compact)
        if vt_output:
            output += "\n" + vt_output

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"[OK] Output written to: {args.output}", file=sys.stderr)
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(output)


if __name__ == "__main__":
    main()
