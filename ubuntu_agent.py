import getpass
import os
import platform
import shutil
import socket
import subprocess
import threading
import time
import uuid
import psutil
import requests
import logging
import tkinter as tk
from datetime import datetime, timezone
import re
from logging.handlers import TimedRotatingFileHandler
from tkinter import messagebox

# ----------------------------
# 🔹 Logging Configuration (Rotate every 7 days)
# ----------------------------
log_handler = TimedRotatingFileHandler(
    "agent.log", when="D", interval=7, backupCount=4, encoding="utf-8"
)
log_handler.setLevel(logging.INFO)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
log_handler.setFormatter(formatter)
logging.basicConfig(level=logging.INFO, handlers=[log_handler])


# ----------------------------
# 🔹 AGENT UUID
# ----------------------------
def get_or_create_agent_uuid():
    uuid_file = "agent_uuid.txt"
    if os.path.exists(uuid_file):
        with open(uuid_file, "r") as f:
            return f.read().strip()
    else:
        new_uuid = str(uuid.uuid4())
        with open(uuid_file, "w") as f:
            f.write(new_uuid)
        return new_uuid

SERVER_URL = "http://192.168.2.30"
HOSTNAME = socket.gethostname()
AGENT_UUID = get_or_create_agent_uuid()


# ----------------------------
# 🔹 Detect Virtual Machine
# ----------------------------
def get_machine_type():
    try:
        dmi_info = subprocess.check_output("dmidecode", shell=True, stderr=subprocess.DEVNULL).decode().lower()
        vm_strings = ["vmware", "virtualbox", "qemu", "kvm", "hyper-v"]
        if any(vm in dmi_info for vm in vm_strings):
            return "Virtual"
    except Exception:
        try:
            virt_info = subprocess.check_output(["systemd-detect-virt"], stderr=subprocess.DEVNULL).decode().lower()
            if virt_info.strip() != "none":
                return "Virtual"
        except:
            pass
    return "Physical"


# ----------------------------
# 🔹 Installed Software (Raw, No Normalization)
# ----------------------------
def get_installed_software():
    software_list = []
    if platform.system() != "Linux":
        return []

    # DPKG
    try:
        command = [
            "dpkg-query",
            "-W",
            "-f=${Package}\t${Version}\t${Maintainer}\t${Section}\n"
        ]
        output = subprocess.check_output(command, universal_newlines=True, stderr=subprocess.PIPE, errors='ignore')

        section_blacklist = [
            'kernel', 'devel', 'libs', 'oldlibs', 'doc', 'misc',
            'text', 'utils', 'x11', 'gnome', 'kde', 'xfce',
            'fonts', 'localization', 'perl', 'python', 'ruby', 'admin'
        ]

        for line in output.splitlines():
            if not line.strip():
                continue

            parts = line.split('\t')
            if len(parts) != 4:
                continue

            product_raw, version_raw, maintainer, section = parts
            section = section.lower()

            if section.startswith('lib') or section in section_blacklist:
                continue

            vendor_raw = maintainer.split("<")[0].strip()

            if product_raw and version_raw:
                software_list.append({
                    "product": product_raw.strip(),
                    "version": version_raw.strip(),
                    "vendor": vendor_raw
                })

    except Exception as e:
        logging.error(f"DPKG collection failed: {e}")

    # SNAP
    try:
        output = subprocess.check_output(["snap", "list"], universal_newlines=True, stderr=subprocess.PIPE, errors='ignore')
        snap_filter_list = [
            'bare', 'core', 'core18', 'core20', 'core22',
            'gnome-3-28-1804', 'gnome-3-34-1804', 'gnome-3-38-2004', 'gnome-42-2204',
            'gtk-common-themes', 'snapd', 'snap-store', 'firmware-updater',
            'snapd-desktop-integration'
        ]

        for line in output.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue

            product_raw, version_raw = parts[0], parts[1]
            vendor = parts[4].replace("✓", "").replace("**", "")
            notes = parts[5] if len(parts) > 5 else ""

            if notes in ['base', 'snapd'] or product_raw in snap_filter_list:
                continue
            if vendor == "-":
                vendor = "unknown"

            software_list.append({
                "product": product_raw,
                "version": version_raw,
                "vendor": vendor
            })

    except Exception:
        pass

    return software_list


# ----------------------------
# 🔹 Ports
# ----------------------------
def get_open_ports():
    ports = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN:
                ports.append({
                    "port": conn.laddr.port,
                    "ip": conn.laddr.ip,
                    "process": psutil.Process(conn.pid).name() if conn.pid else "Unknown"
                })
    except Exception as e:
        ports.append({"error": str(e)})
    return ports


# ----------------------------
# 🔹 VMware VMs
# ----------------------------
def get_vmware_vms():
    vms_info = []
    vmrun_path = shutil.which("vmrun")
    if not vmrun_path:
        return []

    try:
        output = subprocess.check_output([vmrun_path, "list"], universal_newlines=True)
        lines = output.splitlines()
        if len(lines) > 1:
            for vmx_path in lines[1:]:
                vmx_path = vmx_path.strip()
                guest_os = "Unknown"
                if os.path.exists(vmx_path):
                    try:
                        with open(vmx_path, "r", encoding="utf-8", errors="ignore") as f:
                            for line in f:
                                if line.strip().startswith("guestOS"):
                                    guest_os = line.split("=")[1].strip().strip('"')
                                    break
                    except:
                        pass
                vms_info.append({"vmx_path": vmx_path, "guest_os": guest_os})
    except Exception as e:
        vms_info.append({"error": str(e)})

    return vms_info


# ----------------------------
# 🔹 Collect All System Info
# ----------------------------
def collect_info():
    ip_list = []
    try:
        all_addrs = psutil.net_if_addrs()
        for iface_name, iface_addrs in all_addrs.items():
            if iface_name == "lo":
                continue
            for addr in iface_addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    ip_list.append(addr.address)
    except:
        pass

    uptime_seconds = int(time.time() - psutil.boot_time())

    cpu_info = platform.processor()
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if "model name" in line:
                    cpu_info = line.split(":")[1].strip()
                    break
    except:
        pass

    os_version_detail = platform.version()
    try:
        if os.path.exists("/etc/os-release"):
            with open("/etc/os-release") as f:
                d = dict(line.strip().split("=", 1) for line in f if "=" in line)
                os_version_detail = d.get("PRETTY_NAME", os_version_detail).strip('"')
    except:
        pass

    data = {
        "agent_uuid": AGENT_UUID,
        "hostname": HOSTNAME,
        "username": getpass.getuser(),
        "os": platform.system(),
        "os_version": os_version_detail,
        "cpu": cpu_info,
        "memory_gb": round(psutil.virtual_memory().total / 1e9, 2),
        "disk_gb": round(psutil.disk_usage('/').total / 1e9, 2),
        "uptime_seconds": uptime_seconds,
        "open_ports": get_open_ports(),
        "software": get_installed_software(),
        "ip_addresses": ip_list,
        "vmware_vms": get_vmware_vms(),
        "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S %Z")
    }

    return data


# ----------------------------
# 🔹 Heartbeat
# ----------------------------
def send_heartbeat():
    system = platform.system().lower()
    if system == "windows":
        os_name = "windows"
    elif system == "linux":
        os_name = "ubuntu"
    elif system == "darwin":
        os_name = "mac"
    else:
        os_name = "unknown"

    while True:
        try:
            payload = {
                "agent_uuid": AGENT_UUID,
                "hostname": HOSTNAME,
                "os_name": os_name,
                "machine_type": get_machine_type()
            }
            r = requests.post(f"{SERVER_URL}/agent_heartbeat", json=payload, timeout=5)
            print(f"[{time.strftime('%H:%M:%S')}] Heartbeat: {r.status_code}")
        except Exception as e:
            print(f"Heartbeat error: {e}")

        time.sleep(5)


# ----------------------------
# 🔹 Asset Reporting
# ----------------------------
def send_assets():
    while True:
        try:
            data = collect_info()
            r = requests.post(f"{SERVER_URL}/agent_assets", json=data, timeout=10)
            print(f"[{time.strftime('%H:%M:%S')}] Asset report: {r.status_code}")
            print("[DEBUG] Server response:", r.text)
        except Exception as e:
            print(f"Asset error: {e}")

        time.sleep(3600)


# ----------------------------
# 🔹 MAIN
# ----------------------------
if __name__ == "__main__":
    threading.Thread(target=send_heartbeat, daemon=True).start()
    threading.Thread(target=send_assets, daemon=True).start()
    while True:
        time.sleep(1)
