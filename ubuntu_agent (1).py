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
import tkinter as tk # Keep for potential GUI consent
from datetime import datetime, timezone
import re
from logging.handlers import TimedRotatingFileHandler
from tkinter import messagebox # Keep for potential GUI consent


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
# 🔹 Consent & First-Time Setup (with Console Fallback)
# ----------------------------
CONSENT_FILE = "user_consent.txt"

def ask_user_permission_console():
    """Fallback to console input if GUI fails (e.g., on a server)."""
    print("===============================================================================")
    print(" QSAgent – Your Exclusive First Step with QStellar")
    print("===============================================================================")
    print("Welcome to QuasarCyberTech’s QSAgent — your trusted companion in the journey "
          "to elevate your organization’s cybersecurity.\n")
    print("By securely collecting essential data about your system’s Operating System, "
          "installed applications, and open network ports, QSAgent empowers you with "
          "timely security advisories tailored to strengthen your defenses.\n")
    print("Accept to unlock the full potential of your security infrastructure and embark "
          "on this privileged path toward a safer, smarter organization.\n")

    try:
        response = input("Do you allow this? (yes/no): ").strip().lower()
        return response in ['yes', 'y']
    except EOFError:
        logging.warning("EOFError during console consent - likely non-interactive session. Denying consent.")
        return False # Handle non-interactive session

def ask_user_permission():
    """Show a dialog asking for user permission, with a console fallback."""
    try:
        # Check if DISPLAY is available (common check for Linux GUI)
        if os.environ.get('DISPLAY') is None:
             raise tk.TclError("No display available")

        root = tk.Tk()
        root.withdraw()  # Hide extra Tk window
        response = messagebox.askyesno(
            "QSAgent – Your Exclusive First Step with QStellar",
            "Welcome to QuasarCyberTech’s QSAgent — your trusted companion in the journey "
            "to elevate your organization’s cybersecurity.\n\n"
            "By securely collecting essential data about your system’s Operating System, "
            "installed applications, and open network ports, QSAgent empowers you with "
            "timely security advisories tailored to strengthen your defenses.\n\n"
            "Accept to unlock the full potential of your security infrastructure and embark "
            "on this privileged path toward a safer, smarter organization.\n\n"
            "Do you allow this?",
            icon="info"
        )
        root.destroy() # Clean up the root window
        return response
    except (ImportError, tk.TclError, Exception) as e:
        logging.warning(f"GUI consent failed ({e}). Falling back to console.")
        return ask_user_permission_console()

def has_user_consented():
    """Check if user consent file exists."""
    return os.path.exists(CONSENT_FILE)

def save_user_consent():
    """Save consent in a file so we don’t ask again."""
    try:
        with open(CONSENT_FILE, "w") as f:
            f.write("consent_given")
    except Exception as e:
        logging.error(f"Failed to save consent file: {e}")

def check_and_get_consent():
    """Main function to handle first-time setup agreement."""
    if not has_user_consented():
        if ask_user_permission():
            save_user_consent()
            logging.info("✅ User consent saved. Agent will now run normally.")
        else:
            logging.warning("❌ User denied consent. Exiting...")
            exit(0)
    else:
        logging.info("🔓 User consent already given. Skipping agreement.")


# Add this new function near the top of the script
def get_or_create_agent_uuid():
    """Gets the agent's unique ID from a file, or creates it if it doesn't exist."""
    uuid_file = "agent_uuid.txt"
    if os.path.exists(uuid_file):
        with open(uuid_file, "r") as f:
            return f.read().strip()
    else:
        new_uuid = str(uuid.uuid4())
        with open(uuid_file, "w") as f:
            f.write(new_uuid)
        return new_uuid

SERVER_URL = "http://192.168.2.30" # Make sure this IP is correct
HOSTNAME = socket.gethostname()
AGENT_UUID = get_or_create_agent_uuid() # This now defines the agent's identity

# --- NEW FUNCTION TO DETECT VM ---
def get_machine_type():
    """Detects if the machine is physical or virtual on Linux."""
    try:
        # dmidecode is the most reliable method
        dmi_info = subprocess.check_output("dmidecode", shell=True, stderr=subprocess.DEVNULL).decode().lower()
        vm_strings = ["vmware", "virtualbox", "qemu", "kvm", "hyper-v"]
        if any(vm in dmi_info for vm in vm_strings):
            return "Virtual"
    except Exception:
        # Fallback if dmidecode isn't available or fails
        try:
            # Check systemd for virtualization detection
            virt_info = subprocess.check_output(["systemd-detect-virt"], stderr=subprocess.DEVNULL).decode().lower()
            if virt_info.strip() != "none":
                return "Virtual"
        except Exception:
            pass # Ignore if this command also fails
    return "Physical"

# ----------------------------
# 🔹 CPE & Vendor Helper Functions
# ----------------------------

# ==================================================================
# ⬇️ START: REPLACED FUNCTION (v6) - FINAL VERSION ⬇️
# ==================================================================
# ==================================================================
# ⬇️ START: REPLACED FUNCTION (PHASE 2) ⬇️
# ==================================================================
def get_installed_software():
    """
    PHASE 2 (Dumb Collector): Filters libs/runtimes but sends raw data.
    All normalization is now done on the server.
    """
    software_list = []
    if platform.system() != "Linux":
        logging.warning("get_installed_software called on non-Linux system.")
        return []

    # 1. Get DPKG (apt) packages
    try:
        command = [
            "dpkg-query",
            "-W",
            "-f=${Package}\t${Version}\t${Maintainer}\t${Section}\n"
        ]
        output = subprocess.check_output(
            command,
            universal_newlines=True,
            stderr=subprocess.PIPE,
            errors='ignore'
        )

        # Filtering logic STAYS. We don't want to send 5000 libraries.
        section_blacklist = [
            'kernel', 'devel', 'libs', 'oldlibs', 'doc', 'misc',
            'text', 'utils', 'x11', 'gnome', 'kde', 'xfce',
            'fonts', 'localization', 'perl', 'python', 'ruby', 'admin'
        ]

        for line in output.splitlines():
            if not line.strip(): continue

            parts = line.split('\t')
            if len(parts) != 4:
                continue

            product_raw = parts[0].strip()
            version_raw = parts[1].strip()
            maintainer = parts[2].strip()
            section = parts[3].strip().lower()

            if section.startswith('lib') or section in section_blacklist:
                continue

            vendor_raw = maintainer.split("<")[0].strip()

            if not product_raw or not version_raw: continue
            
            # --- NO MORE NORMALIZATION ---
            software_list.append({
                "product": product_raw,
                "version": version_raw,
                "vendor": vendor_raw
                # "cpe" field is no longer sent
            })

    except FileNotFoundError:
        logging.warning("`dpkg-query` command not found. Cannot list apt packages.")
    except Exception as e:
        logging.error(f"Error collecting dpkg software: {e}", exc_info=True)

    # 2. Get Snap packages
    try:
        command = ["snap", "list"]
        output = subprocess.check_output(
            command,
            universal_newlines=True, stderr=subprocess.PIPE, errors='ignore'
        )

        # Filtering logic STAYS.
        snap_filter_list = [
            'bare', 'core', 'core18', 'core20', 'core22',
            'gnome-3-28-1804', 'gnome-3-34-1804', 'gnome-3-38-2004', 'gnome-42-2204',
            'gtk-common-themes', 'snapd', 'snap-store', 'firmware-updater',
            'snapd-desktop-integration'
        ]

        for line in output.splitlines()[1:]: # Skip header
            parts = line.split()
            
            if len(parts) < 5:
                continue
            
            product_raw = parts[0]
            version_raw = parts[1]
            original_vendor = parts[4].replace('✓', '').replace('**', '')
            notes = parts[5] if len(parts) > 5 else ""

            if notes in ['base', 'snapd'] or product_raw in snap_filter_list:
                continue
            
            if original_vendor == '-': original_vendor = 'unknown'
            
            # --- NO MORE NORMALIZATION ---
            software_list.append({
                "product": product_raw,
                "version": version_raw,
                "vendor": original_vendor
                # "cpe" field is no longer sent
            })
            
    except FileNotFoundError:
        logging.info("`snap` command not found. Skipping snap packages.")
    except Exception as e:
        logging.error(f"Error collecting snap software: {e}", exc_info=True)

    return software_list
# ==================================================================
# ⬆️ END: REPLACED FUNCTION (PHASE 2) ⬆️
# ==================================================================
# ==================================================================
# ⬆️ END: REPLACED FUNCTION (v6) ⬆️
# ==================================================================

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
                    except Exception:
                        pass
                vms_info.append({"vmx_path": vmx_path, "guest_os": guest_os})
    except Exception as e:
        vms_info.append({"error": str(e)})

    return vms_info

def collect_info():
    ip_list = []
    try:
        all_addrs = psutil.net_if_addrs()
        for iface_name, iface_addrs in all_addrs.items():
             # Skip loopback interface ('lo')
             if iface_name == 'lo': continue
             for addr in iface_addrs:
                 if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                     ip_list.append(addr.address)
        if not ip_list:
             logging.warning("Could not find non-loopback IPv4 addresses.")
    except Exception as e:
        logging.error(f"Error getting IP addresses: {e}")

    uptime_seconds = 0
    try:
        uptime_seconds = int(time.time() - psutil.boot_time())
    except Exception as e:
        logging.error(f"Error getting system uptime: {e}")

    cpu_info = "unknown"
    try:
        # Get CPU info from /proc/cpuinfo on Linux
        with open("/proc/cpuinfo", "r") as f:
            for line in f:
                if line.strip().startswith("model name"):
                    cpu_info = line.split(":", 1)[1].strip()
                    break
    except Exception as e:
        logging.error(f"Could not get CPU info from /proc/cpuinfo: {e}")
        cpu_info = platform.processor() # Fallback

    # Get more detailed OS version if possible
    os_version_detail = platform.version() # Default fallback (kernel version)
    try:
        if os.path.exists('/etc/os-release'):
             with open('/etc/os-release') as f:
                 d = dict(line.strip().split('=', 1) for line in f if '=' in line)
                 os_version_detail = d.get('PRETTY_NAME', platform.version()).strip('"')
        else: # Try lsb_release command as another fallback
            os_version_detail = subprocess.check_output(['lsb_release', '-ds'], universal_newlines=True).strip()
    except Exception:
        pass # Keep default if fallbacks fail

    data = {
        "agent_uuid": AGENT_UUID,
        "hostname": HOSTNAME,
        "username": getpass.getuser(),
        "os": platform.system(), # Should be "Linux"
        "os_version": os_version_detail, # Use more detailed version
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

    logging.info(f"Asset data collected for {HOSTNAME}")
    return data

# --- UPDATED HEARTBEAT FUNCTION ---
def send_heartbeat():
    # Determine the os_name just once
    os_name = "unknown"
    system = platform.system().lower()
    if system == "windows":
        os_name = "windows"
    elif system == "linux":
        os_name = "ubuntu" # Or "linux" if you prefer
    elif system == "darwin":
        os_name = "mac"

    while True:
        try:
            machine_type = get_machine_type()
            
            # This payload is now much more robust
            payload = {
                "agent_uuid": AGENT_UUID,
                "hostname": HOSTNAME,
                "os_name": os_name,
                "machine_type": machine_type
            }
            
            r = requests.post(f"{SERVER_URL}/agent_heartbeat", json=payload, timeout=5)
            print(f"[{time.strftime('%H:%M:%S')}] Heartbeat: {r.status_code} (UUID: {AGENT_UUID[:8]}...)")
        except Exception as e:
            print(f"Heartbeat error: {e}")
        time.sleep(5)

def send_assets():
    while True:
        try:
            data = collect_info()
            r = requests.post(f"{SERVER_URL}/agent_assets", json=data, timeout=10)
            print(f"[{time.strftime('%H:%M:%S')}] Asset report: {r.status_code}")
            print("[DEBUG] Server response:", r.text)
        except Exception as e:
            print(f"Asset report error: {e}")
        time.sleep(3600)

if __name__ == "__main__":
    check_and_get_consent()
    threading.Thread(target=send_heartbeat, daemon=True).start()
    threading.Thread(target=send_assets, daemon=True).start()
    while True:
        time.sleep(1)
