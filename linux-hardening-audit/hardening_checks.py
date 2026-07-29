"""
Linux Hardening Audit Tool
----------------------------
Check 1: Firewall Status

Runs `ufw status` and checks whether the firewall is active.
"""

import subprocess


def check_firewall_status() -> dict:
    """
    Check whether UFW (firewall) is active.
    Returns a dict with pass/fail result and a message.
    """
    try:
        # Run the command and capture its output as text
        result = subprocess.run(
            ["sudo", "ufw", "status"],
            capture_output=True,
            text=True,
            timeout=15
        )
        output = result.stdout.lower()

        if "status: active" in output:
            return {
                "check": "Firewall Status",
                "passed": True,
                "message": "UFW firewall is active."
            }
        else:
            return {
                "check": "Firewall Status",
                "passed": False,
                "message": "UFW firewall is inactive. Run 'sudo ufw enable' to turn it on."
            }

    except FileNotFoundError:
        return {
            "check": "Firewall Status",
            "passed": False,
            "message": "UFW is not installed on this system."
        }
    except subprocess.TimeoutExpired:
        return {
            "check": "Firewall Status",
            "passed": False,
            "message": "Firewall check timed out."
        }


RISKY_SERVICES = ["telnet", "ftp", "rsh"]


def check_risky_services() -> dict:
    """
    Check whether any known-risky services (telnet, ftp, rsh) are running.
    Returns a dict with pass/fail result and a message listing any found.
    """
    running_risky = []

    for service in RISKY_SERVICES:
        try:
            result = subprocess.run(
                ["systemctl", "is-active", service],
                capture_output=True,
                text=True,
                timeout=5
            )
            # systemctl prints "active" on the first line if it's running
            if result.stdout.strip() == "active":
                running_risky.append(service)
        except FileNotFoundError:
            # systemctl itself isn't available on this system — skip this check
            return {
                "check": "Risky Services",
                "passed": False,
                "message": "systemctl not found — cannot check running services."
            }
        except subprocess.TimeoutExpired:
            continue  # skip this one service and keep checking the rest

    if running_risky:
        return {
            "check": "Risky Services",
            "passed": False,
            "message": f"Risky service(s) running: {', '.join(running_risky)}. Consider disabling them."
        }
    else:
        return {
            "check": "Risky Services",
            "passed": True,
            "message": "No known risky services (telnet, ftp, rsh) are running."
        }


import os
import stat

# Expected max-permission (in octal) for each sensitive file.
# /etc/passwd is readable by everyone by design (644 is normal/safe).
# /etc/shadow must be tightly locked down (640 or stricter).
SENSITIVE_FILES = {
    "/etc/passwd": 0o644,
    "/etc/shadow": 0o640,
}


def check_file_permissions() -> dict:
    """
    Check that sensitive system files don't have looser permissions
    than expected (e.g. /etc/shadow readable/writable by everyone).
    """
    issues = []

    for filepath, max_allowed in SENSITIVE_FILES.items():
        if not os.path.exists(filepath):
            issues.append(f"{filepath} not found")
            continue

        # Get the file's permission bits (e.g. 0o644)
        mode = stat.S_IMODE(os.stat(filepath).st_mode)

        # If the actual permissions allow MORE access than max_allowed,
        # that's a problem. A bitwise check: mode should be a subset of max_allowed.
        if mode & ~max_allowed:
            issues.append(
                f"{filepath} has permissions {oct(mode)} — expected at most {oct(max_allowed)}"
            )

    if issues:
        return {
            "check": "Sensitive File Permissions",
            "passed": False,
            "message": "; ".join(issues)
        }
    else:
        return {
            "check": "Sensitive File Permissions",
            "passed": True,
            "message": "/etc/passwd and /etc/shadow have safe permissions."
        }


def check_ssh_config() -> dict:
    """
    Check /etc/ssh/sshd_config for basic hardening settings:
    - PermitRootLogin should not be 'yes'
    - PasswordAuthentication being 'no' is a bonus (reported, not required)
    """
    config_path = "/etc/ssh/sshd_config"

    if not os.path.exists(config_path):
        return {
            "check": "SSH Configuration",
            "passed": False,
            "message": "sshd_config not found — SSH may not be installed."
        }

    with open(config_path, "r") as f:
        lines = f.readlines()

    # Default assumption if the setting isn't explicitly listed in the file
    root_login = "yes"
    password_auth = "yes"

    for line in lines:
        stripped = line.strip()
        # Skip comments and blank lines
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.lower().startswith("permitrootlogin"):
            root_login = stripped.split()[1].lower()
        elif stripped.lower().startswith("passwordauthentication"):
            password_auth = stripped.split()[1].lower()

    issues = []
    if root_login == "yes":
        issues.append("Root login is permitted over SSH — consider setting 'PermitRootLogin no'.")

    if issues:
        return {
            "check": "SSH Configuration",
            "passed": False,
            "message": " ".join(issues)
        }
    else:
        note = ""
        if password_auth == "yes":
            note = " (Note: password authentication is still enabled — SSH keys are more secure.)"
        return {
            "check": "SSH Configuration",
            "passed": True,
            "message": f"Root login is disabled.{note}"
        }


SUSPICIOUS_PATHS = [
    "/dev/.hidden", "/dev/shm/.hidden", "/tmp/.hidden",
    "/etc/rc.d/init.d/.rootkit", "/usr/lib/.hidden"
]


def check_rootkit_indicators() -> dict:
    """
    Basic check for a few well-known suspicious hidden file paths
    sometimes used by rootkits. This is NOT a full rootkit scanner
    (that's what tools like Lynis/rkhunter do) — just a lightweight
    sanity check for obvious red flags.
    """
    found = [p for p in SUSPICIOUS_PATHS if os.path.exists(p)]

    # Also check for any world-writable files in /etc (unusual and risky)
    world_writable = []
    try:
        result = subprocess.run(
            ["find", "/etc", "-maxdepth", "1", "-perm", "-002", "-type", "f"],
            capture_output=True, text=True, timeout=10
        )
        world_writable = [line for line in result.stdout.splitlines() if line.strip()]
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    if found or world_writable:
        issues = []
        if found:
            issues.append(f"Suspicious paths found: {', '.join(found)}")
        if world_writable:
            issues.append(f"World-writable files in /etc: {', '.join(world_writable)}")
        return {
            "check": "Rootkit Indicators",
            "passed": False,
            "message": " ".join(issues)
        }
    else:
        return {
            "check": "Rootkit Indicators",
            "passed": True,
            "message": "No obvious rootkit indicators found."
        }


if __name__ == "__main__":
    print(check_firewall_status())
    print(check_risky_services())
    print(check_file_permissions())
    print(check_ssh_config())
    print(check_rootkit_indicators())


# ---------------------------------------------------------------------
# Check 3: File permissions on sensitive files
# ---------------------------------------------------------------------
import os
import stat

SENSITIVE_FILES = {
    "/etc/shadow": "600",   # only root should read/write
    "/etc/passwd": "644",   # world-readable is normal, but must not be world-writable
}


def check_file_permissions() -> dict:
    """
    Verify that sensitive system files have safe permission settings.
    /etc/shadow should be readable/writable only by root (600).
    /etc/passwd should be world-readable but NOT world-writable (644).
    """
    issues = []

    for filepath, expected in SENSITIVE_FILES.items():
        if not os.path.exists(filepath):
            issues.append(f"{filepath} not found")
            continue

        mode = oct(stat.S_IMODE(os.stat(filepath).st_mode))[2:].zfill(3)

        if filepath == "/etc/shadow" and mode != "600" and mode != "640":
            issues.append(f"{filepath} has permissions {mode} (expected 600 or 640)")
        elif filepath == "/etc/passwd":
            # last digit controls "others" — must not be writable (no 2, 3, 6, 7)
            others = int(mode[-1])
            if others in (2, 3, 6, 7):
                issues.append(f"{filepath} is world-writable ({mode}) — security risk")

    if issues:
        return {
            "check": "Sensitive File Permissions",
            "passed": False,
            "message": "; ".join(issues)
        }
    else:
        return {
            "check": "Sensitive File Permissions",
            "passed": True,
            "message": "/etc/shadow and /etc/passwd have safe permissions."
        }


# ---------------------------------------------------------------------
# Check 4: SSH configuration
# ---------------------------------------------------------------------
def check_ssh_config() -> dict:
    """
    Check /etc/ssh/sshd_config for two common hardening settings:
    - Root login over SSH should be disabled (PermitRootLogin no)
    - Password authentication should ideally be off (key-based only)
    This check reports what it finds rather than hard-failing on password
    auth, since many personal/dev setups still use passwords intentionally.
    """
    config_path = "/etc/ssh/sshd_config"

    if not os.path.exists(config_path):
        return {
            "check": "SSH Configuration",
            "passed": False,
            "message": "sshd_config not found — SSH server may not be installed."
        }

    root_login_disabled = False
    password_auth_off = False

    try:
        with open(config_path, "r") as f:
            for line in f:
                line = line.strip().lower()
                if line.startswith("permitrootlogin") and "no" in line:
                    root_login_disabled = True
                if line.startswith("passwordauthentication") and "no" in line:
                    password_auth_off = True
    except PermissionError:
        return {
            "check": "SSH Configuration",
            "passed": False,
            "message": "Permission denied reading sshd_config — try running with sudo."
        }

    notes = []
    if not root_login_disabled:
        notes.append("Root login over SSH is not explicitly disabled — add 'PermitRootLogin no'.")
    if not password_auth_off:
        notes.append("Password authentication is enabled — consider key-based login for stronger security.")

    if not notes:
        return {
            "check": "SSH Configuration",
            "passed": True,
            "message": "Root login disabled and password authentication is off."
        }
    else:
        return {
            "check": "SSH Configuration",
            "passed": False,
            "message": " ".join(notes)
        }


# ---------------------------------------------------------------------
# Check 5: Basic rootkit indicators
# ---------------------------------------------------------------------
SUSPICIOUS_PATHS = [
    "/tmp/.hidden",
    "/dev/shm/.hidden",
    "/etc/cron.d/.hidden",
]


def check_rootkit_indicators() -> dict:
    """
    A lightweight, educational rootkit check — NOT a substitute for a real
    tool like rkhunter or chkrootkit. Looks for a couple of common red flags:
    - Suspicious hidden files in world-writable temp directories
    - Any process running with a blank/suspicious name (basic heuristic)
    """
    findings = []

    for path in SUSPICIOUS_PATHS:
        if os.path.exists(path):
            findings.append(f"Suspicious file found: {path}")

    # Check for unusually named processes as a very basic heuristic
    try:
        result = subprocess.run(
            ["ps", "-eo", "comm"],
            capture_output=True,
            text=True,
            timeout=5
        )
        process_names = result.stdout.splitlines()
        for name in process_names:
            if name.strip() == "" or name.strip().startswith("."):
                findings.append(f"Unusual process name detected: '{name}'")
    except Exception:
        pass  # this heuristic is best-effort; skip silently on failure

    if findings:
        return {
            "check": "Rootkit Indicators",
            "passed": False,
            "message": "; ".join(findings) + " — investigate manually. For a real scan, use rkhunter or chkrootkit."
        }
    else:
        return {
            "check": "Rootkit Indicators",
            "passed": True,
            "message": "No obvious rootkit indicators found (basic heuristic check only)."
        }
