"""Read-only checks of the two fixed loopback targets used by ExamVault."""

import argparse
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]


def profile_status():
    if os.name != "nt":
        return "Windows Defender Firewall profiles are available on Windows only."
    ps = (
        Path(os.environ["SystemRoot"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    try:
        r = subprocess.run(
            [
                str(ps),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return json.loads(r.stdout)
    except (subprocess.SubprocessError, OSError, ValueError):
        return "No profile result. Review Windows Security locally."


def inspect(personal=False):
    vault = "personal" if personal else "practice"
    port = 8444 if personal else 8443
    directory = ROOT / "var" / vault
    crt = directory / "localhost.crt"
    ctx = ssl.create_default_context(cafile=str(crt))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            peer = tls.getpeercert(binary_form=True)
            expected = ssl.PEM_cert_to_DER_cert(crt.read_text(encoding="ascii"))
            cipher = tls.cipher()[0]
            version = tls.version()
            match = expected == peer
    try:
        addresses = sorted(
            {
                entry.laddr.ip
                for entry in psutil.net_connections(kind="tcp")
                if entry.status == psutil.CONN_LISTEN and entry.laddr.port == port
            }
        )
    except (psutil.Error, OSError):
        addresses = []
    report = dict(
        workspace=vault,
        observed_utc=datetime.now(timezone.utc).isoformat(),
        port=port,
        local_bindings=addresses,
        loopback_only=addresses == ["127.0.0.1"] if addresses else None,
        tls_version=version,
        cipher=cipher,
        certificate_sha256=hashlib.sha256(peer).hexdigest(),
        certificate_matches_file=match,
        windows_firewall=profile_status(),
    )
    if os.name == "posix":
        report["unix_modes"] = {
            p.name: oct(p.stat().st_mode & 0o777)
            for p in (
                directory,
                directory / "vault.db",
                directory / "master.key",
                directory / "wrapping.pem",
                directory / "localhost.key",
            )
        }
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--personal", action="store_true")
    try:
        result = inspect(parser.parse_args().personal)
        print(json.dumps(result, indent=2))
        if (
            result["loopback_only"] is not True
            or not result["certificate_matches_file"]
        ):
            sys.exit(
                "Binding or identity was not confirmed. Review the result manually."
            )
    except (OSError, ssl.SSLError) as error:
        sys.exit(f"Start the matching local server and check the certificate. {error}")
