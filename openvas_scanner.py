#!/usr/bin/env python3
"""
OpenVAS / Greenbone Vulnerability Manager (GVM) integration for Autoscan.

Unlike the other tools in this project, OpenVAS is not a one-shot CLI
command: it is a scan engine controlled through gvmd via the Greenbone
Management Protocol (GMP). This module creates a target + task for the
requested host, starts it, polls until the task finishes, and returns the
plain-text report - all while cooperating with a caller-supplied stop flag
so a GUI can cancel a long-running scan.

Requires the optional `python-gvm` package (`pip install python-gvm`) and a
reachable gvmd, either over a local unix socket or TLS/TCP, with valid GVM
credentials.

For authorized security testing only.
"""

import base64
import os
import time

try:
    from gvm.connections import TLSConnection, UnixSocketConnection
    from gvm.errors import GvmError
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeCheckCommandTransform

    GVM_AVAILABLE = True
except ImportError:
    GVM_AVAILABLE = False
    GvmError = Exception

# Well-known GVM scan config id for "Full and fast".
DEFAULT_SCAN_CONFIG_ID = "daba56c8-73ec-11df-a475-002264764cea"
# Well-known GVM report format id for plain text.
TEXT_REPORT_FORMAT_ID = "a3810a62-1f62-11e1-9219-406186ea4fc5"
# Default "OpenVAS Default" scanner id shipped with GVM.
DEFAULT_SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"

DEFAULT_SOCKET_PATHS = [
    "/run/gvmd/gvmd.sock",
    "/var/run/gvmd/gvmd.sock",
    "/var/run/gvmd.sock",
    "/usr/local/var/run/gvmd.sock",
]


def find_socket():
    """Return the first default gvmd unix socket path that exists, if any."""
    for path in DEFAULT_SOCKET_PATHS:
        if os.path.exists(path):
            return path
    return None


class OpenVASScanner:
    """
    Drives a single OpenVAS/GVM scan against a target via GMP.

    Usage:
        scanner = OpenVASScanner(username, password, log=print)
        report_text = scanner.scan("192.168.1.10")

    Call request_stop() from another thread to cancel an in-progress scan
    (the running task is stopped on the GVM side rather than abandoned).
    """

    def __init__(
        self,
        username,
        password,
        socket_path=None,
        host=None,
        port=9390,
        scan_config_id=DEFAULT_SCAN_CONFIG_ID,
        scanner_id=DEFAULT_SCANNER_ID,
        poll_interval=10,
        cleanup=True,
        log=None,
    ):
        if not GVM_AVAILABLE:
            raise RuntimeError(
                "python-gvm is not installed. Install it with: pip install python-gvm"
            )
        self.username = username
        self.password = password
        self.socket_path = socket_path or find_socket()
        self.host = host
        self.port = port
        self.scan_config_id = scan_config_id
        self.scanner_id = scanner_id
        self.poll_interval = poll_interval
        self.cleanup = cleanup
        self.log = log or (lambda _msg: None)
        self._stop_requested = False
        self._target_id = None
        self._task_id = None

    def request_stop(self):
        self._stop_requested = True

    def _connect(self):
        if self.host:
            return TLSConnection(hostname=self.host, port=self.port)
        if self.socket_path:
            return UnixSocketConnection(path=self.socket_path)
        raise RuntimeError(
            "No GVM connection available: no gvmd unix socket found and no host given."
        )

    def scan(self, target, target_name=None):
        """Run a full scan of `target` and return the plain-text report."""
        target_name = target_name or f"autoscan-{target}-{int(time.time())}"
        connection = self._connect()
        with Gmp(connection=connection, transform=EtreeCheckCommandTransform()) as gmp:
            gmp.authenticate(self.username, self.password)

            self.log(f"[openvas] Creating target {target_name} ({target})\n")
            target_resp = gmp.create_target(name=target_name, hosts=[target])
            self._target_id = target_resp.get("id")

            self.log("[openvas] Creating scan task (config: Full and fast)\n")
            task_resp = gmp.create_task(
                name=target_name,
                config_id=self.scan_config_id,
                target_id=self._target_id,
                scanner_id=self.scanner_id,
            )
            self._task_id = task_resp.get("id")

            self.log("[openvas] Starting scan task\n")
            gmp.start_task(self._task_id)

            report_id = self._wait_for_completion(gmp)

            report_text = None
            if report_id:
                self.log("[openvas] Fetching report\n")
                report_resp = gmp.get_report(
                    report_id=report_id,
                    report_format_id=TEXT_REPORT_FORMAT_ID,
                    ignore_pagination=True,
                    details=True,
                )
                report_text = self._extract_report_text(report_resp)

            if self.cleanup:
                self._cleanup(gmp)

            return report_text

    def _wait_for_completion(self, gmp):
        last_progress = None
        while not self._stop_requested:
            tasks_resp = gmp.get_task(self._task_id, details=True)
            task_el = tasks_resp.find(".//task")
            status = task_el.findtext("status") if task_el is not None else None
            progress = task_el.findtext("progress") if task_el is not None else None

            if progress != last_progress:
                self.log(f"[openvas] status={status} progress={progress or 0}%\n")
                last_progress = progress

            if status == "Done":
                report_el = task_el.find("last_report/report")
                return report_el.get("id") if report_el is not None else None
            if status in ("Stopped", "Interrupted"):
                self.log(f"[openvas] Task ended with status={status}\n")
                return None

            time.sleep(self.poll_interval)

        self.log("[openvas] Stop requested, stopping task\n")
        try:
            gmp.stop_task(self._task_id)
        except GvmError as e:
            self.log(f"[openvas] Could not stop task cleanly: {e}\n")
        return None

    @staticmethod
    def _extract_report_text(report_resp):
        # The response nests a metadata <report> around a content-bearing
        # <report format_id="..."> element; the inner one holds the base64
        # encoded plain-text report body.
        reports = report_resp.findall(".//report")
        if not reports:
            return "[openvas] No report content returned.\n"
        text = (reports[-1].text or "").strip()
        if not text:
            return "[openvas] Report was empty.\n"
        try:
            return base64.b64decode(text).decode("utf-8", errors="replace")
        except Exception:
            return text

    def _cleanup(self, gmp):
        """Best-effort removal of the task/target created for this scan."""
        if self._task_id:
            try:
                gmp.delete_task(self._task_id, ultimate=True)
            except GvmError as e:
                self.log(f"[openvas] Could not delete task: {e}\n")
        if self._target_id:
            try:
                gmp.delete_target(self._target_id, ultimate=True)
            except GvmError as e:
                self.log(f"[openvas] Could not delete target: {e}\n")
