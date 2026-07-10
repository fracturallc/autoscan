# autoscan
An automatic vulnerability scanner using popular tools on kali linux

`autoscan_gui.py` is a Tkinter GUI that runs `nmap` against a target, then
conditionally runs follow-up tools (`nikto`, `whatweb`, `gobuster`,
`enum4linux`, `sslscan`) based on the services `nmap` discovers, and saves a
combined report to `scan_results/`.

### WordPress detection

For each detected web service, autoscan checks whether it's running
WordPress - first from `whatweb`'s fingerprint, and if that's inconclusive
(or `whatweb` isn't installed) by fetching the page directly and checking for
`wp-content`, `wp-includes`, `wp-json`, or `wp-login.php`. If WordPress is
detected, `wpscan` is run automatically against it (vulnerability/plugin/theme/
user enumeration, more aggressive in Deep mode). An optional WPScan API token
can be entered in the GUI to pull vulnerability data from the WPScan
vulnerability database; without one, wpscan still runs but without that data.

## OpenVAS / GVM scanning

The GUI can optionally also drive a full OpenVAS scan via a Greenbone
Vulnerability Manager (GVM) install, using the Greenbone Management Protocol
(GMP) instead of a plain CLI call, since OpenVAS is a client-server scanner
rather than a one-shot command.

To enable it:

1. Install the optional dependency: `pip install -r requirements.txt` (or
   `pip install python-gvm`).
2. Have a running, configured `gvmd` reachable either over its local unix
   socket (auto-detected at the usual paths, e.g. `/run/gvmd/gvmd.sock`) or
   over TLS/TCP by entering a host in the GUI.
3. In the GUI, check "Also run an OpenVAS/GVM scan against this target" and
   enter your GVM username/password.

When enabled, autoscan creates a target and a "Full and fast" task in GVM,
starts it, polls until it finishes (or Stop is pressed, which stops the task
on the GVM side), fetches the plain-text report, and appends it to the saved
report file. The task and target are cleaned up from GVM afterwards.

The scan logic lives in `openvas_scanner.py` and can be used standalone:

```python
from openvas_scanner import OpenVASScanner

scanner = OpenVASScanner(username="admin", password="...", log=print)
report_text = scanner.scan("192.168.1.10")
```

For authorized security testing only (systems you own, CTF targets, or
engagements with written permission).
