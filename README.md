# Defensive Passive NIDS

A modular Python network intrusion detection system (NIDS) for **passive,
authorized monitoring**. It supports live capture through Scapy or offline
analysis of an existing PCAP, and uses a queue to separate packet capture from
analysis.

## Features

- Stateful indicators for TCP SYN, FIN, and Xmas port probes; changing ARP
  sender mappings; unanswered SYN bursts to a destination host/port; and
  excessive ICMP Echo Requests from one source.
- Bounded TCP payload-prefix matching for cleartext credential and
  injection-like indicators. Payload bytes are discarded after inspection and
  are never written to alerts or logs.
- JSON alert history (`alerts.json` by default), with optional CSV output.
- Optional Flask dashboard bound to `127.0.0.1`, protected by local signup and
  login, with a read-only alert API.
- Configurable thresholds, time windows, payload bound, queue size, and
  repeatable source-IP exclusions.

## Setup

Python 3.9 or newer is recommended. Install dependencies in a virtual
environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Live interface capture may require elevated privileges and a supported packet
capture driver. On Windows, install Npcap using its official installer; on
Linux, configure the minimum required capture permissions for the account.
Prefer least privilege and avoid running the full application as an
administrator/root when a narrower capture permission is available.

Only monitor systems and networks for which you have explicit authorization.
Live capture and testing must take place in an isolated, authorized lab.

## Usage

Analyze an existing capture without opening a network interface:

```powershell
python main.py --pcap .\tests\fixtures\benign-syn-probes.pcap --scan-ports 3
```

The included PCAP is a tiny synthetic fixture using documentation-only IP
addresses and contains no payload data. Replace it with a capture you are
authorized to analyze when using the offline reader.

Monitor an authorized local interface (use the interface name reported by
Scapy/Npcap):

```powershell
python main.py --list-interfaces
python main.py --interface "Intel(R) Wireless-AC 9560 160MHz" --dashboard
```

On the first dashboard visit, create a local username and password. Usernames
are 3–32 letters, numbers, periods, underscores, or hyphens; passwords must be
12–128 characters. Sign out from the dashboard when finished. Accounts are
stored in the ignored `users.sqlite3` database; passwords are salted PBKDF2
hashes, never plaintext. The dashboard and alert API require a logged-in
session, and form submissions use CSRF tokens.
All local accounts view the same alert feed; accounts protect dashboard access
but do not partition alerts by user.

The session-signing key is generated randomly each time the app starts unless
`NIDS_SECRET_KEY` is configured, so active sessions are invalidated on restart
by default. To preserve sessions across restarts in PowerShell, generate a
private key and keep it in your environment (do not commit it):

```powershell
$env:NIDS_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
```

By default the account database is `users.sqlite3`; set `NIDS_USERS_DB` to
choose another local path, preferably outside the repository. Keep the
dashboard bound to loopback: this local account system is not intended for
public or multi-host deployment.

Use the exact interface name shown by `--list-interfaces`; Windows adapter
aliases such as `Wi-Fi` may differ from the names Scapy/Npcap recognizes. Live
capture continues quietly when there are no alerts, and prints alerts when
indicators are detected. The dashboard is available at
`http://127.0.0.1:5000` and reads alerts from the configured JSON file. It
does not expose a network listener beyond loopback. `Ctrl+C` stops capture
cleanly. Example threshold overrides:

```powershell
python main.py --pcap .\sample.pcap --scan-ports 8 --scan-window 5 --syn-threshold 80 --icmp-threshold 80 --ignore-ip 192.0.2.10
```

Use `python main.py --help` for all options. Alerts contain timestamp,
severity, attack type, observed source IP/MAC, destination IP/port, and a
generic description. The detector is heuristic: alerts require investigation
and do not establish that an attack succeeded.

## Safe verification

Run the offline synthetic packet tests:

```powershell
python -m unittest discover -s tests -v
```

The tests construct benign packets in memory and read a synthetic PCAP fixture;
they do not send traffic or generate scans/floods on a network. The fixture
uses documentation-only addresses and contains no payload data. Tests cover
probe patterns, ARP mapping changes, incomplete SYN flows, ICMP request rates,
payload non-retention, and offline capture. No attack-generation or scanning
instructions are included.

## Modules

- `main.py`: command-line arguments and queue-driven analysis loop.
- `sniffer.py`: Scapy `sniff()` producer for live or offline capture.
- `detector.py`: bounded, stateful packet analysis and alert generation.
- `logger.py`: console, JSON, and optional CSV alert logging.
- `config.py`: detection defaults and severity levels.
- `dashboard.py`: loopback-capable, read-only alert dashboard.
- `auth.py`: local account database, salted password hashes, and session helpers.
