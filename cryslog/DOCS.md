# CrysLog

Receives syslog over TLS from a gateway or firewall, stores it under `/share/syslog/<sender>/<date>/<program>.log`,
and turns Suricata IDS alerts into Home Assistant notifications, a daily summary and detailed reports.

## What works with which gateway

| Feature | Needs |
|---|---|
| Receiving and storing logs | Any device that sends syslog over TLS (RFC 5424) |
| Alert pushes, summary, detail reports | Suricata EVE JSON alerts in the `suricata` program log (OPNsense, pfSense with Suricata, any Suricata host) |
| DoH / DoT sections | pf `filterlog` lines (OPNsense, pfSense) and the rule ids listed in `detect_rules` |
| Device names | DHCP logs from ISC dhcpd, Kea or dnsmasq; or MAC names in `notes.json` |

## Setup

1. Create a CA, a server certificate for this host and a client certificate for the sender.
2. Put `ca.crt`, `server.crt` and `server.key` in the add-on's config folder under `certs/`
   (`/addon_configs/<this add-on>/certs/`). The add-on will not start without them.
3. Point the sender's remote syslog at this host, port `listen_port`, TLS, with its client certificate.
4. Set the options below and start the add-on.

## Options

| Option | Meaning |
|---|---|
| `listen_port` | TLS syslog port (default 6514). |
| `allowed_senders` | Sender IPs or networks to accept. Empty accepts any sender with a trusted client certificate. |
| `lan_networks` | Your local networks (CIDR). Empty means all private address ranges. |
| `gateway_addresses` | Addresses of the gateway itself, so it is never reported as the device. |
| `notify_service` | Mobile app notify service, e.g. `mobile_app_my_phone`. Empty: Home Assistant notifications only. |
| `push_threshold` | Flagged attempts from one device before a push (default 5). |
| `quiet_hours` | Hours of silence per device after a push; its notification is updated without sound meanwhile. |
| `summary_period` | `daily` (default) or `weekly`. A summary report is saved when there was activity (IDS alerts or DoH/DoT); nothing on a quiet day or week. |
| `summary_weekday` | Day of the weekly summary (default `monday`). |
| `summary_hour` | Local hour of the summary. |
| `summary_push` | When the summary also sends a push: `alerts` (default, only real IDS alerts), `activity` (also DoH/DoT alone) or `off`. |
| `log_retention_days` | Days to keep stored logs. |
| `report_retention_days` | Days to keep detail reports. |
| `context_minutes` | DoH/DoT hits from the same device within this many minutes of its alerts are shown on its report. |
| `detect_rules` | Firewall rules that mark encrypted DNS: `id` (the rule id or uuid as it appears in filterlog), `kind` (`doh` or `dot`), `label`. |
| `tracker_list` | Download a tracker list once a day to describe domains. Domains are only checked locally. |
| `tracker_list_url` | HTTPS URL of a list in Disconnect `services.json` format. |

## Reports

CrysLog turns on **Show in sidebar** the first time it starts. If you turn it off later, it stays off. Open **CrysLog** in
the sidebar, or tap a notification or the summary's report link.

- **Latest** shows the 5 newest reports in a table that stays at the top while you scroll. Click a date to show that
  report below it. Each row has a PDF download.
- **History** (top right) lists every report kept (`report_retention_days`). Click one to open it in a window with a
  Download PDF link and an X to close it.

On first start CrysLog also reads the logs already stored in `/share/syslog` and writes a report for each earlier day
with alerts ("Found in earlier logs"), without sending notifications.

Home Assistant cannot link straight to one report inside an add-on page, so every link opens the newest report.

## Notes file

`/addon_configs/<this add-on>/notes.json` adds your own descriptions. An example is written next to it on first start.

```json
{
  "domains": {"example-tracker.com": "Ad-tracking company; harmless but noisy."},
  "signatures": {"2027758": "Lookups under .cc; check the domain."},
  "devices": {"00:11:22:33:44:55": "Living-room TV"}
}
```

## Security

- TLS with client-certificate verification is always on; certificates never enter the image or the repository.
- Reports are served only to the Supervisor's ingress proxy, so a Home Assistant login is required. Pages contain no scripts.
- No ports are opened beyond the syslog listener. The only outbound request is the optional daily tracker-list download over HTTPS.
