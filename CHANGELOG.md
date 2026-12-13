# Changelog

## 1.1.3
- Reports list names that share a description (such as subdomains of one company) on one line.

## 1.1.2
- Fix: report page port moved to 8653, because 8099 is often taken by other host-network add-ons.

## 1.1.1
- Fix: the watcher and report server failed to start because isolated Python mode left the app folder off the import path.

## 1.1.0
- Detail reports: each alert group links to a report page (inside Home Assistant, login required) with device name, MAC (randomized MACs flagged), the domains or names involved, what the rule means, rule metadata, every hit, and the matching raw log lines from the first relevant entry.
- Plain-English descriptions from a local notes file (`notes.json`) and a tracker list downloaded once a day over HTTPS and checked locally.
- DoH/DoT hits appear on a report only when they come from the same device within `context_minutes` of its alerts.
- Reports can be downloaded as PDF (built in, no extra software). Reports are kept for `report_retention_days`.
- Device names from DHCP logs (ISC dhcpd, Kea, dnsmasq).
- Gateway-neutral: any TLS syslog sender; senders, LAN, gateway addresses, notify service and detect rules are options. Logs are stored per sender.
- TLS certificates are read from the add-on config folder and are never part of the image.

## 1.0.0
- TLS syslog receiver (syslog-ng, client certificates required) storing logs per day and program, gzip after a day, 90-day retention.
- Suricata alert pushes: per-device threshold, quiet period with silent updates, immediate push for severity 1.
- Daily summary (only on days with events), including DNS-over-HTTPS and DNS-over-TLS connections from firewall detect rules.
