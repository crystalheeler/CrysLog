# CrysLog

Receives syslog over TLS from a gateway or firewall, stores it under `/share/syslog/<sender>/<date>/<program>.log`,
and turns Suricata IDS alerts into Home Assistant notifications, a daily summary and detailed reports.

## What works with which gateway

| Feature | Needs |
|---|---|
| Receiving and storing logs | Any device that sends syslog over TLS (RFC 5424) |
| Alert pushes, summary, detail reports | Suricata EVE JSON alerts in the `suricata` program log (OPNsense, pfSense with Suricata, any Suricata host) |
| App and site names, Devices page | DNS query log from Unbound or dnsmasq |
| DoH / DoT sections | pf `filterlog` lines (OPNsense, pfSense) and the rule ids listed in `detect_rules` |
| Device names | DHCP logs from ISC dhcpd, Kea or dnsmasq; or MAC names in `notes.json` |

## Setup

1. Create a CA, a server certificate for this host and a client certificate for the sender.
2. Put `ca.crt`, `server.crt` and `server.key` in the add-on's config folder under `certs/`
   (`/addon_configs/<this add-on>/certs/`). The add-on will not start without them.
3. Point the sender's remote syslog at this host, port `listen_port`, TLS, with its client certificate.
4. Set the options below and start the add-on.

## Options

The Configuration tab groups the options into sections. Settings of 1.2.6 and older move into them at the first start.

| Section | Option | Meaning |
|---|---|---|
| On and off | `phone_notifications` | Off: nothing goes to the phone, the summary included. Home Assistant's notification list and the reports carry on (default on). |
| | `daily_summary` | On (default): every alert goes into the summary and there are no separate alert reports. Off: separate alert reports and no summary. |
| Notifications | `notify_service` | Mobile app notify service, e.g. `mobile_app_my_phone`. Empty: Home Assistant notifications only. |
| | `one_per_day` | With `daily_summary` off: one notification per day that sounds once and then updates itself without sound (default on). Off: a new notification for each busy period. |
| | `combine_minutes` | With `daily_summary` off: alerts within this many minutes go into one notification or update (default 15). |
| | `push_threshold` | With `daily_summary` off: alerts a device needs before it is included (default 5). High severity does not wait for this. |
| | `quiet_hours` | Hours before the same high severity rule on the same device can notify again. With `one_per_day` off, also the silence per device. |
| Summary | `summary_period` | `daily` (default) or `weekly`. A report is saved when there was activity (IDS alerts or DoH/DoT); nothing on a quiet day or week. |
| | `summary_weekday` | Day of the weekly summary (default `monday`). |
| | `summary_hour` | Local hour of the summary. |
| | `summary_push` | When the summary also sends a notification: `alerts` (default, only real IDS alerts), `activity` (also DoH/DoT alone) or `off`. |
| Reports | `report_retention_days` | Days to keep reports. |
| | `context_minutes` | DoH/DoT hits from the same device within this many minutes of its alerts are shown on its report. |
| | `tracker_list` | Download a tracker list once a day to describe domains. Domains are only checked locally. |
| | `tracker_list_url` | HTTPS URL of a list in Disconnect `services.json` format. |
| Apps and sites | `show_app` | Adds the app or site behind an alert to the notification, when it is known (default on). Reports always show it. |
| | `app_lists` | Download open lists once a week to name apps and services (default on). Without them CrysLog uses its own shorter list. |
| | `activity_days` | Days to keep which sites each device looked up, for the Devices page (default 30). `0` turns it off and deletes what was kept. |
| Network | `lan_networks` | Your local networks (CIDR). Empty means all private address ranges. |
| | `gateway_addresses` | Addresses of the gateway itself, so it is never reported as the device. The first is asked for site names. |
| Log receiver | `listen_port` | TLS syslog port (default 6514). |
| | `allowed_senders` | Sender IPs or networks to accept. Empty accepts any sender with a trusted client certificate. |
| | `log_retention_days` | Days to keep stored logs. |
| Encrypted DNS rules | `detect_rules` | Firewall rules that mark encrypted DNS: `id` (the rule id or uuid as it appears in filterlog), `kind` (`doh` or `dot`), `label`. |

## Notifications

The phone gets two things: the summary, and right away any **High** alert whose rule is sure. Sure means 75% or more where the rule gives
a percentage, or else the confidence "High". Everything else is only in the reports and, with `daily_summary` off, in Home
Assistant's notification list. With `daily_summary` on, a High alert that is sure sends a short message at once and its details
come with the next summary.

A notification has one line per device: address and name, what was found, and the level (High, Medium, Low), such as
`192.168.1.20 (iPhone): Poor Reputation IP, Medium, app: YouTube`. Devices flagged for the same thing share a line.

Tapping it on the phone opens Home Assistant's notifications panel. There, and on the **Open full report** button of the phone
notification, a link opens the report, when the notification has one.

## Which site was it?

Many alerts only name an address. When the gateway also sends its DNS log (Unbound with **Log Queries**, or dnsmasq),
CrysLog knows which names the device just asked for, asks your gateway for their addresses, and shows the name that has the
flagged address. If none matches, the report lists the last names as "not confirmed". Devices that use their own encrypted
DNS stay unnamed. The names are asked at your own gateway only.

## Apps and the Devices page

**Devices** (top right) lists every device of a day with the apps and sites it used most. Click one for all of them: category,
number of lookups, first and last time and the hours of the day. Ads, system services and content delivery are listed apart.
At the first start CrysLog also reads the DNS logs already stored, newest day first, slowly and in the background.

An app is recognized by the names it looks up, so Zoom or TikTok show up by name, but not which program on the device asked:
other apps can use the same service. A site without a known app is shown by its domain. Lookups inside a VPN, a private relay
or a device's own encrypted DNS never reach the gateway and are missing.

Add your own apps under `apps` in the notes file, as `"domain": "App, Category"`. They go before every list, and also rename
what is already on the Devices page.

App names come from CrysLog's own list and from [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry) (GPL-3.0),
[v2fly domain-list-community](https://github.com/v2fly/domain-list-community) (MIT) and
[ai-service-indicators](https://github.com/synapticcybersecurity/ai-service-indicators) by Synaptic Cybersecurity (CC BY 4.0).
Your install downloads them itself; they are not part of CrysLog.

## Reports

CrysLog turns on **Show in sidebar** the first time it starts. If you turn it off later, it stays off. Open **CrysLog** in
the sidebar, or follow the link in a notification.

- **Latest** shows the 5 newest reports with their level. Click one to show it below the table. Each row has a PDF download.
- **History** (top right) lists every report kept (`report_retention_days`). Click one to open it in a window with a
  Download PDF link and an X to close it.

On first start CrysLog also reads the logs already stored in `/share/syslog` and writes a report for each earlier day
with alerts ("Found in earlier logs"), without sending notifications.

## Notes file

`/addon_configs/<this add-on>/notes.json` adds your own descriptions. An example is written next to it on first start.

```json
{
  "domains": {"example-tracker.com": "Ad-tracking company; harmless but noisy."},
  "signatures": {"2027758": "Lookups under .cc; check the domain."},
  "devices": {"00:11:22:33:44:55": "Living-room TV"},
  "apps": {"example.com": "Example app, Streaming"}
}
```

## Security

- TLS with client-certificate verification is always on; certificates never enter the image or the repository.
- Reports are served only to the Supervisor's ingress proxy, so a Home Assistant login is required. The pages contain one small
  script, which opens the report or the notifications panel a link asked for; the Content-Security-Policy allows no other.
- No ports are opened beyond the syslog listener. The only requests to the internet are the optional list downloads over HTTPS:
  the tracker list once a day and the app lists once a week. No device, address or site name is ever sent out.
