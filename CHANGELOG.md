# Changelog

## 1.4.3
- Installing and updating only download a finished package. Your Home Assistant computer no longer builds CrysLog itself.
- High alerts go to the phone right away from 75% sure (was 100%).

## 1.4.2
- New switch **Phone Notifications** (`phone_notifications`): off means nothing goes to the phone.
- New switch **Daily Summary** (`daily_summary`): on, every alert goes into the summary and there are no separate alert reports. Off, there are separate reports and no summary.
- Only High alerts whose rule is sure (100%, or confidence "High" when it gives no percentage) go to the phone right away. The summary still does too.
- Reports from before 1.3.0 are listed as **Alerts** instead of "Device alert".
- The first summary after a new install covers the time since the install instead of being skipped.

## 1.4.1
- Reports: the MAC address is in **What happened**, and the separate Devices table is gone.
- Reports: **Rules** shows the level and the devices instead of the rule number and update date. The rule number is still in the raw log.
- Daily summary and Alerts reports: the **Encrypted DNS** table is folded away until you open it.
- App names: duplicates such as "Primevideo" are merged, and names from your own network, certificate and connection checks are listed as background.

## 1.4.0
- New **Devices** page: which apps and sites each device looked up, how often and when, per day, also as PDF. Needs the gateway's DNS log. Logs already stored are read once in the background. `activity_days` sets how long it is kept (30; 0 is off).
- Alerts, reports and notifications name the app or service, such as Zoom or TikTok, or else the site. `show_app` turns it off in notifications and replaces `show_site`.
- Apps are named from CrysLog's own list and three open lists, downloaded once a week and only checked locally (`app_lists`). Add your own under `apps` in `notes.json`.
- Tapping a phone notification opens Home Assistant's notifications panel. Its **Open full report** button still opens the report.
- Fix: the title of device reports from before 1.3.0 was cut off.
- Fix: 1.3.0 rewrote its state file every few seconds while the DNS log was active. Lookups are now saved once a minute, which spares SD cards.

## 1.3.0
- Notifications: one per day that sounds once and then updates itself without sound (`one_per_day`, `combine_minutes`). High severity still gets its own right away.
- Shorter text: device address and name, a short alert name and the level. Devices flagged for the same thing share a line.
- Every notification opens its own report, in the browser and in the app.
- Reports name the site behind a flagged address, using the gateway's DNS log. `show_site` adds it to notifications (off by default).
- New report layout, on the page and in the PDF: centered logo, report facts, then compact tables with High/Medium/Low levels and the raw log last.
- Configuration tab: options are grouped into sections. Existing settings move over at the first start.
- Device names are remembered by MAC address, so they survive a new lease without a name.

## 1.2.6
- New option `summary_period`: `daily` (default) or `weekly` on `summary_weekday`.
- New option `summary_push`: `alerts` (default, only real IDS alerts), `activity` (also DoH/DoT alone) or `off`.

## 1.2.5
- A daily summary report is now saved on every day with activity, including days with only DoH/DoT connections. Summary reports have a new **Encrypted DNS (DoH/DoT)** section listing every connection since the last summary.
- The daily summary push is sent only when there were real IDS alerts. DoH/DoT alone no longer sends a notification.

## 1.2.4
- App icon and logo: the CrysLog diamond shield replaces the default puzzle piece.

## 1.2.3
- At first start, alerts already in the stored logs (within `report_retention_days`) become reports, one per day, named "Found in earlier logs". No notifications are sent for them.

## 1.2.2
- Raw log lines are their own **Raw Logs** section.
- Fix: raw log lines could include alerts from the same device that came after the report was made; now one line per alert in the report.

## 1.2.1
- Reports are saved as data and rendered when opened, so every report (and its PDF) always uses the current layout and descriptions.
- Reports saved as finished pages by older versions are converted at start when their alerts are still known (3 days).

## 1.2.0
- New report page design: CrysLog logo, a fixed **Latest** table (5 newest reports: date, report name, PDF) with the selected report below it.
- **History** page lists every kept report; a report opens in a window with Download PDF and close (X).
- Reports: "Source Device" and "Detection Data" sections; looked-up names are merged into the Hits table (no repeated data).
- Report names describe the content, such as "Daily summary: 8 alerts from 192.168.50.30 (Phone)".
- "Show in sidebar" is turned on at first start.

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
