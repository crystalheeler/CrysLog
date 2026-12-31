# CrysLog

A Home Assistant add-on that receives syslog over TLS from a gateway or firewall and turns Suricata IDS alerts
into phone notifications, a daily summary and detailed reports (also as PDF).

- Works with any TLS syslog sender for storage; alert features need Suricata EVE output (OPNsense, pfSense, any Suricata host).
- Reports explain what happened: device name and MAC, domains, what the rule means, rule metadata, hits, and the raw log lines.
- Devices page: which apps and sites each device looked up, and when, from the gateway's DNS log.
- Python standard library only on top of Alpine's syslog-ng; no extra software.

See [cryslog/DOCS.md](cryslog/DOCS.md) for setup and options, and
[cryslog/CHANGELOG.md](cryslog/CHANGELOG.md) for changes.

Install: add this repository (or a store repository that includes it) in Home Assistant under
Settings > Add-ons > Add-on store > Repositories.

Home Assistant downloads a finished package (aarch64 and amd64), built by GitHub for every version tag.

Tests: `python3 -m unittest discover -s tests`

Tracker descriptions use the Disconnect tracking protection list (CC BY-NC-SA 4.0, free for non-commercial use),
downloaded at run time by each install and not redistributed here. Attribution is shown on each report.

App names use CrysLog's own list (`cryslog/app/apps.txt`) and three lists that each install downloads at run time and that are not
redistributed here: AdGuard HostlistsRegistry (GPL-3.0), v2fly domain-list-community (MIT) and ai-service-indicators by
Synaptic Cybersecurity (CC BY 4.0).
