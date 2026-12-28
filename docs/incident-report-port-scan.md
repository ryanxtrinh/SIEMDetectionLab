# Incident report: port scan from an unknown device

| | |
|---|---|
| Rule | Port scan against one host |
| Alert time | 2026-12-28 18:21:24 UTC |
| Severity | High (risk score 73) |
| Source | 10.20.0.66 |
| Destination | 10.20.0.5 (file server) |
| ATT&CK technique | T1046 Network Service Discovery |
| Related alert | New device on the network (T1200), same source |

The traffic is synthetic. `Replay.java` moved its dates to the day of the run, so the scan happened at 13:49 and the alert came at 18:21, when the logs were loaded and the rules turned on. All times are UTC.

## Summary

A device that had never been seen on the network looked up the file server's name and then tried 1,025 of its ports in under a minute. Four ports answered: 22, 80, 445 and 3389. The device did nothing else in the logs, so there is no sign that it got into the server.

## Timeline

| Time | Event | Evidence |
|---|---|---|
| 13:49:17 | 10.20.0.66 appears for the first time and looks up `fileserver.corp.example.com` | [1-first-seen](../queries/1-first-seen.esql), [4-dns](../queries/4-dns.esql) |
| 13:49:22 | Starts trying ports on 10.20.0.5 | [2-activity](../queries/2-activity.esql) |
| 13:50:07 | Last failed attempt: 694 refused (`REJ`) and 330 unanswered (`S0`) | [2-activity](../queries/2-activity.esql) |
| 13:50:08 | Connects to ports 22, 80, 445 and 3389, then goes quiet | [3-open-ports](../queries/3-open-ports.esql) |
| 18:21:22 | New device alert | Elastic Security |
| 18:21:24 | Port scan alert | Elastic Security |

## Investigation

- **What did the source do before and after?** Nothing before the DNS lookup and nothing after the four connections. It was not in the previous day's traffic. It made 1,029 connections in 51 seconds.
- **Did anyone else do this?** No. The other 14 hosts used only one port on the file server, 445 (file sharing), and none of their connections failed. See [5-other-sources](../queries/5-other-sources.esql).
- **Was data taken?** Unlikely. Each of the four open connections sent 200 bytes and received 400, which fits checking whether a service is there.
- **Is there a normal explanation?** An approved vulnerability scanner could look like this. In a real case that would need checking with IT. A scanner would normally have a known address, and this one had never been seen before.

## Verdict

**True positive.** One source tried over 1,000 ports in 45 seconds, about 99.6% of its attempts failed, and the source was an unknown device.

## Response

Recommended steps if this were a real network:

1. Block 10.20.0.66 at the switch or Wi-Fi controller, and use DHCP and switch logs to find the device and who connected it.
2. Check the file server's login logs for SSH, RDP and file sharing from 13:49 onward.
3. Find out whether the file server needs SSH, web and RDP open. Other hosts only use port 445, so the rest could be limited to admin machines.
4. Consider network access control (802.1X) so unknown devices can't join.

## Rule changes

- Raise the priority when the port scan and new device alerts share a source. Together they are much stronger than either one alone.
- Run the port scan rule every few minutes on a real network. The lab runs it once a day, which is too slow to act on.
- Add exceptions for approved scanners.
- The rule only counts ports on one host within a minute, so it would miss a slow scan or one port tried across many hosts.
