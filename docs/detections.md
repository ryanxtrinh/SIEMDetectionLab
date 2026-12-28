# Detection rules

The rules are in `rules/` and mapped to MITRE ATT&CK. Four use ES|QL. The new device rule uses Elastic's new terms rule type.

Thresholds were picked offline by running the same logic in SQL (DuckDB) on the sample logs, and the traffic numbers below come from that check. The rules were then confirmed in Elastic Security 9.5.9, where each one raised a single alert for the right host.

| Rule | ATT&CK | Fires when | Highest normal traffic | Planted attack |
|---|---|---|---|---|
| Port scan | T1046 | 25+ ports on one host in 1 minute | 2 ports | 1,025 ports |
| DNS tunneling | T1071.004 | 10+ subdomains of 30+ characters under one domain in 10 minutes | longest is 15 characters | 160 lookups, 49 characters each |
| Beaconing | T1071.001 | 12+ five-minute windows, 3+ connections in each on average, variation of 0.25 or less | variation of 0.52 or more at that rate | variation of 0.05 |
| Exfiltration | T1048 | 100+ MB sent in 1 hour, at least 5 times more than received | under 1 MB | 1.5 GB |
| New device | T1200 | Internal IP seen in the last day but not in the two days before | 14 known hosts | 1 unknown host |

In the offline check, each of the four ES|QL rules matched only its planted attack. The result was the same across 300 random time shifts, which matters because replaying the logs changes where the time windows start.

## Alerts in Elastic

| Rule | Source | Destination |
|---|---|---|
| Port scan | 10.20.0.66 | 10.20.0.5 (file server) |
| New device | 10.20.0.66 | |
| DNS tunneling | 10.20.0.31 | sync-telemetry.example |
| Beaconing | 10.20.0.23 | 198.51.100.47:443 |
| Exfiltration | 10.20.0.18 | 203.0.113.77 |

## Compared with NetAnomalyLab

| Attack | Java detector | SIEM rule |
|---|---|---|
| Port scan | Caught | Caught |
| DNS tunneling | Caught | Caught |
| Beaconing | Caught | Caught |
| Exfiltration | Caught | Caught |
| New device on the network | Caught | Caught |
| New services on the file server | Caught | No rule |

On the same logs, NetAnomalyLab also raised 15 low-severity machine learning alerts.

The methods differ in three places:

- **Beaconing:** Java measures the exact gap between connections. The rule counts connections per five minutes, so it misses beacons that check in less often than about every 100 seconds.
- **DNS tunneling:** Java also measures how random each name is. The rule uses only length and the number of different names.
- **New device:** Java compares against a chosen baseline capture and checks both ends of each connection. The rule checks only the source, against the previous two days.

## Limits

The sample traffic is synthetic and small, so clean results here don't prove the rules would be quiet on a real network. Backups, monitoring agents and CDNs are the likely false positives.
