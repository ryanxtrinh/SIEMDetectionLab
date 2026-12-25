# Detection rules

The rules are in `rules/`, written in ES|QL and mapped to MITRE ATT&CK.

**These numbers come from an offline check, not from Elastic.** The same logic was run in SQL (DuckDB) against the sample logs to pick thresholds. Results from the running SIEM still need to be added.

| Rule | ATT&CK | Fires when | Highest normal traffic | Planted attack |
|---|---|---|---|---|
| Port scan | T1046 | 25+ ports on one host in 1 minute | 2 ports | 1,025 ports |
| DNS tunneling | T1071.004 | 10+ subdomains of 30+ characters under one domain in 10 minutes | longest is 15 characters | 160 lookups, 49 characters each |
| Beaconing | T1071.001 | 12+ five-minute windows, 3+ connections in each on average, variation of 0.25 or less | variation of 0.52 or more at that rate | variation of 0.05 |
| Exfiltration | T1048 | 100+ MB sent in 1 hour, at least 5 times more than received | under 1 MB | 1.5 GB |

In the offline check, each rule matched only its planted attack. The result was the same across 300 random time shifts, which matters because replaying the logs changes where the time windows start.

## Compared with NetAnomalyLab

| Attack | Java detector | SIEM rule logic |
|---|---|---|
| Port scan | Caught | Caught |
| DNS tunneling | Caught | Caught |
| Beaconing | Caught | Caught |
| Exfiltration | Caught | Caught |
| New device on the network | Caught | No rule yet |

On the same logs, NetAnomalyLab also raised 15 low-severity machine learning alerts.

The methods differ in two places:

- **Beaconing:** Java measures the exact gap between connections. The rule counts connections per five minutes, so it misses beacons that check in less often than about every 100 seconds.
- **DNS tunneling:** Java also measures how random each name is. The rule uses only length and the number of different names.

## Limits

The sample traffic is synthetic and small, so clean results here don't prove the rules would be quiet on a real network. Backups, monitoring agents and CDNs are the likely false positives.
