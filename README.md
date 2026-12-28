# SIEMDetectionLab

A home SIEM lab that loads Zeek network logs into Elastic Security, with detection rules for port scans, DNS tunneling, beaconing, data exfiltration and new devices.

[![Verify lab](https://github.com/ryanxtrinh/SIEMDetectionLab/actions/workflows/verify.yml/badge.svg)](https://github.com/ryanxtrinh/SIEMDetectionLab/actions/workflows/verify.yml)

**Result:** all 31,710 log events loaded with no parsing errors, and the five rules raised five alerts, one for each planted activity, with no false positives. GitHub Actions starts the whole SIEM and repeats this check on every push.

![Five alerts in Elastic Security](docs/screenshots/alerts.png)

The port scan alert is investigated in the [incident report](docs/incident-report-port-scan.md).

It uses the sample logs from my [NetAnomalyLab](https://github.com/ryanxtrinh/NetAnomalyLab) project: synthetic traffic for a small office, with one normal day (`baseline`) and one day with planted attacks (`attack`). NetAnomalyLab finds the attacks with custom Java detectors. This project catches the same attacks with SIEM rules and [compares the results](docs/detections.md#compared-with-netanomalylab).

## How it works

```
Zeek logs -> Filebeat -> Elasticsearch ingest pipelines -> Kibana / Elastic Security
```

The pipelines in `pipelines/` turn Zeek's tab-separated columns into Elastic Common Schema (ECS) fields such as `source.ip` and `dns.question.name`. `labels.capture` records whether an event came from `baseline` or `attack`.

## Detection rules

| Rule | ATT&CK |
|---|---|
| Port scan against one host | T1046 |
| Possible DNS tunneling | T1071.004 |
| Possible C2 beaconing | T1071.001 |
| Large upload to an outside server | T1048 |
| New device on the network | T1200 |

Thresholds, test results and a comparison with NetAnomalyLab are in [docs/detections.md](docs/detections.md).

## Setup

You need Java 17+ and Docker with about 8 GB of free memory.

```
git clone https://github.com/ryanxtrinh/NetAnomalyLab.git
git clone https://github.com/ryanxtrinh/SIEMDetectionLab.git
cd SIEMDetectionLab
cp .env.example .env
java tools/Replay.java ../NetAnomalyLab/sample-logs
```

The last command copies the sample logs with their dates moved up to now, because detection rules only look at recent events. Fill in `.env`, then start it:

```
docker compose up -d
```

Open http://localhost:5601 and log in as `elastic` with your `ELASTIC_PASSWORD`. In Discover, set the time range to the last 3 days.

## Check it

```
java tools/Verify.java
```

This compares the loaded events with the log files, turns the rules on, and checks that each one raises a single alert for the right host. It then runs the investigation queries in `queries/` and saves everything to `results/`.

| Data stream | Expected events |
|---|---|
| `logs-zeek.conn-lab` | 25,116 |
| `logs-zeek.dns-lab` | 6,594 |

The alerts are under **Security > Alerts**. Turn the rules off afterwards in **Security > Rules > Detection rules**, or the next daily run can repeat the alerts.

To start over with fresh dates, run `docker compose down -v`, then `Replay.java`, then `docker compose up -d`.

## Screenshots

| Ingest | Rules |
|---|---|
| ![Event counts in Discover](docs/screenshots/ingest.png) | ![The five rules](docs/screenshots/rules.png) |

## Limits

The traffic is synthetic, so these results don't show how noisy the rules would be on a real network. This is a lab setup: single node, no TLS, and Filebeat uses the `elastic` superuser. Don't use it in production.
