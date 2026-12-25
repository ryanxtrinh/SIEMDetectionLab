# SIEMDetectionLab

A home SIEM lab that loads Zeek network logs into Elastic Security, with detection rules for port scans, DNS tunneling, beaconing and data exfiltration.

**Status: in progress.** The setup, ingest and rules are written, and the rule logic was checked offline against the sample logs. Results from the running SIEM still need to be added.

It uses the sample logs from my [NetAnomalyLab](https://github.com/ryanxtrinh/NetAnomalyLab) project: synthetic traffic for a small office, with one normal day (`baseline`) and one day with planted attacks (`attack`). NetAnomalyLab finds the attacks with custom Java detectors. This project aims to catch the same attacks with SIEM rules and compare the results.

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

## Check the ingest

| Data stream | Expected events |
|---|---|
| `logs-zeek.conn-lab` | 25,116 |
| `logs-zeek.dns-lab` | 6,594 |

Searching for `error.message: *` should return nothing. Any result is a line that failed to parse.

## Run the rules

1. Go to **Security > Rules > Detection rules**. The four rules load turned off.
2. After the event counts match, turn them on. Each one runs right away and then once a day.
3. Go to **Security > Alerts**. There should be four alerts, one per rule.
4. Turn the rules off again so the next daily run doesn't repeat the alerts.

To start over with fresh dates, run `docker compose down -v`, then `Replay.java`, then `docker compose up -d`.

## Roadmap

- [x] Docker setup and Zeek ingest files
- [ ] Verify ingest counts and add screenshots
- [x] Rules for port scans, DNS tunneling, beaconing and exfiltration
- [x] Offline check and comparison with NetAnomalyLab
- [ ] Confirm the alerts in Elastic Security and add screenshots
- [ ] Investigate one alert and write an incident report ([template](docs/incident-report-template.md))
- [ ] New device rule

This is a lab setup: single node, no TLS, and Filebeat uses the `elastic` superuser. Don't use it in production.
