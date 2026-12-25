# SIEMDetectionLab

A home SIEM lab that loads Zeek network logs into Elastic Security, where I'll write and tune detection rules.

**Status: in progress.** Setup and log ingest files are in place. Detection rules come next.

It uses the sample logs from my [NetAnomalyLab](https://github.com/ryanxtrinh/NetAnomalyLab) project: synthetic traffic for a small office, with one normal day (`baseline`) and one day with planted attacks (`attack`). NetAnomalyLab finds the attacks with custom Java detectors. This project aims to catch the same attacks with SIEM rules and compare the results.

## How it works

```
Zeek logs -> Filebeat -> Elasticsearch ingest pipelines -> Kibana / Elastic Security
```

The pipelines in `pipelines/` turn Zeek's tab-separated columns into Elastic Common Schema (ECS) fields such as `source.ip` and `dns.question.name`. `labels.capture` records whether an event came from `baseline` or `attack`.

## Setup

You need Docker with about 8 GB of free memory.

```
git clone https://github.com/ryanxtrinh/NetAnomalyLab.git
git clone https://github.com/ryanxtrinh/SIEMDetectionLab.git
cd SIEMDetectionLab
cp .env.example .env
```

Fill in `.env`, then start it:

```
docker compose up -d
```

Open http://localhost:5601 and log in as `elastic` with your `ELASTIC_PASSWORD`. In Discover, set the time range to November 2-4, 2026, since that is when the sample traffic is dated.

## Check the ingest

| Data stream | Expected events |
|---|---|
| `logs-zeek.conn-lab` | 25,116 |
| `logs-zeek.dns-lab` | 6,594 |

Searching for `error.message: *` should return nothing. Any result is a line that failed to parse.

## Roadmap

- [x] Docker setup and Zeek ingest files
- [ ] Verify ingest counts and add screenshots
- [ ] Port scan and DNS tunneling rules, mapped to MITRE ATT&CK
- [ ] Beaconing and exfiltration rules
- [ ] Tune out false positives and document the changes
- [ ] Investigate one alert end to end and write an incident report
- [ ] Compare results with NetAnomalyLab

This is a lab setup: single node, no TLS, and Filebeat uses the `elastic` superuser. Don't use it in production.
