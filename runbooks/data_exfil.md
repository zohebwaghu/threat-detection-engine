# Runbook: Data Exfiltration (data_exfil)

**Severity:** Critical  
**Rule:** Two signals — volume spike (>50MB from single IP in 5 min) OR fan-out spike (>20 unique destinations from single IP in 5 min)

---

## Trigger Conditions

**Signal 1 — Volume Spike:**

| Field | Condition |
|---|---|
| `event_type` | `network` |
| `sum(bytes_sent)` per `src_ip` | ≥50,000,000 bytes within 300s |

**Signal 2 — Fan-out Spike:**

| Field | Condition |
|---|---|
| `event_type` | `network` |
| unique `dst_ip` per `src_ip` | ≥20 within 300s |

Check `details.signal` in the alert for which triggered.

## Immediate Investigation Steps

1. **Identify the source host** — resolve `details.src_ip` to a hostname. Is this a server, workstation, or container?
2. **Identify destinations** — for volume spike: what `dst_ip` received the bulk data? Is it an external IP, cloud storage (S3, GCS), or a known bad IP? For fan-out: are destinations internal or external?
3. **Check authentication context** — query `auth` events from `src_ip` in the prior 30 minutes. Was there a `brute_force` or `lateral_movement` before this?
4. **Check process context** — look for process events on the same host. Commands like `tar`, `zip`, `curl`, `scp`, `rsync`, `nc` with large file args are indicators.
5. **Check data sensitivity** — what services run on the source host? Database server? File server?

## Likely Scenarios

| Scenario | Signal |
|---|---|
| Backup job | Recurring at predictable time, known dst_ip (S3 bucket), same size pattern |
| Database dump theft | Large volume, dst_ip is external, port 443/80 |
| Scanning + exfil | Fan-out signal first, then volume spike |
| Misconfigured sync | Recurring alert, same internal dst_ip, business hours |

## Escalation Path

- **P0:** External destination IPs, non-business hours, preceded by auth anomalies
- **P1:** External destination, business hours, unknown process initiating transfer
- **P2:** Internal destination, known backup job timing

## Remediation Actions

```bash
# Block outbound traffic from source immediately
iptables -A OUTPUT -s <src_ip> -j DROP

# Identify active connections
ss -tnp | grep <src_ip>
netstat -an | grep ESTABLISHED

# Kill the transferring process
lsof -i | grep <src_ip>
kill -9 <pid>

# Preserve forensic evidence before remediation
tcpdump -i eth0 -w /tmp/capture.pcap host <src_ip>
```

## False Positive Indicators

- Scheduled database backup to S3 (check CloudTrail for expected PutObject calls)
- Log aggregation service shipping logs to SIEM
- CDN origin server serving large assets
- Disaster recovery replication

## Related Alerts

- `lateral_movement` — attacker often moves laterally before exfiltrating
- `privilege_escalation` — root access makes large-scale exfil easier
