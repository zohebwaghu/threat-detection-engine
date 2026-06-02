# Runbook: Lateral Movement (lateral_movement)

**Severity:** High  
**Rule:** Same user authenticates successfully to ≥3 distinct internal hosts within 5 minutes

---

## Trigger Conditions

| Field | Condition |
|---|---|
| `event_type` | `auth` |
| `status` | `success` |
| unique `hostname` per `user` | ≥3 within 300s sliding window |

## Immediate Investigation Steps

1. **Map the hosts** — list `details.unique_hosts`. Identify whether these are in the same subnet, different VLANs, or different AWS availability zones.
2. **Check the user's role** — is this user an admin or a service account legitimately accessing many hosts (e.g., a configuration management tool)?
3. **Look upstream** — check if a `brute_force` alert on this user preceded this event (compromised credential pivot).
4. **Check process events** — query for process events from this user on the hit hosts within the same window. Look for recon commands: `ps`, `netstat`, `whoami`, `id`, `/etc/passwd` reads.
5. **Check for `privilege_escalation`** — was `sudo` or `su` executed on any of the accessed hosts?

## Likely Scenarios

| Scenario | Signal |
|---|---|
| Compromised credential | Preceded by `brute_force`, unusual hours |
| Insider threat | Known user, unusual destination hosts |
| Legitimate automation | Service account, same hosts every run, business hours |
| Pentest / CTF exercise | All hosts in test VLAN, notified user |

## Escalation Path

- **P1:** Preceded by brute force OR any `privilege_escalation` on accessed hosts
- **P2:** External source IP, non-service account user, unusual hours
- **P3:** Service account, known automation, business hours

## Remediation Actions

```bash
# Kill active sessions for the user on each affected host
pkill -u <username> -KILL

# Rotate credentials immediately
passwd <username>

# Audit what the user did on each host
journalctl -u sshd | grep <username>
last <username>
```

## False Positive Indicators

- User is an Ansible/Puppet/Chef automation account
- Security scanner running an authenticated sweep
- Developer deploying to a cluster of identical nodes

## Related Alerts

- `brute_force` — common predecessor
- `privilege_escalation` — common successor
- `data_exfil` — attacker may bulk-copy files after moving laterally
