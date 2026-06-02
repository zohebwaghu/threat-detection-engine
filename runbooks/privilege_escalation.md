# Runbook: Privilege Escalation (privilege_escalation)

**Severity:** Critical  
**Rule:** Process event matching known escalation commands (sudo, su, pkexec, doas, runuser) or privileged shell flags

---

## Trigger Conditions

| Field | Condition |
|---|---|
| `event_type` | `process` |
| `command` (base name) | in `{sudo, su, pkexec, doas, runuser}` |
| OR `command` + `args` | shell binary with `-p`/`--preserve-env`/`-i` flags |

## Immediate Investigation Steps

1. **Check `details.triggered_by`** — identifies which specific pattern triggered (e.g., `escalation_command:sudo`).
2. **Check the parent process (`ppid`)** — is the parent a legitimate shell or an unexpected process (web server, database)?
3. **Check the user** — is this a normal developer using sudo, or a service account that should never run interactive commands?
4. **Check timing** — outside business hours is a significant escalation signal.
5. **Check what command followed** — look for process events from the same `pid`/session in the next 60 seconds. Shell spawning after `sudo` indicates interactive root access.

## Likely Scenarios

| Scenario | Signal |
|---|---|
| Developer sudo | Known user, business hours, common command args |
| Post-compromise escalation | Service account user, unusual parent process |
| Container escape attempt | Process inside container with unusual ppid |
| Legitimate admin task | Sysadmin user, scheduled maintenance window |

## Escalation Path

- **P0 (Immediate response):** Service account executing escalation command, web server process as parent, or after a `lateral_movement` alert
- **P1:** Non-admin user, outside business hours, interactive shell spawned
- **P2:** Known admin user, business hours, documented change window

## Remediation Actions

```bash
# Kill the escalated session immediately
kill -9 <pid>

# Check what the process spawned
ps --ppid <pid>

# Check /var/log/auth.log or journalctl for sudo history
journalctl -u sudo | grep <username> | tail -50

# Revoke sudo access pending investigation
visudo  # remove or comment the user's entry
```

## False Positive Indicators

- Cron job legitimately running as a different user
- Configuration management tool (Ansible become, Chef)
- Documented admin task in change management system

## Related Alerts

- `lateral_movement` — attacker may escalate after moving to a new host
- `data_exfil` — root access often precedes bulk data theft
