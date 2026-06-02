# Runbook: Brute Force (brute_force)

**Severity:** High  
**Rule:** ≥5 failed authentication attempts from a single source IP within 60 seconds

---

## Trigger Conditions

| Field | Condition |
|---|---|
| `event_type` | `auth` |
| `status` | `failure` |
| `src_ip` count | ≥5 within 60s sliding window |

## Immediate Investigation Steps

1. **Check the source IP** — look up `details.src_ip` in your threat intelligence feed (VirusTotal, Shodan, AbuseIPDB).
2. **Check the target user** — is `details.target_user` a privileged account (admin, root, service account)?
3. **Check for a success after failures** — query the `raw-events` topic for any `status=success` from the same IP within the next 5 minutes. If found, the attack succeeded.
4. **Check lateral activity** — search for the same user in `lateral_movement` alerts within ±10 minutes.

## Likely Scenarios

| Scenario | Signal |
|---|---|
| Credential stuffing | Many different `target_user` values, same `src_ip` |
| Targeted brute force | Same `target_user` repeated, same `src_ip` |
| Misconfigured service | Alerts from internal IP, same user, off-hours |
| Legitimate lockout | All attempts from known corporate VPN IP |

## Escalation Path

- **P1 (Escalate immediately):** Successful login detected after failed attempts OR target user is privileged
- **P2 (Investigate within 1 hour):** No subsequent success, external IP, non-privileged user
- **P3 (Log and monitor):** Internal IP, known service account, business hours

## Remediation Actions

```bash
# Block the source IP at the network layer
iptables -A INPUT -s <src_ip> -j DROP

# Force password reset for the targeted user
passwd --expire <username>

# Review recent sessions for the user
last <username> | head -20
```

## False Positive Indicators

- IP belongs to a corporate VPN or load balancer
- User is running automated integration tests
- High-frequency deployment pipeline using SSH

## Related Alerts

- `lateral_movement` — may follow a successful brute force
- `impossible_travel` — attacker may log in from a different geo after success
