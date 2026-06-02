# Runbook: Impossible Travel (impossible_travel)

**Severity:** High  
**Rule:** Same user authenticates from two geographically distant locations faster than physically possible (assumes max 900 km/h travel speed)

---

## Trigger Conditions

| Field | Condition |
|---|---|
| `event_type` | `auth` |
| `status` | `success` |
| distance between logins | ≥500 km |
| required travel speed | >900 km/h |

## Immediate Investigation Steps

1. **Check `details`** — note `prev_city`, `curr_city`, `distance_km`, `elapsed_seconds`, and `required_speed_kmh`.
2. **Verify with the user** — is the user traveling with a VPN? Are they using a corporate proxy that makes them appear in a different country?
3. **Check if the first login is still active** — if `elapsed_seconds` is very small (< 30s), both sessions may be active simultaneously, strongly suggesting credential theft.
4. **Check for preceding brute force** — did a `brute_force` alert precede the first login from an unusual location?
5. **Check MFA/2FA logs** — was the anomalous login approved via MFA? If yes, the user may have been socially engineered (MFA fatigue attack).

## Likely Scenarios

| Scenario | Signal |
|---|---|
| Credential theft | Both sessions active simultaneously, user confirms they're in one location |
| VPN or proxy | User on corporate VPN (legal), or attacker using proxy (malicious) |
| Token replay | No interactive login, API token used |
| Geographic IP error | IP geolocation is wrong (rare but happens for mobile IPs) |

## Escalation Path

- **P0 (Immediate):** Both sessions active simultaneously AND user confirms they're in original location — terminate the foreign session now
- **P1:** Elapsed time < 1 hour, external IP, user not notified of travel
- **P2:** Elapsed time > 4 hours, user has VPN in that country, business context exists

## Remediation Actions

```bash
# Terminate all active sessions for the user
pkill -u <username> -KILL

# Invalidate all auth tokens / session cookies
# (depends on auth system — example for SSH)
cat /dev/null > /home/<username>/.ssh/authorized_keys

# Force password reset
passwd --expire <username>

# Enable step-up authentication for the user
# (IAM / IdP specific — document your org's process here)
```

## False Positive Indicators

- User is on a corporate VPN that routes through a different country
- User is a contractor logging in via a third-party proxy
- IP geolocation database is stale (check against a second geo service)
- User just boarded a long-haul flight and connected via in-flight Wi-Fi with a foreign IP

## Related Alerts

- `brute_force` — may precede if credentials were stolen via brute force
- `lateral_movement` — attacker may log in from the new geo then move laterally
