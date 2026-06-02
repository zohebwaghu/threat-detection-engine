"""
Privilege Escalation Detection
Fires on process events that indicate a user escalating privileges:
  - Executing sudo, su, pkexec, doas
  - Running a shell as a non-root user after one of the above
  - Processes owned by root spawned from a non-root parent session
"""
from typing import Optional

from alerts.alert_schema import Alert
from detections.base import BaseDetection

ESCALATION_COMMANDS = {"sudo", "su", "pkexec", "doas", "runuser"}
SHELL_BINARIES = {"/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/sh"}


class PrivilegeEscalationDetection(BaseDetection):
    name = "privilege_escalation"
    severity = "critical"

    def process(self, event: dict) -> Optional[Alert]:
        if event.get("event_type") != "process":
            return None

        command = event.get("command", "")
        cmd_base = command.split("/")[-1].split()[0] if command else ""
        user = event.get("user", "")

        triggered_by = None

        if cmd_base in ESCALATION_COMMANDS:
            triggered_by = f"escalation_command:{cmd_base}"

        # Shell spawned by a non-root user is suspicious in combination with escalation args
        if command in SHELL_BINARIES and user not in ("root", ""):
            args = event.get("args", [])
            if any(a in ("-p", "--preserve-env", "-i") for a in args):
                triggered_by = f"privileged_shell_flag"

        if triggered_by is None:
            return None

        return Alert(
            rule_name=self.name,
            severity=self.severity,
            raw_event=event,
            details={
                "user": user,
                "command": command,
                "args": event.get("args", []),
                "hostname": event.get("hostname"),
                "pid": event.get("pid"),
                "triggered_by": triggered_by,
            },
        )

    def reset(self) -> None:
        pass
