from dataclasses import dataclass

ACTIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
CLASSES = ("Public", "Internal", "Confidential", "Restricted")


@dataclass(frozen=True)
class Verdict:
    action: str
    reason: str
    signals: tuple = ()
    policy_ids: tuple = ()
    risk: float = 0.0
    remediation: str = ""
