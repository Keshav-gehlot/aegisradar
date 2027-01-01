"""Safe, deterministic action policy for the isolated research range."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Policy:
    allowed_hosts: tuple[str, ...] = ("juice-shop", "127.0.0.1", "localhost")
    max_actions_per_run: int = 20
    max_requests_per_minute: int = 30

def authorize_target(target: str, policy: Policy = Policy()) -> bool:
    host = target.strip().lower().split(":", 1)[0]
    return host in policy.allowed_hosts

def authorize_action(target: str, action: str, count: int, policy: Policy = Policy()) -> tuple[bool, str]:
    if not authorize_target(target, policy): return False, "target_not_allowlisted"
    if action not in {"health_check", "read_only_probe", "record_observation"}: return False, "action_not_permitted"
    if count >= policy.max_actions_per_run: return False, "run_budget_exceeded"
    return True, "allowed"
