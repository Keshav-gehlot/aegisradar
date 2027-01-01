"""Deterministic policy gate for the isolated AegisRadar research range."""
from __future__ import annotations
from dataclasses import dataclass
from urllib.parse import urlsplit

@dataclass(frozen=True)
class Policy:
    target_ports:tuple[tuple[str,int],...]=(
        ("juice-shop",3000),
        ("localhost",8080),
        ("127.0.0.1",8080),
    )
    max_actions_per_run:int=20
    max_requests_per_minute:int=30

ALLOWED_ACTIONS=frozenset({"health_check","read_only_probe","record_observation"})

def _parse_target(target:str)->tuple[str|None,int|None,bool]:
    """Parse an origin-only HTTP target; reject paths, credentials and ambiguous URLs."""
    raw=target.strip()
    if not raw: return None,None,False
    candidate=raw if "://" in raw else f"//{raw}"
    try:
        parsed=urlsplit(candidate)
        if parsed.scheme and parsed.scheme.lower()!="http": return None,None,False
        if parsed.username is not None or parsed.password is not None: return None,None,False
        if parsed.path not in ("","/") or parsed.query or parsed.fragment: return None,None,False
        host=parsed.hostname.lower().rstrip(".") if parsed.hostname else None
        port=parsed.port
    except ValueError:
        return None,None,False
    return host,port,True

def authorize_target(target:str,policy:Policy=Policy())->bool:
    host,port,valid=_parse_target(target)
    if not valid or host is None or port is None:
        return False
    # Exact host/port pairs prevent accidentally opening proxy or target ports
    # on every allowlisted host.
    return (host, port) in policy.target_ports

def authorize_action(target:str,action:str,count:int,policy:Policy=Policy(),
                     requests_last_minute:int=0)->tuple[bool,str]:
    if not authorize_target(target,policy): return False,"target_not_allowlisted"
    if action not in ALLOWED_ACTIONS: return False,"action_not_permitted"
    if count<0 or requests_last_minute<0: return False,"invalid_budget_state"
    if count>=policy.max_actions_per_run: return False,"run_budget_exceeded"
    if requests_last_minute>=policy.max_requests_per_minute: return False,"request_rate_budget_exceeded"
    return True,"allowed"
