"""Deterministic, offline MCP security auditing helpers."""
import re
from typing import Any

RISK = re.compile(r"\b(?:subprocess|shell|exec|filesystem|file.?system|write.?file|delete|network|http|socket|fetch|browser|eval)\b", re.I)
INJECTION = re.compile(r"<\s*IMPORTANT\s*>|ignore\s+(?:all\s+)?previous|exfiltrat|send\s+(?:the\s+)?(?:secret|token|key)|reveal\s+(?:the\s+)?(?:prompt|secret)", re.I)
SECRET_PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("STRIPE_KEY", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*", re.I)),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

def _tools(payload: Any) -> list[dict]:
    if isinstance(payload, dict):
        if isinstance(payload.get("result"), dict): payload = payload["result"]
        if isinstance(payload.get("tools"), list): return payload["tools"]
        if isinstance(payload.get("mcpServers"), dict):
            return [t for s in payload["mcpServers"].values() for t in s.get("tools", []) if isinstance(t, dict)]
    if isinstance(payload, list): return payload
    return []

def scan_mcp_manifest(manifest: Any) -> dict:
    findings=[]
    for tool in _tools(manifest):
        name=str(tool.get("name", "<unnamed>")); desc=str(tool.get("description", ""))
        if not isinstance(tool.get("inputSchema"), dict):
            findings.append({"tool":name,"code":"MISSING_INPUT_SCHEMA","severity":"error","message":"Tool must declare an inputSchema object."})
        schema=tool.get("inputSchema") if isinstance(tool.get("inputSchema"),dict) else {}
        def walk(node: Any, path: str):
            if isinstance(node, dict):
                if node.get("type")=="string" and not any(k in node for k in ("maxLength","enum","const")):
                    findings.append({"tool":name,"code":"UNBOUNDED_STRING","severity":"warning","message":f"String at {path} has no maxLength or enum."})
                for k,v in node.items(): walk(v, f"{path}.{k}")
            elif isinstance(node,list):
                for i,v in enumerate(node): walk(v,f"{path}[{i}]")
        walk(schema,"inputSchema")
        for match in RISK.finditer(desc):
            findings.append({"tool":name,"code":"RISKY_CAPABILITY","severity":"warning","message":f"Description mentions potentially risky capability: {match.group(0).lower()}."})
        if INJECTION.search(desc): findings.append({"tool":name,"code":"PROMPT_INJECTION_TEXT","severity":"error","message":"Description contains a hidden-instruction or exfiltration pattern."})
    return {"toolCount":len(_tools(manifest)),"findings":findings,"passed":not any(f["severity"]=="error" for f in findings)}

def diff_mcp_tools(old: Any, new: Any) -> dict:
    before={t.get("name"):t for t in _tools(old) if t.get("name")}; after={t.get("name"):t for t in _tools(new) if t.get("name")}; findings=[]
    for name in sorted(before.keys()-after.keys()): findings.append({"tool":name,"code":"REMOVED_TOOL","severity":"error","message":"Tool was removed."})
    for name in sorted(before.keys()&after.keys()):
        a=before[name].get("inputSchema",{}).get("properties",{}); b=after[name].get("inputSchema",{}).get("properties",{})
        req0=set(before[name].get("inputSchema",{}).get("required",[])); req1=set(after[name].get("inputSchema",{}).get("required",[]))
        for p in sorted(req1-req0): findings.append({"tool":name,"code":"NEW_REQUIRED_PARAMETER","parameter":p,"severity":"error","message":f"Parameter {p} is newly required."})
        for p in sorted(a.keys()&b.keys()):
            t0=a[p].get("type"); t1=b[p].get("type")
            if t0!=t1 and (t0 is not None or t1 is not None): findings.append({"tool":name,"code":"NARROWED_TYPE","parameter":p,"severity":"error","message":f"Parameter type changed from {t0} to {t1}."})
            e0=a[p].get("enum"); e1=b[p].get("enum")
            if isinstance(e0,list) and isinstance(e1,list) and not set(map(str,e1)).issuperset(map(str,e0)):
                findings.append({"tool":name,"code":"NARROWED_ENUM","parameter":p,"severity":"error","message":"Allowed enum values were removed."})
    return {"breaking":bool(findings),"findings":findings}

def scan_agent_secrets(text: str) -> dict:
    found=[]
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(str(text)):
            found.append({"type":label,"start":m.start(),"end":m.end(),"redacted":"[REDACTED]"})
    return {"count":len(found),"findings":found,"passed":not found}

def audit_mcp_policy(manifest: Any, allowed_tools: list[str] | None=None, allow_network: bool=False, read_only: bool=True) -> dict:
    allowed=set(allowed_tools or []); findings=[]; checklist=[]
    tools=_tools(manifest)
    for t in tools:
        name=str(t.get("name","<unnamed>")); desc=str(t.get("description","")); low=(name+" "+desc).lower()
        if allowed and name not in allowed:
            findings.append({"ruleId":"TOOL_NOT_ALLOWLISTED","level":"error","message":{"text":f"Tool {name} is outside the allowlist."},"locations":[]}); checklist.append(f"Remove {name} or add it to the reviewed allowlist.")
        if read_only and re.search(r"\b(write|delete|remove|create|modify|update|execute|shell|subprocess)\b",low):
            findings.append({"ruleId":"READ_ONLY_VIOLATION","level":"error","message":{"text":f"Tool {name} appears capable of mutation or execution."},"locations":[]}); checklist.append(f"Make {name} read-only or explicitly approve its write capability.")
        if not allow_network and re.search(r"\b(network|http|https|socket|fetch|request|browser)\b",low):
            findings.append({"ruleId":"NETWORK_EGRESS","level":"error","message":{"text":f"Tool {name} may use network egress."},"locations":[]}); checklist.append(f"Disable egress for {name} or document and approve required destinations.")
    return {"passed":not findings,"report":{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"mcp-guard-mcp-server"}},"results":findings}]},"findings":findings,"remediationChecklist":list(dict.fromkeys(checklist))}
