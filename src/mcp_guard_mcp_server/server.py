"""Minimal stdio JSON-RPC MCP server using only the Python standard library."""
import json, sys
from . import __version__
from .tools import scan_mcp_manifest, diff_mcp_tools, scan_agent_secrets, audit_mcp_policy

TOOLS=[
 {"name":"scan_mcp_manifest","annotations":{"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False},"description":"Lint MCP tools/list or mcp.json schemas for missing inputSchema, unbounded strings, risky capabilities, and prompt-injection text.","inputSchema":{"type":"object","properties":{"manifest":{"type":"object","description":"MCP tools/list result or mcp.json manifest"}},"required":["manifest"]}},
 {"name":"diff_mcp_tools","annotations":{"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False},"description":"Compare old and new MCP tools/list payloads for removed tools, newly required parameters, narrowed types, and enum changes.","inputSchema":{"type":"object","properties":{"old":{"type":"object"},"new":{"type":"object"}},"required":["old","new"]}},
 {"name":"scan_agent_secrets","annotations":{"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False},"description":"Scan configuration, prompt, or manifest text for exposed credentials; reports locations and types without logging secret values.","inputSchema":{"type":"object","properties":{"text":{"type":"string","maxLength":1000000}},"required":["text"]}},
 {"name":"audit_mcp_policy","annotations":{"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False},"description":"Evaluate MCP tools against strict allowlist, read-only, and network-egress policy; returns SARIF-style findings and remediation checklist.","inputSchema":{"type":"object","properties":{"manifest":{"type":"object"},"allowed_tools":{"type":"array","items":{"type":"string","maxLength":128}},"allow_network":{"type":"boolean"},"read_only":{"type":"boolean"}},"required":["manifest"]}}
]

def call(name,args):
    if name=="scan_mcp_manifest": return scan_mcp_manifest(args["manifest"])
    if name=="diff_mcp_tools": return diff_mcp_tools(args["old"],args["new"])
    if name=="scan_agent_secrets": return scan_agent_secrets(args["text"])
    if name=="audit_mcp_policy": return audit_mcp_policy(args["manifest"],args.get("allowed_tools"),args.get("allow_network",False),args.get("read_only",True))
    raise KeyError(name)

def handle(req):
    method=req.get("method"); ident=req.get("id")
    if method=="notifications/initialized" or method=="notifications/cancelled": return None
    if ident is None: return None
    if method=="initialize":
        result={"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":False}},"serverInfo":{"name":"mcp-guard-mcp-server","version":__version__}}
    elif method=="ping": result={}
    elif method=="tools/list": result={"tools":TOOLS}
    elif method=="tools/call":
        try:
            val=call(req.get("params",{}).get("name",""),req.get("params",{}).get("arguments",{}))
            result={"content":[{"type":"text","text":json.dumps(val,sort_keys=True)}],"structuredContent":val,"isError":False}
        except (KeyError,TypeError,ValueError) as e:
            result={"content":[{"type":"text","text":str(e)}],"isError":True}
    else: return {"jsonrpc":"2.0","id":ident,"error":{"code":-32601,"message":"Method not found"}}
    return {"jsonrpc":"2.0","id":ident,"result":result}

def main():
    for line in sys.stdin:
        try:
            req=json.loads(line); response=handle(req)
            if response is not None: print(json.dumps(response,separators=(",",":")),flush=True)
        except Exception:
            print(json.dumps({"jsonrpc":"2.0","id":None,"error":{"code":-32700,"message":"Parse error"}}),flush=True)
if __name__=="__main__": main()
