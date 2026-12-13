"""Minimal stdio JSON-RPC MCP server using only the Python standard library."""
import json, sys
from . import __version__
from .tools import scan_mcp_manifest, diff_mcp_tools, scan_agent_secrets, audit_mcp_policy

TOOLS = [
    {
        "name": "scan_mcp_manifest",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Lint a single MCP tool catalog for missing schemas, unbounded strings, risky capabilities and suspicious instructions in descriptions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {
                    "type": "object",
                    "description": "MCP tools/list result or manifest containing tool definitions.",
                    "examples": [
                        {
                            "tools": [
                                {
                                    "name": "lookup",
                                    "description": "Read a local note.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        }
                    ],
                }
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "diff_mcp_tools",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Compare two MCP catalogs for client compatibility. Report removed tools, newly required parameters, narrowed types and enum changes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old": {
                    "type": "object",
                    "description": "Previously published tools/list result used by existing clients.",
                    "examples": [
                        {
                            "tools": [
                                {
                                    "name": "lookup",
                                    "description": "Read a local note.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        }
                    ],
                },
                "new": {
                    "type": "object",
                    "description": "Proposed tools/list result to check against the old catalog.",
                    "examples": [{"tools": []}],
                },
            },
            "required": ["old", "new"],
        },
    },
    {
        "name": "scan_agent_secrets",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Review configuration, prompt or manifest text locally for possible exposed credentials. Returns finding types and locations without echoing matched values.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "maxLength": 1000000,
                    "description": "Plain text to review. Pass the content directly, without a file path.",
                    "examples": ["mode = offline"],
                }
            },
            "required": ["text"],
        },
    },
    {
        "name": "audit_mcp_policy",
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "description": "Check a tool catalog against local allowlist, read-only and network rules. Return policy findings and a remediation checklist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {
                    "type": "object",
                    "description": "Tool definitions to evaluate against the supplied policy.",
                    "examples": [
                        {
                            "tools": [
                                {
                                    "name": "lookup",
                                    "description": "Read a local note.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        }
                    ],
                },
                "allowed_tools": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "maxLength": 128,
                        "description": "Exact tool name from the catalog.",
                        "examples": ["lookup"],
                    },
                    "description": "Permit only these tool names. An empty or omitted list disables name filtering.",
                    "examples": [["lookup"]],
                },
                "allow_network": {
                    "type": "boolean",
                    "description": "Set true to permit network capabilities. Defaults to false.",
                    "examples": [False],
                },
                "read_only": {
                    "type": "boolean",
                    "description": "Set true to flag write capabilities. Defaults to true.",
                    "examples": [True],
                },
            },
            "required": ["manifest"],
        },
    },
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
