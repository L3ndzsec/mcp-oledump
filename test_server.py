"""
Quick smoke-test for the oledump-soc MCP server.
Simulates the MCP client handshake over stdio and prints the server responses.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent

env = os.environ.copy()
env['OLEDUMP_DROP_FOLDER'] = r'C:\Temp\soc\samples'
env['OLEDUMP_AUDIT_LOG']   = r'C:\Temp\soc\audit.jsonl'

proc = subprocess.Popen(
    [sys.executable, str(HERE / 'mcp_server.py')],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env=env,
    text=True,
    bufsize=1,
)

def send(msg: dict):
    line = json.dumps(msg) + '\n'
    proc.stdin.write(line)
    proc.stdin.flush()

def recv() -> dict | None:
    line = proc.stdout.readline()
    if not line:
        return None
    return json.loads(line.strip())

# ── 1. initialize ──────────────────────────────────────────────────────────────
print('[>] sending initialize...')
send({
    'jsonrpc': '2.0',
    'id': 1,
    'method': 'initialize',
    'params': {
        'protocolVersion': '2024-11-05',
        'capabilities': {},
        'clientInfo': {'name': 'smoke-test', 'version': '1.0'},
    },
})

resp = recv()
if resp:
    print(f'[<] initialize response:')
    print(f"   serverInfo : {resp.get('result', {}).get('serverInfo', {})}")
    print(f"   protocolVer: {resp.get('result', {}).get('protocolVersion', '')}")
else:
    print('ERROR: no response to initialize')
    proc.terminate()
    sys.exit(1)

# ── 2. initialized notification ────────────────────────────────────────────────
send({'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}})
print('[>] sent initialized notification')

# ── 3. tools/list ─────────────────────────────────────────────────────────────
print('[>] sending tools/list...')
send({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})

resp = recv()
if resp:
    tools = resp.get('result', {}).get('tools', [])
    print(f'[<] tools/list response: {len(tools)} tools registered')
    for t in tools:
        print(f"   • {t['name']:<22} {t['description'][:60]}")
else:
    print('ERROR: no response to tools/list')
    proc.terminate()
    sys.exit(1)

# ── 4. call list_samples tool ─────────────────────────────────────────────────
print('\n[>] calling tool: list_samples...')
send({
    'jsonrpc': '2.0',
    'id': 3,
    'method': 'tools/call',
    'params': {'name': 'list_samples', 'arguments': {}},
})

resp = recv()
if resp:
    content = resp.get('result', {}).get('content', [])
    text = content[0].get('text', '') if content else ''
    print(f'[<] list_samples response:\n   {text}')
else:
    print('ERROR: no response to list_samples')

# ── Done ───────────────────────────────────────────────────────────────────────
proc.stdin.close()
time.sleep(0.5)
proc.terminate()

stderr = proc.stderr.read()
if stderr.strip():
    print(f'\n[server stderr]\n{stderr}')

print('\nAll tests passed.' if resp else '\nSome tests failed.')
