"""
OLEdump SOC MCP Server  v1.0
Secure MCP wrapper around oledump_secure.py for SOC analyst malware triage.

Security design:
  - Samples must be AES-256 ZIP files (password: infected) — raw malware never touches disk
  - Drop folder and audit log paths are machine-specific env vars in .claude/settings.json
  - oledump_secure.py runs in an isolated child process (no shell=True, 30 s timeout)
  - Every tool call is appended to an audit JSONL log
  - Only a hardcoded allowlist of oledump flags can reach the subprocess
"""

import asyncio
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

# ── Machine-specific paths ─────────────────────────────────────────────────────
# Set these in .claude/settings.json → mcpServers → oledump-soc → env
DROP_FOLDER = Path(os.environ.get('OLEDUMP_DROP_FOLDER', r'C:\Temp\soc\samples'))
AUDIT_LOG   = Path(os.environ.get('OLEDUMP_AUDIT_LOG',   r'C:\Temp\soc\audit.jsonl'))

# ── Fixed constants ────────────────────────────────────────────────────────────
OLEDUMP_SCRIPT  = Path(__file__).parent / 'oledump_secure.py'
PYTHON_EXE      = sys.executable   # resolves to whichever Python is running this server
TIMEOUT_SECONDS = 30
MAX_OUTPUT_SIZE = 5 * 1024 * 1024   # 5 MB stdout cap

# Flags the MCP layer permits — everything else is blocked at validate_flags()
ALLOWED_FLAGS = frozenset({
    '-s', '-v', '-x', '-a', '-A', '-S', '-M', '-i', '-c', '-T',
    '--trimnull', '--vbadecompressskipattributes', '--vbadecompresscorrupt',
})

# Accepts: 'a', plain digits, letter-prefixed (A1, B2), all optionally ending in c/s
_STREAM_INDEX_RE = re.compile(r'^(?:a|[A-Za-z]\d*[cs]?|\d+[cs]?)$')

RC_LABELS = {
    -1: 'timeout / error',
    0:  'not an OLE file',
    1:  'OLE — no macros found',
    2:  'OLE — MACROS DETECTED',
}


# ── Audit ──────────────────────────────────────────────────────────────────────
def write_audit(entry: dict) -> None:
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG.open('a', encoding='utf-8') as fh:
        fh.write(json.dumps(entry) + '\n')


# ── Validation ─────────────────────────────────────────────────────────────────
def validate_sample(filename: str) -> Path:
    """Resolve filename to an absolute path and assert it is safe to open."""
    # Strip any directory components supplied by the caller
    safe_name = Path(filename).name
    path = (DROP_FOLDER / safe_name).resolve()

    drop_resolved = DROP_FOLDER.resolve()
    if not str(path).startswith(str(drop_resolved)):
        raise ValueError('Path traversal denied')
    if not path.exists():
        raise FileNotFoundError(f'Sample not found: {safe_name}')
    if path.suffix.lower() != '.zip':
        raise ValueError('Only .zip samples are accepted — wrap raw samples with pyzipper first')
    return path


def enforce_single_sample(path: Path) -> str:
    """Assert the ZIP contains exactly one file; return its internal filename."""
    try:
        with zipfile.ZipFile(path, 'r') as zf:
            entries = zf.infolist()
        if len(entries) != 1:
            raise ValueError(
                f'ZIP must contain exactly one sample, found {len(entries)}'
            )
        return entries[0].filename
    except zipfile.BadZipFile:
        raise ValueError('Not a valid ZIP archive')


def validate_flags(flags: list) -> list:
    """Verify every flag in the list is in ALLOWED_FLAGS; validate -s argument."""
    clean = []
    i = 0
    while i < len(flags):
        flag = flags[i]
        if flag not in ALLOWED_FLAGS:
            raise ValueError(f'Flag not permitted: {flag}')
        clean.append(flag)
        if flag == '-s':
            i += 1
            if i >= len(flags):
                raise ValueError('-s requires a stream index argument')
            val = flags[i]
            if not _STREAM_INDEX_RE.match(val):
                raise ValueError(f'Invalid stream index: {val}')
            clean.append(val)
        i += 1
    return clean


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


# ── Subprocess execution ───────────────────────────────────────────────────────
def run_oledump(path: Path, flags: list) -> tuple:
    """
    Execute oledump_secure.py in an isolated child process.
    Returns (stdout, stderr, returncode).
    shell=False prevents shell injection; timeout kills hung parsers.
    """
    cmd = [PYTHON_EXE, str(OLEDUMP_SCRIPT)] + flags + [str(path)]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            text=True,
            shell=False,
            stdin=subprocess.DEVNULL,   # don't inherit MCP's stdio pipe
        )
        return (
            proc.stdout[:MAX_OUTPUT_SIZE],
            proc.stderr[:MAX_OUTPUT_SIZE],
            proc.returncode,
        )
    except subprocess.TimeoutExpired:
        return ('', f'Analysis killed: exceeded {TIMEOUT_SECONDS}s timeout', -1)


def format_result(stdout: str, stderr: str, rc: int) -> str:
    parts = []
    if stdout.strip():
        parts.append(stdout)
    if stderr.strip():
        parts.append(f'[stderr]\n{stderr}')
    parts.append(f'\n[exit {rc} — {RC_LABELS.get(rc, str(rc))}]')
    return '\n'.join(parts)


# ── MCP server ─────────────────────────────────────────────────────────────────
server = Server('oledump-soc')


@server.list_tools()
async def list_tools() -> list:
    return [
        types.Tool(
            name='list_samples',
            description='List ZIP samples available in the drop folder.',
            inputSchema={
                'type': 'object',
                'properties': {},
                'required': [],
            },
        ),
        types.Tool(
            name='list_streams',
            description=(
                'List all OLE streams in a sample with macro indicators. '
                'M = macro with code | m = attributes only | E = corrupt | '
                '! = unusual macro | O = embedded object'
            ),
            inputSchema={
                'type': 'object',
                'properties': {
                    'filename': {
                        'type': 'string',
                        'description': 'ZIP filename inside the drop folder (e.g. invoice.zip)',
                    },
                },
                'required': ['filename'],
            },
        ),
        types.Tool(
            name='analyze_stream',
            description=(
                'Dump or decompress a specific OLE stream. '
                'Use list_streams first to find stream indices and macro indicators.'
            ),
            inputSchema={
                'type': 'object',
                'properties': {
                    'filename': {
                        'type': 'string',
                        'description': 'ZIP filename inside the drop folder',
                    },
                    'stream_index': {
                        'type': 'string',
                        'description': (
                            'Stream number from list_streams (e.g. "7"), '
                            '"a" for all streams, '
                            'or number suffixed with c/s to select compiled/source part'
                        ),
                    },
                    'output_format': {
                        'type': 'string',
                        'enum': ['vba', 'hex', 'ascii', 'strings', 'info'],
                        'description': (
                            'vba = decompress VBA macro source | '
                            'hex = hex dump | '
                            'ascii = ASCII dump | '
                            'strings = extract printable strings | '
                            'info = embedded object metadata (use with O streams)'
                        ),
                    },
                    'skip_attributes': {
                        'type': 'boolean',
                        'description': 'Strip VBA Attribute header lines — shows only executable code (vba format)',
                        'default': False,
                    },
                    'allow_corrupt': {
                        'type': 'boolean',
                        'description': 'Return partial output when VBA decompression fails partway (vba format)',
                        'default': False,
                    },
                    'trim_null': {
                        'type': 'boolean',
                        'description': 'Truncate output at the first null byte',
                        'default': False,
                    },
                    'head_tail': {
                        'type': 'boolean',
                        'description': 'Truncate to first 10 and last 10 lines (useful for large streams)',
                        'default': False,
                    },
                },
                'required': ['filename', 'stream_index', 'output_format'],
            },
        ),
        types.Tool(
            name='get_metadata',
            description=(
                'Read OLE document metadata: author, last saved by, '
                'timestamps, codepage, creating application, security flags.'
            ),
            inputSchema={
                'type': 'object',
                'properties': {
                    'filename': {
                        'type': 'string',
                        'description': 'ZIP filename inside the drop folder',
                    },
                },
                'required': ['filename'],
            },
        ),
        types.Tool(
            name='get_stream_hashes',
            description='Return the MD5 hash of every stream for IOC extraction and deduplication.',
            inputSchema={
                'type': 'object',
                'properties': {
                    'filename': {
                        'type': 'string',
                        'description': 'ZIP filename inside the drop folder',
                    },
                },
                'required': ['filename'],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list:
    timestamp = datetime.datetime.utcnow().isoformat() + 'Z'
    audit: dict = {
        'timestamp': timestamp,
        'tool':      name,
        'arguments': arguments,
        'result':    None,
        'error':     None,
    }

    try:
        text = await _dispatch(name, arguments, audit)
        audit['result'] = 'success'
    except Exception as exc:
        audit['error'] = str(exc)
        write_audit(audit)
        return [types.TextContent(type='text', text=f'Error: {exc}')]

    write_audit(audit)
    return [types.TextContent(type='text', text=text)]


async def _dispatch(name: str, args: dict, audit: dict) -> str:

    # ── list_samples ───────────────────────────────────────────────────────────
    if name == 'list_samples':
        DROP_FOLDER.mkdir(parents=True, exist_ok=True)
        zips = sorted(DROP_FOLDER.glob('*.zip'))
        if not zips:
            return f'No ZIP samples found in {DROP_FOLDER}'
        lines = [f'Samples in {DROP_FOLDER}:\n']
        for z in zips:
            lines.append(f'  {z.name:<40}  {z.stat().st_size // 1024} KB')
        return '\n'.join(lines)

    # ── list_streams ───────────────────────────────────────────────────────────
    if name == 'list_streams':
        path = validate_sample(args['filename'])
        audit['file_sha256']       = sha256_file(path)
        audit['sample_inside_zip'] = enforce_single_sample(path)
        audit['flags']             = []
        stdout, stderr, rc         = run_oledump(path, [])
        audit['exit_code']         = rc
        return format_result(stdout, stderr, rc)

    # ── analyze_stream ─────────────────────────────────────────────────────────
    if name == 'analyze_stream':
        path         = validate_sample(args['filename'])
        stream_index = str(args['stream_index'])
        fmt          = args.get('output_format', 'ascii')

        audit['file_sha256']       = sha256_file(path)
        audit['sample_inside_zip'] = enforce_single_sample(path)

        fmt_flag = {
            'vba':     '-v',
            'hex':     '-x',
            'ascii':   '-a',
            'strings': '-S',
            'info':    '-i',
        }
        if fmt not in fmt_flag:
            raise ValueError(f'Unknown output_format: {fmt}')

        flags = ['-s', stream_index, fmt_flag[fmt]]

        if fmt == 'vba' and args.get('skip_attributes'):
            flags.append('--vbadecompressskipattributes')
        if fmt == 'vba' and args.get('allow_corrupt'):
            flags.append('--vbadecompresscorrupt')
        if args.get('trim_null'):
            flags.append('--trimnull')
        if args.get('head_tail'):
            flags.append('-T')

        audit['flags']     = validate_flags(flags)
        stdout, stderr, rc = run_oledump(path, audit['flags'])
        audit['exit_code'] = rc
        return format_result(stdout, stderr, rc)

    # ── get_metadata ───────────────────────────────────────────────────────────
    if name == 'get_metadata':
        path = validate_sample(args['filename'])
        audit['file_sha256']       = sha256_file(path)
        audit['sample_inside_zip'] = enforce_single_sample(path)
        audit['flags']             = ['-M']
        stdout, stderr, rc         = run_oledump(path, ['-M'])
        audit['exit_code']         = rc
        return format_result(stdout, stderr, rc)

    # ── get_stream_hashes ──────────────────────────────────────────────────────
    if name == 'get_stream_hashes':
        path = validate_sample(args['filename'])
        audit['file_sha256']       = sha256_file(path)
        audit['sample_inside_zip'] = enforce_single_sample(path)
        audit['flags']             = ['-c']
        stdout, stderr, rc         = run_oledump(path, ['-c'])
        audit['exit_code']         = rc
        return format_result(stdout, stderr, rc)

    raise ValueError(f'Unknown tool: {name}')


# ── Entry point ────────────────────────────────────────────────────────────────
async def main() -> None:
    DROP_FOLDER.mkdir(parents=True, exist_ok=True)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == '__main__':
    asyncio.run(main())
