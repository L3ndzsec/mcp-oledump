# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Purpose

A security-hardened MCP (Model Context Protocol) server that wraps `oledump_secure.py` for SOC analyst
malware triage. Analysts interact with Claude to analyze OLE-based malicious documents (`.xls`, `.doc`,
`.xlsm`, etc.) stored as AES-encrypted ZIP files in a locked drop folder. Works in both Claude Desktop
and Claude Code CLI. Designed to be shareable across a SOC team with per-machine path configuration.

## Architecture

```
mcp_server.py          ← MCP server — validates input, runs oledump in subprocess, writes audit log
oledump_secure.py      ← Hardened fork of oledump.py by Didier Stevens (security mods applied)
run.bat                ← Portable launcher (uses %~dp0; teammates never need to edit this)
.claude/settings.json  ← Project-scoped MCP registration (shared) + per-machine env vars (edit these)
requirements.txt
```

### Data Flow

```
Claude → MCP tool call
  → mcp_server.py  validates: ZIP path inside drop folder, single sample, flag allowlist
  → subprocess.run(oledump_secure.py, timeout=30s)   ← isolated child process, no shell=True
  → stdout/stderr captured, capped at 5 MB
  → JSONL audit entry appended to OLEDUMP_AUDIT_LOG
  → text result returned to Claude
```

`oledump_secure.py` is never called directly by analysts — only through the MCP server.

## Setup (First Time)

```powershell
git clone https://github.com/yourteam/mcp-oledump   # private repo
cd mcp-oledump
setup.bat
```

`setup.bat` handles everything: pip install, drop folder creation, Python detection,
and `claude mcp add` registration. Teammates only need to answer two path prompts.

## Sharing With Teammates

The file that registers the MCP server is **`.mcp.json`** in the project root — Claude Code uses this
automatically when opened in this directory. Teammates need to edit two things in `.mcp.json`:

```json
{
  "mcpServers": {
    "oledump-soc": {
      "type": "stdio",
      "command": "C:\\their\\path\\to\\mcp-oledump\\run.bat",
      "args": [],
      "env": {
        "OLEDUMP_DROP_FOLDER": "C:\\their\\drop\\folder",
        "OLEDUMP_AUDIT_LOG":   "C:\\their\\audit\\path\\audit.jsonl"
      }
    }
  }
}
```

1. `command` — absolute path to `run.bat` on their machine
2. `OLEDUMP_DROP_FOLDER` / `OLEDUMP_AUDIT_LOG` — their local paths

Or teammates can re-register using `claude mcp add` from inside the project directory:
```powershell
claude mcp add oledump-soc "C:\their\path\run.bat" --scope project `
  -e OLEDUMP_DROP_FOLDER="C:\their\samples" `
  -e OLEDUMP_AUDIT_LOG="C:\their\audit.jsonl"
```

### Claude Desktop (additional registration)

Add to `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "oledump-soc": {
      "command": "C:\\path\\to\\mcp-oledump\\run.bat",
      "env": {
        "OLEDUMP_DROP_FOLDER": "C:\\Temp\\soc\\samples",
        "OLEDUMP_AUDIT_LOG":   "C:\\Temp\\soc\\audit.jsonl"
      }
    }
  }
}
```

### Confirm registration

```bash
claude mcp list
```

## Drop Folder Convention

- Path configured via `OLEDUMP_DROP_FOLDER` env var (default: `C:\Temp\soc\samples`)
- Only `.zip` files accepted — raw malware is never written to disk
- Each ZIP must contain **exactly one** sample
- ZIP password is always `infected` (hardcoded in `oledump_secure.py`, not caller-controlled)
- Package samples with `pyzipper` + AES-256 (preferred over ZipCrypto):

```python
import pyzipper
with pyzipper.AESZipFile('sample.zip', 'w',
                          compression=pyzipper.ZIP_DEFLATED,
                          encryption=pyzipper.WZ_AES) as zf:
    zf.setpassword(b'infected')
    zf.write('malicious.xls')
```

## MCP Tools

| Tool | oledump flags | Purpose |
|---|---|---|
| `list_samples` | — | Lists `.zip` files in drop folder |
| `list_streams` | *(none)* | OLE stream listing with M/m/E/!/O indicators |
| `analyze_stream` | `-s -v/-x/-a/-S/-i` | Decompress VBA, hex/ASCII dump, strings, embedded object info |
| `get_metadata` | `-M` | Author, timestamps, codepage, creating application |
| `get_stream_hashes` | `-c` | MD5 per stream for IOC extraction |

`analyze_stream` options: `skip_attributes`, `allow_corrupt`, `trim_null`, `head_tail`.

## Stream Indicators (oledump)

| Indicator | Meaning |
|---|---|
| `M` | VBA macro with real code — **primary triage target** |
| `m` | VBA macro, attributes/options only — usually benign |
| `E` | Corrupt VBA (use `allow_corrupt=true`) |
| `!` | VBA module without expected attributes — suspicious |
| `O` | OLE10Native embedded object (use `info` format) |
| `.` | Storage (folder node) |
| `R` | Root entry |

## Security Constraints — Do Not Remove

| Control | Where | Reason |
|---|---|---|
| `exec()` plugin/decoder loading removed | `oledump_secure.py` | Eliminates RCE surface |
| `MALWARE_PASSWORD` hardcoded, no CLI override | `oledump_secure.py` | Caller cannot change the password |
| `MAX_DECOMPRESSED_SIZE = 50 MB` | `oledump_secure.py` | Decompression bomb protection |
| `.zip` enforced + path resolves inside drop folder | `mcp_server.py` | No path traversal, no raw malware on disk |
| Single sample per ZIP | `mcp_server.py` | Prevents multi-payload confusion |
| `ALLOWED_FLAGS` allowlist | `mcp_server.py` | Blocks `-p -D -y --password` and all other dangerous flags |
| `subprocess.run(..., timeout=30, shell=False)` | `mcp_server.py` | Kills hung parsers; prevents shell injection |

## oledump_secure.py — What Was Changed

**Removed from Didier Stevens' original `oledump.py`:**
- `cPluginParent`, `cPluginParentOle` classes
- `AddPlugin()`, `GetScriptPath()`, `LoadPlugins()`
- `AddDecoder()`, `LoadDecoders()`
- Plugin/decoder invocation inside `OLESub()` and `OLEDump()`
- `--password`, `-p`, `--plugindir`, `--pluginoptions`, `-D`, `--decoderdir`, `--decoderoptions` CLI options
- Directory-walk branch in `YARACompile()` (YARA not exposed via MCP)

**Modified:**
- `Decompress()` — exits early if decompressed output exceeds `MAX_DECOMPRESSED_SIZE`
- `HeuristicZlibDecompress()` — uses `decompressobj.decompress(data, MAX_DECOMPRESSED_SIZE)`

**Kept but unreachable via MCP:** `cIdentity`, `DecodeFunction`, `cDecoderParent`, `YARACompile`.

## Audit Log

Every tool call appends one line to `OLEDUMP_AUDIT_LOG`:

```json
{
  "timestamp": "2026-05-30T08:42:00Z",
  "tool": "analyze_stream",
  "arguments": {"filename": "invoice.zip", "stream_index": "7", "output_format": "vba"},
  "file_sha256": "d4e5f6...",
  "sample_inside_zip": "invoice.xls",
  "flags": ["-s", "7", "-v"],
  "exit_code": 2,
  "result": "success",
  "error": null
}
```

## oledump Return Codes

| Code | Meaning |
|---|---|
| `2` | OLE file **with macros** — primary alert signal |
| `1` | OLE file, no macros |
| `0` | Not an OLE file |
| `-1` | Error or 30-second timeout |

## Setup

```powershell
pip install -r requirements.txt
New-Item -ItemType Directory -Force -Path C:\Temp\soc\samples
```

Confirm server is registered in Claude Code:
```bash
claude mcp list
```
