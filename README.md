# mcp-oledump

A security-hardened **MCP (Model Context Protocol) server** that wraps `oledump_secure.py` for SOC analyst malware triage. Analysts interact with Claude to analyze OLE-based malicious documents (`.xls`, `.doc`, `.xlsm`, etc.) stored as AES-encrypted ZIP files in a locked drop folder.

Works with both **Claude Code CLI** and **Claude Desktop**.

---

## What it does

You drop a password-protected ZIP containing a suspicious Office document into a folder, then ask Claude to analyze it — no manual command-line work needed. Claude calls the MCP tools, which safely shell out to a hardened fork of Didier Stevens' `oledump.py`, and returns results directly in the conversation.

```
Analyst → Claude → MCP tool call
                     → mcp_server.py  (validates path, flags, ZIP structure)
                     → oledump_secure.py  (isolated subprocess, 30 s timeout)
                     → result + JSONL audit entry returned to Claude
```

---

## Architecture

```
mcp_server.py          ← MCP server: input validation, subprocess execution, audit log
oledump_secure.py      ← Hardened fork of oledump.py (exec/plugin/decoder loading removed)
run.bat                ← Portable launcher (uses %~dp0 — teammates never edit this)
setup.bat              ← One-time workstation setup: pip install, folder creation, MCP registration
.mcp.json              ← Project-scoped MCP registration (committed, shared via git)
requirements.txt
```

---

## Quick Start

```powershell
git clone https://github.com/L3ndzsec/mcp-oledump
cd mcp-oledump
setup.bat
```

`setup.bat` handles everything:
- Detects Python
- Runs `pip install -r requirements.txt`
- Prompts for your drop folder and audit log paths
- Writes `run.bat` with the right Python command
- Registers the MCP server with Claude Code (`claude mcp add`)
- Runs a smoke test

After setup, open Claude Code inside this directory and confirm registration:

```bash
claude mcp list
```

---

## MCP Tools

| Tool | Purpose |
|---|---|
| `list_samples` | Lists `.zip` files in your drop folder |
| `list_streams` | OLE stream listing with M/m/E/!/O macro indicators |
| `analyze_stream` | Decompress VBA, hex/ASCII dump, strings, embedded object info |
| `get_metadata` | Author, timestamps, codepage, creating application |
| `get_stream_hashes` | MD5 per stream for IOC extraction and deduplication |

### Stream indicators

| Indicator | Meaning |
|---|---|
| `M` | VBA macro with real code — **primary triage target** |
| `m` | VBA macro, attributes/options only — usually benign |
| `E` | Corrupt VBA (use `allow_corrupt=true`) |
| `!` | VBA module without expected attributes — suspicious |
| `O` | OLE10Native embedded object (use `info` format) |
| `.` | Storage (folder node) |
| `R` | Root entry |

### oledump exit codes

| Code | Meaning |
|---|---|
| `2` | OLE file **with macros** — primary alert signal |
| `1` | OLE file, no macros |
| `0` | Not an OLE file |
| `-1` | Error or 30-second timeout |

---

## Drop Folder Convention

- Path configured via `OLEDUMP_DROP_FOLDER` env var (default: `C:\Temp\soc\samples`)
- Only `.zip` files accepted — raw malware is never written to disk
- Each ZIP must contain **exactly one** sample
- ZIP password is always `infected` (hardcoded, not caller-controlled)

Package samples with `pyzipper` + AES-256:

```python
import pyzipper
with pyzipper.AESZipFile('sample.zip', 'w',
                          compression=pyzipper.ZIP_DEFLATED,
                          encryption=pyzipper.WZ_AES) as zf:
    zf.setpassword(b'infected')
    zf.write('malicious.xls')
```

---

## Sharing With Teammates

The `.mcp.json` at the repo root registers the MCP server automatically when Claude Code is opened in this directory. Teammates only need to edit **two values** in `.mcp.json`:

```json
{
  "mcpServers": {
    "oledump-soc": {
      "type": "stdio",
      "command": "C:\\their\\path\\to\\mcp-oledump\\run.bat",
      "env": {
        "OLEDUMP_DROP_FOLDER": "C:\\their\\drop\\folder",
        "OLEDUMP_AUDIT_LOG":   "C:\\their\\audit\\path\\audit.jsonl"
      }
    }
  }
}
```

Or they can re-run `setup.bat` and it handles everything automatically.

### Claude Desktop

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

---

## Security Model

| Control | Location | Purpose |
|---|---|---|
| `exec()` / plugin / decoder loading removed | `oledump_secure.py` | Eliminates RCE surface from upstream oledump.py |
| `MALWARE_PASSWORD` hardcoded, no CLI override | `oledump_secure.py` | Caller cannot change the ZIP password |
| `MAX_DECOMPRESSED_SIZE = 50 MB` | `oledump_secure.py` | Decompression bomb protection |
| `.zip` enforced + path resolves inside drop folder | `mcp_server.py` | Prevents path traversal, keeps raw malware off disk |
| Single sample per ZIP | `mcp_server.py` | Prevents multi-payload confusion |
| `ALLOWED_FLAGS` allowlist | `mcp_server.py` | Blocks `-p -D -y --password` and all other dangerous flags |
| `subprocess.run(..., timeout=30, shell=False)` | `mcp_server.py` | Kills hung parsers; prevents shell injection |
| `stdin=DEVNULL` | `mcp_server.py` | Isolates subprocess from MCP's stdio pipe |

### What was removed from oledump.py

- `cPluginParent`, `cPluginParentOle`, all plugin/decoder loading (`AddPlugin`, `LoadPlugins`, `AddDecoder`, `LoadDecoders`)
- Plugin/decoder invocation inside `OLESub()` and `OLEDump()`
- `--password`, `-p`, `--plugindir`, `--pluginoptions`, `-D`, `--decoderdir`, `--decoderoptions` CLI flags
- Directory-walk branch in `YARACompile()`

---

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

---

## Requirements

- Python 3.9+
- Claude Code CLI (for project-scoped MCP registration)
- Windows (batch launcher; the Python code is cross-platform)

```
mcp>=1.0.0
olefile>=0.47
pyzipper>=0.3.6
oletools>=0.60
```

---

## Credits

`oledump_secure.py` is a hardened fork of [oledump.py](https://github.com/DidierStevens/DidierStevensSuite) by Didier Stevens. Plugin and decoder loading removed for SOC deployment safety.
