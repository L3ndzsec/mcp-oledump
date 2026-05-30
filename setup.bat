@echo off
setlocal EnableDelayedExpansion

echo ============================================================
echo  oledump-soc MCP Server -- Workstation Setup
echo ============================================================
echo.

:: ── 1. Detect Python by actually running it ───────────────────────────────────
::    'where' finds the Windows Store alias which looks like python.exe but opens
::    the Store instead of running Python.  We verify each candidate by executing
::    it with --version and checking exit code.
set PYTHON=
for %%C in (py python3 python python3.14 python3.13 python3.12 python3.11 python3.10 python3.9) do (
    if "!PYTHON!"=="" (
        %%C --version >nul 2>&1
        if !errorlevel! == 0 (
            set PYTHON=%%C
        )
    )
)

if "!PYTHON!"=="" (
    echo [ERROR] No working Python found.  Install Python 3.9+ and re-run.
    echo         https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [OK] Python found: !PYTHON!
!PYTHON! --version
echo.

:: ── 2. Install dependencies ──────────────────────────────────────────────────
echo [*] Installing dependencies from requirements.txt...
!PYTHON! -m pip install -r "%~dp0requirements.txt" --quiet
if !errorlevel! neq 0 (
    echo [ERROR] pip install failed.  Check your Python environment.
    pause
    exit /b 1
)
echo [OK] Dependencies installed.
echo.

:: ── 3. Drop folder path ──────────────────────────────────────────────────────
echo [*] Configure drop folder (where ZIP malware samples are placed):
set DROP_DEFAULT=C:\Temp\soc\samples
set /p DROP_FOLDER="    Path [%DROP_DEFAULT%]: "
if "!DROP_FOLDER!"=="" set DROP_FOLDER=%DROP_DEFAULT%

if not exist "!DROP_FOLDER!" (
    mkdir "!DROP_FOLDER!"
    echo [OK] Created drop folder: !DROP_FOLDER!
) else (
    echo [OK] Drop folder exists: !DROP_FOLDER!
)
echo.

:: ── 4. Audit log path ────────────────────────────────────────────────────────
echo [*] Configure audit log path:
set AUDIT_DEFAULT=C:\Temp\soc\audit.jsonl
set /p AUDIT_LOG="    Path [%AUDIT_DEFAULT%]: "
if "!AUDIT_LOG!"=="" set AUDIT_LOG=%AUDIT_DEFAULT%
echo [OK] Audit log: !AUDIT_LOG!
echo.

:: ── 5. Write run.bat from scratch ────────────────────────────────────────────
::    Write the file fresh so repeated setup runs and unusual Python names both work.
set RUN_BAT=%~dp0run.bat
(
    echo @echo off
    echo pushd "%%~dp0"
    echo !PYTHON! mcp_server.py
    echo popd
) > "!RUN_BAT!"
echo [OK] run.bat written using: !PYTHON!
echo.

:: ── 6. Register with Claude Code ─────────────────────────────────────────────
echo [*] Registering MCP server with Claude Code (project scope)...
where claude >nul 2>&1
if !errorlevel! neq 0 (
    echo [WARN] claude CLI not found on PATH.
    echo        Install Claude Code CLI then run:
    echo.
    echo        claude mcp add oledump-soc "!RUN_BAT!" --scope project ^
    echo          -e OLEDUMP_DROP_FOLDER="!DROP_FOLDER!" ^
    echo          -e OLEDUMP_AUDIT_LOG="!AUDIT_LOG!"
    echo.
    goto :skip_register
)

claude mcp add oledump-soc "!RUN_BAT!" --scope project ^
  -e OLEDUMP_DROP_FOLDER="!DROP_FOLDER!" ^
  -e OLEDUMP_AUDIT_LOG="!AUDIT_LOG!"

if !errorlevel! == 0 (
    echo [OK] MCP server registered.
) else (
    echo [WARN] Registration may have failed.  Run 'claude mcp list' to verify.
)

:skip_register
echo.

:: ── 7. Smoke test ─────────────────────────────────────────────────────────────
echo [*] Running smoke test...
!PYTHON! "%~dp0test_server.py"
if !errorlevel! == 0 (
    echo [OK] Smoke test passed.
) else (
    echo [WARN] Smoke test returned errors -- check output above.
)
echo.

:: ── Done ─────────────────────────────────────────────────────────────────────
echo ============================================================
echo  Setup complete!
echo.
echo  Next steps:
echo    1. Open Claude Code in this directory:  claude
echo    2. Approve the server when prompted (first run only)
echo    3. Confirm with:  claude mcp list
echo    4. Drop a sample: copy malware.zip "!DROP_FOLDER!"
echo ============================================================
echo.
pause
endlocal
