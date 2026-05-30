@echo off
:: Portable launcher — %~dp0 resolves to this batch file's own directory.
:: Teammates do not need to edit this file; update .claude\settings.json env
:: vars (OLEDUMP_DROP_FOLDER / OLEDUMP_AUDIT_LOG) for machine-specific paths.
pushd "%~dp0"
py mcp_server.py
popd
