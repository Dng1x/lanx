@echo off
setlocal DisableDelayedExpansion
if defined LANX_PYTHON if exist "%LANX_PYTHON%" if not exist "%LANX_PYTHON%\" goto override
python -c "import sys; sys.exit(sys.version_info[0] != 3)" >nul 2>&1
if not errorlevel 1 goto python
py -3 -c "pass" >nul 2>&1
if not errorlevel 1 goto launcher
echo Error: zig_linker.py requires Python 3. Set LANX_PYTHON to an interpreter path or make python or py -3 available on PATH. >&2
exit /b 1

:override
"%LANX_PYTHON%" "%~dp0zig_linker.py" %*
exit /b %errorlevel%

:python
python "%~dp0zig_linker.py" %*
exit /b %errorlevel%

:launcher
py -3 "%~dp0zig_linker.py" %*
exit /b %errorlevel%
