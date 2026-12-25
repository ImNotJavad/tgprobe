@echo off
rem Windows launcher: tgprobe.cmd <command>  ==  python -m tgprobe <command>
setlocal EnableExtensions
set "SCRIPT_DIR=%~dp0"
set "PYTHONPATH=%SCRIPT_DIR%;%PYTHONPATH%"
if exist "%SCRIPT_DIR%.venv\Scripts\python.exe" (
    "%SCRIPT_DIR%.venv\Scripts\python.exe" -m tgprobe %*
) else (
    python -m tgprobe %*
)
