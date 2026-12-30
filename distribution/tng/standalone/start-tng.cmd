@echo off
setlocal
rem Trust and review the local scanner package before running it.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0bin\start-tng.ps1" %*
set "HKL_EXIT=%ERRORLEVEL%"
if not "%HKL_EXIT%"=="0" pause
exit /b %HKL_EXIT%
