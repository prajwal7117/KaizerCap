@echo off
setlocal EnableExtensions
title KaizerCap
cd /d "%~dp0"

rem ------------------------------------------------------------------ flags
if /i "%~1"=="--install-npcap" set "KAIZERCAP_INSTALL_NPCAP=1"
if /i "%~2"=="--install-npcap" set "KAIZERCAP_INSTALL_NPCAP=1"

rem ------------------------------------------------------------------ elevate
if /i "%~1"=="--no-elevate" goto run
if defined KAIZERCAP_NO_ELEVATE goto run
fltmc >nul 2>&1
if not errorlevel 1 goto run

echo KaizerCap needs Administrator to capture and redirect traffic.
echo Requesting elevation...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath '%~f0' -Verb RunAs } catch { exit 1 }"
if errorlevel 1 (
  echo.
  echo Elevation was cancelled. The app will still open, but capture and
  echo interception stay limited.
  pause
  goto run
)
exit /b

:run
rem ------------------------------------------------------------------ python
set "PYEXE="
set "PYARGS="
set "PYW="

where python.exe >nul 2>&1
if not errorlevel 1 set "PYEXE=python.exe"
if not defined PYEXE (
  where py.exe >nul 2>&1
  if not errorlevel 1 (
    set "PYEXE=py.exe"
    set "PYARGS=-3"
  )
)
if not defined PYEXE (
  echo.
  echo Python 3 was not found on PATH.
  echo Install it from https://www.python.org/downloads/ and tick
  echo "Add python.exe to PATH", then run this launcher again.
  pause
  exit /b 1
)
where pythonw.exe >nul 2>&1
if not errorlevel 1 set "PYW=pythonw.exe"

rem ------------------------------------------------------------------ packages
%PYEXE% %PYARGS% -c "import scapy, PIL, tkinter, cryptography" >nul 2>&1
if errorlevel 1 (
  echo Installing required packages...
  %PYEXE% %PYARGS% -m pip install --upgrade pip
  %PYEXE% %PYARGS% -m pip install -r requirements.txt
)

rem ------------------------------------------------------------------ npcap
if defined KAIZERCAP_INSTALL_NPCAP goto npcap_install
if exist "%SystemRoot%\System32\Npcap\wpcap.dll" goto launch
if exist "%SystemRoot%\System32\wpcap.dll" goto launch
if exist "tools\.npcap-prompted" goto launch
echo.
echo Npcap is the free packet capture driver from npcap.com.
echo KaizerCap needs it for live capture and ARP interception.
choice /c YN /m "Download and install Npcap now"
if errorlevel 2 goto npcap_skip

:npcap_install
echo.
echo Downloading and installing Npcap (accept the UAC prompt if it appears)...
%PYEXE% %PYARGS% run.py --no-elevate --install-npcap
if errorlevel 1 (
  echo.
  echo Npcap was not installed. Install it manually from https://npcap.com
  echo or retry with: KaizerCap.cmd --install-npcap
)
if defined KAIZERCAP_INSTALL_NPCAP (
  pause
  exit /b 0
)
goto launch

:npcap_skip
if not exist "tools" mkdir "tools" >nul 2>&1
echo prompted> "tools\.npcap-prompted"
echo Continuing without Npcap - KaizerCap will open in limited mode.
goto launch

:launch
rem ------------------------------------------------------------------ launch
echo Starting KaizerCap...
if defined PYW (
  start "KaizerCap" "%PYW%" -m kaizercap >nul 2>> "%~dp0error.log"
) else (
  start "KaizerCap" %PYEXE% %PYARGS% -m kaizercap >nul 2>> "%~dp0error.log"
)
exit /b 0
