@echo off
setlocal EnableDelayedExpansion
set "ORIG_PROFILE=%USERPROFILE%"
set "AGY_DATA=C:\AgyCLI\data"
set "AGY_DRIVE=C:"
set "AGY_HPATH=\AgyCLI\data"
set "AGY_WORKDIR=C:\AgyCLI"
for /f "tokens=1 delims=: " %%L in ('wmic logicaldisk where "DriveType=3 and FileSystem='FAT32'" get DeviceID 2^>nul') do (
  if /i not "%%L"=="DeviceID" (
    if exist "%%L:\AgyShare\.agyshare_id" (
      set "AGY_DATA=%%L:\AgyShare"
      set "AGY_DRIVE=%%L:"
      set "AGY_HPATH=\AgyShare"
      set "AGY_WORKDIR=%%L:\"
    )
  )
)
if not exist "%AGY_DATA%\.gemini\antigravity-cli" mkdir "%AGY_DATA%\.gemini\antigravity-cli"
if not exist "C:\AgyCLI\tmp" mkdir "C:\AgyCLI\tmp"
if not exist "%AGY_DATA%\.gemini\antigravity-cli\antigravity-oauth-token" (
  if exist "C:\AgyCLI\data\.gemini\antigravity-cli\antigravity-oauth-token" (
    copy /Y "C:\AgyCLI\data\.gemini\antigravity-cli\antigravity-oauth-token" "%AGY_DATA%\.gemini\antigravity-cli\antigravity-oauth-token" >nul
  ) else if exist "%ORIG_PROFILE%\.gemini\antigravity-cli\antigravity-oauth-token" (
    copy /Y "%ORIG_PROFILE%\.gemini\antigravity-cli\antigravity-oauth-token" "%AGY_DATA%\.gemini\antigravity-cli\antigravity-oauth-token" >nul
  )
)
if not exist "%AGY_DATA%\.gemini\antigravity-cli\settings.json" (
  if exist "C:\AgyCLI\data\.gemini\antigravity-cli\settings.json" (
    copy /Y "C:\AgyCLI\data\.gemini\antigravity-cli\settings.json" "%AGY_DATA%\.gemini\antigravity-cli\settings.json" >nul
  ) else if exist "%ORIG_PROFILE%\.gemini\antigravity-cli\settings.json" (
    copy /Y "%ORIG_PROFILE%\.gemini\antigravity-cli\settings.json" "%AGY_DATA%\.gemini\antigravity-cli\settings.json" >nul
  )
)
cd /d "%AGY_WORKDIR%"
set "PATH=%PATH%;C:\AgyCLI"
set "USERPROFILE=%AGY_DATA%"
set "HOMEDRIVE=%AGY_DRIVE%"
set "HOMEPATH=%AGY_HPATH%"
set "LOCALAPPDATA=%AGY_DATA%"
set "HOME=%AGY_DATA%"
set "TEMP=C:\AgyCLI\tmp"
set "TMP=C:\AgyCLI\tmp"
set AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true
set SSL_CERT_FILE=C:\AgyCLI\cacert.pem
set CONT=
if /i "%~1"=="-c" set CONT=-c

echo === AgyCLI Chat (XP x64) - /new nuevo hilo, /models, /usage, salir para terminar ===
:loop
echo.
set "MSG="
set /p "MSG=Tu> "
if not defined MSG goto loop
if /i "!MSG!"=="salir" goto :eof
if /i "!MSG!"=="exit" goto :eof
if /i "!MSG!"=="/new" (
    set CONT=
    echo [Nueva conversacion]
    goto loop
)
if /i "!MSG!"=="/models" (
    "C:\AgyCLI\agy.exe" models
    goto loop
)
if /i "!MSG!"=="/usage" (
    "C:\AgyCLI\agy.exe" usage
    goto loop
)
echo.
"C:\AgyCLI\agy.exe" !CONT! -p "!MSG!"
set CONT=-c
goto loop
