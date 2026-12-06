@echo off
setlocal
if not exist "C:\AgyCLI\agy_xp_ok.exe" goto :after_agy_chk
set "SZ_AGY="
set "SZ_OK="
for %%A in ("C:\AgyCLI\agy.exe") do set "SZ_AGY=%%~zA"
for %%B in ("C:\AgyCLI\agy_xp_ok.exe") do set "SZ_OK=%%~zB"
if "%SZ_AGY%"=="%SZ_OK%" goto :after_agy_chk
attrib -r "C:\AgyCLI\agy.exe" 2>nul
copy /Y "C:\AgyCLI\agy_xp_ok.exe" "C:\AgyCLI\agy.exe" >nul
del /F /Q "C:\AgyCLI\agy.exe.*.old" 2>nul
attrib +r "C:\AgyCLI\agy.exe"
:after_agy_chk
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
set "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true"
set "SSL_CERT_FILE=C:\AgyCLI\cacert.pem"
set "AGY_CLI_DISABLE_ESCAPE_SEQUENCE_OPTIMIZATIONS=true"
set "TUI_CFG=C:\AgyCLI\xp_tui.json"
if /I "%~1"=="--alt" (
  set "TUI_CFG=C:\AgyCLI\xp_tui_alt.json"
  if /I "%ConEmuANSI%"=="ON" (
    if "%TERM%"=="" set "TERM=xterm-256color"
  ) else (
    if "%TERM%"=="" set "TERM=xterm"
  )
  "C:\AgyCLI\agy.exe" --settings "%TUI_CFG%" %2 %3 %4 %5 %6 %7 %8 %9
  exit /b %ERRORLEVEL%
)
if /I "%ConEmuANSI%"=="ON" (
  if "%TERM%"=="" set "TERM=xterm-256color"
) else (
  if "%TERM%"=="" set "TERM=xterm"
)
"C:\AgyCLI\agy.exe" --settings "%TUI_CFG%" %*
