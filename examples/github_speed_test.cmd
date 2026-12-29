@echo off
setlocal

REM Speed and SHA-256 verification against a public 109.69 MiB GitHub release asset.
REM Usage: examples\github_speed_test.cmd [output_dir]

set "REPO_ROOT=%~dp0.."
set "PARDL=%REPO_ROOT%\pardl.exe"
if not exist "%PARDL%" (
    echo error: "%PARDL%" not found. Run build.cmd first. 1>&2
    exit /b 1
)

if "%~1"=="" (
    set "OUTDIR=%TEMP%\pardl-bench"
) else (
    set "OUTDIR=%~f1"
)
if not exist "%OUTDIR%" mkdir "%OUTDIR%" || exit /b 1

set "URL=https://github.com/electron/electron/releases/download/v33.2.1/electron-v33.2.1-win32-x64.zip"
set "OUTFILE=%OUTDIR%\electron-v33.2.1-win32-x64.zip"
set "STATUS=%OUTDIR%\status.json"
set "HASHFILE=%OUTDIR%\sha256.tmp"
set "EXPECTED_SHA256=C325A6D905C67107E166267813EA2151AE7FD316C0A88DE0081DB0B9851A9946"

echo Downloading "%URL%"
echo Output: "%OUTFILE%"
"%PARDL%" "%URL%" "%OUTFILE%" --streams 64 --no-resume --status "%STATUS%"
if errorlevel 1 exit /b %ERRORLEVEL%

echo.
echo Verifying SHA-256 (expected %EXPECTED_SHA256%)...
certutil -hashfile "%OUTFILE%" SHA256 > "%HASHFILE%"
if errorlevel 1 (
    type "%HASHFILE%" 1>&2
    del /q "%HASHFILE%" 2>nul
    echo error: certutil failed to hash "%OUTFILE%" 1>&2
    exit /b 1
)

set "ACTUAL_SHA256="
for /f "skip=1 delims=" %%H in ('type "%HASHFILE%"') do (
    if not defined ACTUAL_SHA256 set "ACTUAL_SHA256=%%H"
)
del /q "%HASHFILE%" 2>nul
set "ACTUAL_SHA256=%ACTUAL_SHA256: =%"
if not defined ACTUAL_SHA256 (
    echo error: could not parse SHA-256 output from certutil 1>&2
    exit /b 1
)

echo Actual SHA-256:   %ACTUAL_SHA256%
if /i not "%ACTUAL_SHA256%"=="%EXPECTED_SHA256%" (
    echo error: SHA-256 mismatch for "%OUTFILE%" 1>&2
    exit /b 1
)
echo SHA-256 verified OK.
echo.
echo Final status JSON ("%STATUS%"):
type "%STATUS%"
