@echo off
setlocal

set "ROOT=%~dp0"
if "%~1"=="" (
    set "OUT=%ROOT%pardl.exe"
) else (
    set "OUT=%~f1"
)

set "FTLC_RESOLVED="
if defined FTLC (
    if exist "%FTLC%" (
        for %%I in ("%FTLC%") do set "FTLC_RESOLVED=%%~fI"
    ) else (
        for /f "delims=" %%I in ('where "%FTLC%" 2^>nul') do if not defined FTLC_RESOLVED set "FTLC_RESOLVED=%%~fI"
    )
    if not defined FTLC_RESOLVED (
        echo error: FTLC compiler not found: "%FTLC%" 1>&2
        exit /b 1
    )
) else (
    for /f "delims=" %%I in ('where ftlc.exe 2^>nul') do if not defined FTLC_RESOLVED set "FTLC_RESOLVED=%%~fI"
    if not defined FTLC_RESOLVED if exist "%ROOT%..\ftlc\ftlc.exe" (
        for %%I in ("%ROOT%..\ftlc\ftlc.exe") do set "FTLC_RESOLVED=%%~fI"
    )
    if not defined FTLC_RESOLVED (
        echo error: ftlc.exe not found in PATH or ..\ftlc\ftlc.exe. 1>&2
        echo Set the FTLC environment variable to your ftlc.exe path and retry. 1>&2
        exit /b 1
    )
)

echo Using FTLC: "%FTLC_RESOLVED%"
pushd "%ROOT%" || exit /b 1
"%FTLC_RESOLVED%" -std=gnu23 -O3 -Wall -Wextra -Werror -pthread -o "%OUT%" src\pardl.c
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
