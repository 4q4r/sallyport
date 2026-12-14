@echo off
rem Native windows/386 execution of the same frame tests. Windows 11 x64 runs
rem 32-bit Go test binaries through WoW64, so this is execution, not a cross
rem build: GOARCH=386 is set locally for this job only.
setlocal EnableExtensions
set "ROOT=C:\W14"
set "GOROOT=%ROOT%\go"
set "GOPATH=%ROOT%\gopath386"
set "GOCACHE=%ROOT%\gocache386"
set "GOMODCACHE=%ROOT%\gomod"
set "GOARCH=386"
set "CGO_ENABLED=0"
set "GOFLAGS=-mod=mod"
set "GOTOOLCHAIN=local"
set "GOPROXY=off"

if not exist "%GOROOT%\bin\go.exe" (
  echo MISSING_TOOLCHAIN
  exit /b 31
)
if not exist "%ROOT%\repo\go.mod" (
  echo MISSING_SOURCE
  exit /b 32
)

set "PATH=%GOROOT%\bin;%PATH%"
cd /d "%ROOT%\repo"

echo == go env ==
go env GOOS GOARCH GOROOT GOMODCACHE GOFLAGS GOTOOLCHAIN CGO_ENABLED
echo == WoW64 check ==
powershell -NoProfile -Command "$env:PROCESSOR_ARCHITEW6432; [Environment]::Is64BitOperatingSystem; [Environment]::Is64BitProcess"
echo == native windows/386 frame tests ==
go test ./internal/rdp -run Frame -count=1 -v
echo == go test rc ==
echo rc=%ERRORLEVEL%
echo == product binary (windows/386) ==
if not exist \\host.lan\Data\bin\sallyport-windows-386.exe echo PRODUCT_BINARY_ABSENT
if not exist \\host.lan\Data\bin\sallyport-windows-386.exe exit /b 0
\\host.lan\Data\bin\sallyport-windows-386.exe health
echo health_rc=%ERRORLEVEL%
\\host.lan\Data\bin\sallyport-windows-386.exe --help >nul 2>&1
echo help_rc=%ERRORLEVEL%
echo == prebuilt windows/386 frame test binary ==
if not exist \\host.lan\Data\bin\rdp-386.test.exe echo TEST_BINARY_ABSENT
if not exist \\host.lan\Data\bin\rdp-386.test.exe exit /b 0
\\host.lan\Data\bin\rdp-386.test.exe -test.run "Frame" -test.v
echo test_rc=%ERRORLEVEL%
