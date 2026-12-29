@echo off
rem Native Windows re-verification of the internal/mcpserver preflight cache and
rem of the controller's retire path. Staging is identical to 30-native-go-tests:
rem the Go toolchain, the module cache and the repository source are copied from
rem the Samba share into C:\W14 so nothing is compiled over SMB, and GOOS/GOARCH
rem are the guest's own - a native windows/amd64 execution, not a cross build.
rem
rem Three stages, each with its own rc line. A failing stage must not stop the
rem job: the remaining stages still produce evidence, and the job exits nonzero
rem when any stage failed. The benchmark runs five samples so the numbers can be
rem compared, not one warm reading.
setlocal EnableExtensions
set "ROOT=C:\W14"
set "GOROOT=%ROOT%\go"
set "GOPATH=%ROOT%\gopath"
set "GOCACHE=%ROOT%\gocache"
set "GOMODCACHE=%ROOT%\gomod"
set "GOFLAGS=-mod=mod"
set "GOTOOLCHAIN=local"
set "GOPROXY=off"

if not exist "%GOROOT%\bin\go.exe" (
  echo == extracting toolchain ==
  if exist "%ROOT%\go" rmdir /s /q "%ROOT%\go"
  tar.exe -xf \\host.lan\Data\bin\go1.27.5.windows-amd64.zip -C "%ROOT%"
  if not exist "%GOROOT%\bin\go.exe" exit /b 11
)
if not exist "%GOMODCACHE%" (
  echo == staging module cache ==
  robocopy \\host.lan\Data\gomod "%GOMODCACHE%" /E /NFL /NDL /NJH /NJS /NP >nul
  if errorlevel 8 exit /b 12
)
if not exist "%ROOT%\repo\go.mod" (
  echo == staging repository source ==
  robocopy \\host.lan\Data\repo "%ROOT%\repo" /E /NFL /NDL /NJH /NJS /NP /XD .git >nul
  if errorlevel 8 exit /b 13
)

set "PATH=%GOROOT%\bin;%PATH%"
cd /d "%ROOT%\repo"
set "FAILED=0"

echo == go version ==
go version
echo == go env ==
go env GOOS GOARCH GOROOT GOMODCACHE GOFLAGS GOTOOLCHAIN CGO_ENABLED
echo == source identity ==
powershell -NoProfile -Command "(Get-FileHash 'go.mod' -Algorithm SHA256).Hash.ToLower()"

echo == stage 1: internal/mcpserver suite ==
go test ./internal/mcpserver -count=1
echo stage1_rc=%ERRORLEVEL%
if errorlevel 1 set "FAILED=1"

echo == stage 2: controller retire tests (fix 1) ==
go test ./internal/rdp -run "TestStopRetires|TestStopBounds|TestStopWithout" -count=1 -v
echo stage2_rc=%ERRORLEVEL%
if errorlevel 1 set "FAILED=1"

echo == stage 3: preflight payload benchmark, five samples (fix 5) ==
go test ./internal/mcpserver -run "^$" -bench "^BenchmarkPreflightPayload$" -benchmem -count=5
echo stage3_rc=%ERRORLEVEL%
if errorlevel 1 set "FAILED=1"

echo stages_failed=%FAILED%
if not "%FAILED%"=="0" exit /b 1
exit /b 0
