@echo off
rem Native Windows build+run of the internal/rdp frame tests. The Go toolchain,
rem the module cache and the repository source are staged from the Samba share
rem into C:\W14 so nothing is compiled over SMB. GOOS/GOARCH are the guest's own:
rem this is a native windows/amd64 execution, not a cross build.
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

echo == go version ==
go version
echo == go env ==
go env GOOS GOARCH GOROOT GOMODCACHE GOFLAGS GOTOOLCHAIN CGO_ENABLED
echo == source identity ==
powershell -NoProfile -Command "(Get-FileHash 'go.mod' -Algorithm SHA256).Hash.ToLower()"
echo == native frame tests ==
go test ./internal/rdp -run Frame -count=1 -v
echo == go test rc ==
echo rc=%ERRORLEVEL%
