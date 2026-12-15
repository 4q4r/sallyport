@echo off
rem Interactive-session job runner. The SallyportRunner scheduled task runs this
rem file as the logged-on user (LogonType Interactive), which is the only place
rem desktop/clipboard/WTS work can happen. The host writes
rem \\host.lan\Data\jobs\<id>.cmd and \\host.lan\Data\jobs\current.txt; this
rem runner executes the job and writes <id>.out, <id>.err, <id>.rc, <id>.meta
rem and, last, <id>.done back to the share.
rem
rem Paths are UNC on purpose: the drive mapping created at logon can fail when
rem the network stack is not ready yet, and a missing Z: silently disabled every
rem job. Direct UNC access needs no mapping.
setlocal EnableExtensions
set "JOBS=\\host.lan\Data\jobs"
if not exist "%JOBS%\current.txt" exit /b 3
set /p JOBID=<"%JOBS%\current.txt"
if not defined JOBID exit /b 4
if not exist "%JOBS%\%JOBID%.cmd" exit /b 5
set "DONE=%JOBS%\%JOBID%.done"
del /q "%JOBS%\%JOBID%.out" "%JOBS%\%JOBID%.err" "%JOBS%\%JOBID%.rc" "%JOBS%\%JOBID%.meta" "%DONE%" 2>nul
> "%JOBS%\%JOBID%.meta" echo id=%JOBID%
>> "%JOBS%\%JOBID%.meta" echo user=%USERNAME%
>> "%JOBS%\%JOBID%.meta" echo started=%DATE% %TIME%
>> "%JOBS%\%JOBID%.meta" echo session:
>> "%JOBS%\%JOBID%.meta" query session 2>&1
cmd /d /c "%JOBS%\%JOBID%.cmd" > "%JOBS%\%JOBID%.out" 2> "%JOBS%\%JOBID%.err"
set "RC=%ERRORLEVEL%"
> "%JOBS%\%JOBID%.rc" echo %RC%
>> "%JOBS%\%JOBID%.meta" echo finished=%DATE% %TIME% rc=%RC%
> "%DONE%" echo done
exit /b 0
