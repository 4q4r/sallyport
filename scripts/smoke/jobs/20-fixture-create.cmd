@echo off
rem Disposable fixture: one small text file and one 8 MiB binary whose bytes are
rem i mod 256, so the host can reproduce the expected digest independently. The
rem files live under C:\W14 and are removed by the cleanup job.
setlocal
if not exist C:\W14 mkdir C:\W14
echo == small.txt ==
powershell -NoProfile -Command "Set-Content -Path 'C:\W14\small.txt' -Value 'sallyport W14 native smoke fixture' -Encoding ASCII -NoNewline; (Get-Item 'C:\W14\small.txt').Length"
powershell -NoProfile -Command "(Get-FileHash 'C:\W14\small.txt' -Algorithm SHA256).Hash.ToLower()"
echo == large.bin ==
powershell -NoProfile -Command "$block=[byte[]](0..255); $fs=[IO.File]::Create('C:\W14\large.bin'); for($i=0;$i -lt 32768;$i++){ $fs.Write($block,0,256) }; $fs.Dispose(); (Get-Item 'C:\W14\large.bin').Length"
powershell -NoProfile -Command "(Get-FileHash 'C:\W14\large.bin' -Algorithm SHA256).Hash.ToLower()"
echo == listing ==
dir C:\W14
