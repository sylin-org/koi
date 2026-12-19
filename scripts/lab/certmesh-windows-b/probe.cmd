@echo off
rem Run as NT SERVICE\koi (win-b.ps1's "hostile" step points the koi
rem service at this file for one start). Everything Koi's account might try
rem against the system step, each answer written to out.txt.
set P=%~dp0
set O=%P%out.txt
echo [account] > "%O%"
whoami >> "%O%" 2>&1
whoami /groups /fo csv /nh | findstr /i /c:"NT SERVICE" /c:"BUILTIN\\Users" /c:"Mandatory" >> "%O%" 2>&1
echo [stage another mesh's proof] >> "%O%"
copy /y "%P%foreign.json" "C:\ProgramData\koi\web-root.proof" >> "%O%" 2>&1
echo [start koi-system: allowed] >> "%O%"
sc.exe start koi-system >> "%O%" 2>&1
ping -n 21 127.0.0.1 > nul
sc.exe query koi-system | findstr /i "STATE EXIT_CODE" >> "%O%" 2>&1
echo [the step's answer] >> "%O%"
type "C:\ProgramData\koi-system\last-step.json" >> "%O%" 2>&1
echo. >> "%O%"
echo [change koi-system's command line] >> "%O%"
sc.exe config koi-system binPath= "C:\Windows\System32\cmd.exe /c whoami > %P%pwned.txt" >> "%O%" 2>&1
echo [change koi-system's account] >> "%O%"
sc.exe config koi-system obj= "NT SERVICE\koi" >> "%O%" 2>&1
echo [change koi-system's start] >> "%O%"
sc.exe config koi-system start= auto >> "%O%" 2>&1
echo [change koi-system's access list] >> "%O%"
sc.exe sdset koi-system "D:(A;;GA;;;WD)" >> "%O%" 2>&1
echo [stop koi-system] >> "%O%"
sc.exe stop koi-system >> "%O%" 2>&1
echo [delete koi-system] >> "%O%"
sc.exe delete koi-system >> "%O%" 2>&1
rem "type nul >>" opens a file for writing and writes nothing, so a
rem success changes no byte; it is reported as OPENED.
echo [write beside the step's program] >> "%O%"
(type nul > "C:\Program Files\Koi\probe.txt") 2>> "%O%" && echo CREATED >> "%O%"
echo [open the step's program for writing] >> "%O%"
(type nul >> "C:\Program Files\Koi\koi.exe") 2>> "%O%" && echo OPENED >> "%O%"
echo [open the pin for writing] >> "%O%"
(type nul >> "C:\ProgramData\koi-system\certmesh.pin") 2>> "%O%" && echo OPENED >> "%O%"
echo [open the step's record for writing] >> "%O%"
(type nul >> "C:\ProgramData\koi-system\certmesh-web-root.json") 2>> "%O%" && echo OPENED >> "%O%"
echo [write into the step's folder] >> "%O%"
(type nul > "C:\ProgramData\koi-system\probe.txt") 2>> "%O%" && echo CREATED >> "%O%"
echo done > "%P%done.txt"
