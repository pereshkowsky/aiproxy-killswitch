@echo off
rem Сборка AIProxyUserGuard.exe (VS 2022 Build Tools). Админ не нужен.
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"
cl /nologo /W4 /WX /EHsc /O2 /MT /DUNICODE /D_UNICODE /guard:cf /Qspectre- UserGuard.cpp /Fe:AIProxyUserGuard.exe /link /DYNAMICBASE /NXCOMPAT /guard:cf
if errorlevel 1 exit /b 1
del /q UserGuard.obj 2>nul
certutil -hashfile AIProxyUserGuard.exe SHA256
