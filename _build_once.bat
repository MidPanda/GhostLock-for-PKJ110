@echo off
REM Backwards-compatible alias for _rebuild.bat.
REM Kept because older notes/docs refer to _build_once.bat; both now share one
REM implementation so the compiler invocation cannot drift between them.
call "%~dp0_rebuild.bat" %*
exit /b %ERRORLEVEL%