@echo off
set API_KEY=%ACME_API_KEY%
set CLIENT_SECRET=%ACME_CLIENT_SECRET%
set BUILD_DIR=%CD%\dist

dotnet publish -c Release -o "%BUILD_DIR%"
