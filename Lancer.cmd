@echo off
rem Lance l'application de gestion des accès des applications Entra aux boîtes aux lettres.
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0Gestion-AccesBoites.ps1" %*
