@echo off
rem Lance l'application avec des données fictives (aucune connexion au tenant).
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0Gestion-AccesBoites.ps1" -Demo
