@echo off
rem ---------------------------------------------------------------------
rem  Mette una copia del sorgente in archive\<versione>\.
rem
rem  Serve ad avere, di ogni versione compilata, il codice esatto con cui
rem  e' stata fatta: se un exe consegnato si comporta male si riapre la
rem  cartella della sua versione invece di indovinare che cosa e'
rem  cambiato dopo.
rem
rem  La cartella della versione viene rifatta ogni volta (robocopy /MIR),
rem  quindi e' sempre uguale al sorgente: non e' il posto dove tenere
rem  appunti o modifiche a mano, perche' alla prossima copia spariscono.
rem
rem  Restano fuori: inventari veri, out\ e raw\ (contengono la rete del
rem  cliente), build\, le cartelle di lavoro di Python e archive\ stesso.
rem ---------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0"

if not exist "version.txt" (
    echo.
    echo  Manca version.txt: non so con che nome archiviare.
    echo.
    pause
    exit /b 1
)

set VERSIONE=
for /f "usebackq tokens=* delims= " %%v in ("version.txt") do (
    if not defined VERSIONE set VERSIONE=%%v
)
if not defined VERSIONE (
    echo.
    echo  version.txt e' vuoto: mi fermo, perche' senza numero di versione
    echo  la copia finirebbe dentro archive\ e cancellerebbe le altre.
    echo.
    pause
    exit /b 1
)

set DESTINAZIONE=archive\%VERSIONE%
echo.
echo  Archivio il sorgente in %DESTINAZIONE%
echo.

robocopy "." "%DESTINAZIONE%" /MIR /NFL /NDL /NJH /NJS /NP /R:1 /W:1 ^
    /XD "archive" "build" "out" "raw" ".git" ".venv" "venv" ".claude" "__pycache__" ^
    /XF "*.pyc" "inventory.yaml" "inventory.*.yaml"

rem  robocopy usa 0-7 per "andata bene" (1 = file copiati) e 8 o piu' per
rem  gli errori veri: "if errorlevel 8" e' vero da 8 in su.
if errorlevel 8 (
    echo.
    echo  Copia non riuscita.
    echo.
    pause
    exit /b 1
)

rem  L'esclusione degli inventari veri prende anche quello di esempio,
rem  che invece fa parte del sorgente: si rimette a mano.
if exist "inventory.example.yaml" copy /y "inventory.example.yaml" "%DESTINAZIONE%\" >nul

echo  Fatto:  %DESTINAZIONE%
echo.
pause
endlocal
exit /b 0
