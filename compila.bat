@echo off
rem ---------------------------------------------------------------------
rem  Compila FabricIP-inator in un unico file .exe dentro build\.
rem
rem  La versione non si scrive qui dentro: si legge da version.txt, lo
rem  stesso file che il programma mostra nella finestra, nel report e in
rem  --version.  Per cambiare versione si modifica quel file e si
rem  ricompila: il numero finisce nel nome dell'exe.
rem
rem  L'exe e' "onefile" e senza console: al doppio clic apre la finestra.
rem  Per la riga di comando resta `python -m netmap`.
rem ---------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0"

rem --- Versione ---------------------------------------------------------
if not exist "version.txt" (
    echo.
    echo  Manca version.txt: non so quale versione sto compilando.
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
    echo  version.txt e' vuoto.
    echo.
    pause
    exit /b 1
)

set NOME=FabricIP-inator-%VERSIONE%
echo.
echo  Compilo FabricIP-inator %VERSIONE%
echo.

rem --- Interprete: prima "python", poi il launcher "py" ----------------
set PYTHON=
where python >nul 2>nul && set PYTHON=python
if not defined PYTHON (
    where py >nul 2>nul && set PYTHON=py
)
if not defined PYTHON (
    echo  Python non e' installato, oppure non e' nel PATH.
    echo  Scaricalo da https://www.python.org/downloads/
    echo  e durante l'installazione spunta "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

rem --- Librerie del programma -------------------------------------------
rem  Finiscono dentro l'exe: se mancano adesso, mancano anche li'.
%PYTHON% -c "import netmiko, yaml" >nul 2>nul
if errorlevel 1 (
    echo  Mancano delle librerie ^(netmiko, PyYAML^).
    echo  Installale con:  %PYTHON% -m pip install -r requirements.txt
    echo.
    pause
    exit /b 1
)

rem --- PyInstaller ------------------------------------------------------
%PYTHON% -c "import PyInstaller" >nul 2>nul
if errorlevel 1 (
    echo  Manca PyInstaller, che e' quello che costruisce l'exe.
    echo.
    set /p RISPOSTA="  Lo installo adesso? [s/N] "
    if /i "!RISPOSTA!"=="s" (
        %PYTHON% -m pip install pyinstaller
        if errorlevel 1 (
            echo.
            echo  Installazione non riuscita.
            pause
            exit /b 1
        )
    ) else (
        echo.
        echo  Installalo con:  %PYTHON% -m pip install pyinstaller
        pause
        exit /b 1
    )
)

rem --- Compilazione -----------------------------------------------------
rem  --add-data porta version.txt dentro l'exe, cosi' il programma sa la
rem  propria versione anche quando gira da solo, lontano dal progetto.
rem  --collect-all netmiko prende anche i file di dati dei driver, che
rem  l'analisi automatica delle dipendenze non vede.
rem
rem  numpy e PIL il programma non li importa mai, ma l'analisi li trascina
rem  dentro lo stesso: sono 40 MB su 90.  Un exe "onefile" a ogni avvio
rem  scompatta tutto in TEMP e l'antivirus controlla file per file, quindi
rem  ogni libreria in piu' allunga l'apertura.  Per lo stesso motivo non si
rem  includono i modelli di ntc_templates (quasi mille file): servono solo
rem  a TextFSM, che i parser del programma non usano.
rem
rem  Il percorso di version.txt e del file di avvio e' scritto intero
rem  (%~dp0 = questa cartella) e non accorciato: --specpath sposta lo .spec
rem  in build\temp, e PyInstaller risolve i percorsi relativi a partire da
rem  dove sta lo .spec, quindi cercherebbe build\temp\version.txt.
if exist "build\%NOME%.exe" del /q "build\%NOME%.exe"

%PYTHON% -m PyInstaller ^
    --noconfirm --clean --onefile --windowed ^
    --name "%NOME%" ^
    --distpath "build" ^
    --workpath "build\temp" ^
    --specpath "build\temp" ^
    --add-data "%~dp0version.txt;." ^
    --collect-all netmiko ^
    --exclude-module numpy ^
    --exclude-module PIL ^
    "%~dp0fabricip_inator.py"

if errorlevel 1 goto :fallita
if not exist "build\%NOME%.exe" goto :fallita

rem  I file di lavoro non servono piu': in build\ resta solo l'exe.
if exist "build\temp" rd /s /q "build\temp"

echo.
echo  Fatto:  build\%NOME%.exe
echo.
echo  E' un file solo e si puo' copiare dove serve: non ha bisogno di
echo  Python installato sul computer che lo esegue.
echo.
pause
endlocal
exit /b 0

:fallita
echo.
echo  Compilazione non riuscita: l'errore e' nelle righe qui sopra.
echo.
pause
endlocal
exit /b 1
