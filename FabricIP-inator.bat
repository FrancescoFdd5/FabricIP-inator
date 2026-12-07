@echo off
rem ---------------------------------------------------------------------
rem  Apre la finestra di FabricIP-inator dal sorgente, senza compilare nulla.
rem
rem  Si puo' fare doppio clic da Esplora risorse: il file si sposta da solo
rem  nella cartella del progetto, cosi' Python trova il pacchetto anche se
rem  il collegamento parte da altrove.
rem
rem  Per avere un exe da copiare su un computer senza Python c'e'
rem  compila.bat.
rem ---------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0"

rem --- Interprete: prima "python", poi il launcher "py" ----------------
set PYTHON=
where python >nul 2>nul && set PYTHON=python
if not defined PYTHON (
    where py >nul 2>nul && set PYTHON=py
)
if not defined PYTHON (
    echo.
    echo  Python non e' installato, oppure non e' nel PATH.
    echo.
    echo  Scaricalo da https://www.python.org/downloads/
    echo  e durante l'installazione spunta "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

rem --- Librerie necessarie ---------------------------------------------
%PYTHON% -c "import netmiko, yaml" >nul 2>nul
if errorlevel 1 (
    echo.
    echo  Mancano delle librerie ^(netmiko, PyYAML^).
    echo.
    set /p RISPOSTA="  Le installo adesso? [s/N] "
    if /i "!RISPOSTA!"=="s" (
        %PYTHON% -m pip install -r requirements.txt
        if errorlevel 1 (
            echo.
            echo  Installazione non riuscita.
            pause
            exit /b 1
        )
    ) else (
        echo.
        echo  Installale con:  %PYTHON% -m pip install -r requirements.txt
        pause
        exit /b 1
    )
)

rem --- Avvio ------------------------------------------------------------
%PYTHON% -m netmap --gui

rem La finestra del prompt resta aperta solo se qualcosa e' andato storto,
rem cosi' l'errore si puo' leggere invece di vederlo sparire.
if errorlevel 1 (
    echo.
    echo  FabricIP-inator si e' chiuso con un errore.
    pause
)
endlocal
