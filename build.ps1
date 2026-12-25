param([string]$Python, [switch]$PrepareOnly, [switch]$Prepared, [string]$OutputDirectory='dist')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed: $LASTEXITCODE" }
}
$environment = Join-Path $PSScriptRoot '.build-env'
$builder = Join-Path $environment 'Scripts\python.exe'
if (-not $Prepared) {
    if (-not $Python -and (Test-Path .venv\Scripts\python.exe)) {
        $Python = & .\.venv\Scripts\python.exe -c "import sys;print(sys._base_executable)"
    }
    if (Test-Path $environment) { $environment = Join-Path $PSScriptRoot ('.build-env-' + [guid]::NewGuid().ToString('N')) }
    $builder = Join-Path $environment 'Scripts\python.exe'
    if ($Python) { Invoke-Checked $Python @('-m','venv',$environment) }
    else { Invoke-Checked 'py' @('-3.12','-m','venv',$environment) }
    Invoke-Checked $builder @('-m','pip','install','--disable-pip-version-check','-r','requirements.txt','pyinstaller==6.16.0')
}
Invoke-Checked $builder @('-m','pip','check')
if ($PrepareOnly) { return }
Invoke-Checked $builder @('-m','PyInstaller','--onedir','--windowed','--noupx','--clean',
    '--distpath',$OutputDirectory,
    '--name','PCReactor','--add-data','ui.html;.','--icon','reactor.ico','--version-file','version_info.txt',
    '--collect-submodules','uvicorn','--collect-all','webview','--collect-all','pythonnet',
    '--collect-all','clr_loader','--hidden-import','clr','--hidden-import','pythoncom',
    '--hidden-import','pywintypes','--hidden-import','win32timezone','--hidden-import','win32com.shell.shell',
    '--hidden-import','win32evtlog','--hidden-import','wmi','--hidden-import','pynvml',
    '--hidden-import','websockets.server','--hidden-import','websockets.legacy.server','backend.py')
Write-Output (Resolve-Path (Join-Path $OutputDirectory 'PCReactor\PCReactor.exe')).Path
