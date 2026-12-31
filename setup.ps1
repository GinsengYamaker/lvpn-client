#Requires -Version 5.1
<#
.SYNOPSIS
    Устанавливает singleVPN: клиент, ассеты и ядро Xray.

.DESCRIPTION
    Клиент не скачивает ядро сам: он ждёт готовый lvpn-core.exe по
    фиксированному пути и сверяет его SHA-256 перед каждым запуском.
    Этот скрипт делает то же самое, но заранее и один раз:

      1. собирает клиент (если сборки нет);
      2. раскладывает exe и assets рядом;
      3. скачивает официальный Xray нужной версии;
      4. сверяет хеш архива и хеш самого xray.exe;
      5. кладёт ядро и датасеты туда, где клиент их ищет.

    Ядро сверяется по содержимому, а не по имени файла: если хеш не совпал,
    установка останавливается. Клиент такой бинарник всё равно не запустит,
    так что «почти правильный» файл здесь бесполезен.

    Данные пользователя не трогаются: подписка и настройки лежат
    в %USERPROFILE%\.local-share\local-vpn-client\ и остаются как были.

.PARAMETER InstallDir
    Куда ставить. По умолчанию %LOCALAPPDATA%\LocalVPN.

.PARAMETER ZipPath
    Готовый архив Xray-windows-64.zip для офлайн-установки.
    Без него архив скачивается с GitHub.

.PARAMETER NoBuild
    Не собирать клиент, а взять уже готовый target\release\lvpn-client.exe.

.PARAMETER Force
    Ставить поверх, даже если клиент уже запущен. Запущенный exe не удаётся
    перезаписать напрямую, поэтому он переименовывается в LocalVPN.exe.old
    и удаляется после выхода из клиента. Перезапусти клиент, чтобы новая
    версия заработала: процесс продолжает работать со старым файлом.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup.ps1 -InstallDir D:\Tools\singleVPN
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'LocalVPN'),
    [string]$ZipPath,
    [switch]$NoBuild,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Версия ядра зашита в клиент: EnginePaths::resolve() собирает путь
# <корень>\.cache\extracted\xray-<версия>\lvpn-core.exe. Другая версия
# не подойдёт, даже если имя файла совпадает.
$XrayVersion = '26.12.22'
$XrayUrl = "https://github.com/XTLS/Xray-core/releases/download/v$XrayVersion/Xray-windows-64.zip"

# Хеш официального архива (из GitHub Releases). Проверяется первым: он
# гарантирует, что распаковываем именно релиз, а не подменённый файл.
$ZipSha256 = '911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d'

# Хеш xray.exe — тот же, что закреплён в src/engine.rs (ENGINE_SHA256).
$CoreSha256 = 'ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb'

# Ядру нужны датасеты и драйвер TUN: без них конфиг не проверяется,
# а режим «весь трафик» не поднимется.
$CoreSideFiles = @('geoip.dat', 'geosite.dat', 'wintun.dll')

function Write-Step {
    param([string]$Text)
    Write-Host "  $Text"
}

function Write-Head {
    param([string]$Text)
    Write-Host ''
    Write-Host $Text -ForegroundColor Cyan
}

function Get-Sha256 {
    param([string]$Path)
    (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Hash {
    param(
        [string]$Path,
        [string]$Expected,
        [string]$What
    )
    $actual = Get-Sha256 $Path
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "$What : хеш не совпал.`n  ожидался $Expected`n  получен  $actual`nУстановка остановлена."
    }
    Write-Step "$What : хеш совпал"
}

# Заменить файл, даже если он запущен.
#
# Windows не даёт открыть на запись работающий .exe, но разрешает его
# ПЕРЕИМЕНОВАТЬ: содержимое при этом остаётся на месте, меняется только
# запись в каталоге. Поэтому порядок такой: старый уводим в .old, новый
# кладём на освободившееся имя. Прямой Copy-Item поверх запущенного файла
# падал с «используется другим процессом» — проверено.
function Install-Exe {
    param(
        [string]$Source,
        [string]$Destination
    )
    $old = "$Destination.old"

    # Хвост от прошлой установки: если он ещё занят процессом, удалить
    # нельзя, и это не ошибка — просто оставляем до следующего раза.
    if (Test-Path $old) {
        Remove-Item -Path $old -Force -ErrorAction SilentlyContinue
    }

    if (Test-Path $Destination) {
        try {
            Move-Item -Path $Destination -Destination $old -Force -ErrorAction Stop
        } catch {
            # Файл не переименовать (бывает при блокировке антивирусом) —
            # пробуем обычную перезапись, она сработает, если он не запущен.
            Copy-Item -Path $Source -Destination $Destination -Force
            return $false
        }
    }

    Copy-Item -Path $Source -Destination $Destination -Force

    # Переименованный запущенный файл удалить нельзя: он освободится после
    # выхода из клиента. Сообщаем, чтобы .old не выглядел мусором.
    if (Test-Path $old) {
        $removed = $true
        try {
            Remove-Item -Path $old -Force -ErrorAction Stop
        } catch {
            $removed = $false
        }
        return $removed
    }
    return $true
}

Write-Host 'singleVPN — установка' -ForegroundColor White
Write-Host "  версия ядра Xray: $XrayVersion"
Write-Host "  каталог установки: $InstallDir"

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

# --- 1. Клиент -------------------------------------------------------------

Write-Head '1. Клиент'

$builtExe = Join-Path $repoRoot 'target\release\lvpn-client.exe'

if ($NoBuild) {
    if (-not (Test-Path $builtExe)) {
        throw "Сборки нет: $builtExe. Запусти без -NoBuild, чтобы собрать."
    }
    Write-Step 'использую готовую сборку (-NoBuild)'
} elseif (Test-Path $builtExe) {
    $exeTime = (Get-Item $builtExe).LastWriteTime
    $srcTime = Get-ChildItem (Join-Path $repoRoot 'src') -Filter *.rs |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($srcTime -and $srcTime.LastWriteTime -gt $exeTime) {
        Write-Step "исходники новее сборки ($($srcTime.Name)) — пересобираю"
    } else {
        Write-Step 'сборка свежее исходников, пересборка не нужна'
    }
}

if (-not $NoBuild) {
    # rustup ставит cargo в %USERPROFILE%\.cargo\bin и добавляет его в PATH
    # только для новых сессий: в уже открытом PowerShell (и в том, что
    # запускает этот скрипт) его может не быть. Ищем явно, иначе установка
    # падала бы с «cargo не найден» там, где Rust стоит.
    $cargoPath = $null
    $found = Get-Command cargo -ErrorAction SilentlyContinue
    if ($found) {
        $cargoPath = $found.Source
    } else {
        $candidate = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
        if (Test-Path $candidate) {
            $cargoPath = $candidate
            Write-Step "cargo найден в $candidate (нет в PATH)"
        }
    }
    if (-not $cargoPath) {
        throw 'cargo не найден: ни в PATH, ни в %USERPROFILE%\.cargo\bin. Поставь Rust 1.95+ или укажи готовую сборку через -NoBuild.'
    }
    Write-Step 'cargo build --release…'
    Push-Location $repoRoot
    try {
        & $cargoPath build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build завершился с кодом $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    Write-Step 'сборка готова'
}

# --- 2. Проверка, что клиент не запущен -----------------------------------

Write-Head '2. Проверка запущенных копий'

$running = Get-Process -Name 'LocalVPN', 'lvpn-client' -ErrorAction SilentlyContinue
if ($running -and -not $Force) {
    $list = ($running | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ', '
    throw "Клиент уже запущен: $list. Закрой его и повтори, либо добавь -Force.`nЗаменить файл запущенной программы нельзя: она останется работать на старой версии в памяти."
}
if ($running) {
    Write-Step 'клиент запущен, продолжаю по -Force'
} else {
    Write-Step 'клиент не запущен'
}

# --- 3. Подготовка во временном каталоге ----------------------------------
#
# Сначала всё собирается и проверяется в staging, и только потом переезжает
# в InstallDir. Так неудачная установка не оставляет полуустановленный
# каталог: клиент без ядра запускается, но поднять VPN не может, и это
# выглядит как поломка, а не как незавершённая установка.

Write-Head '3. Подготовка файлов'

$work = Join-Path $env:TEMP ("singleVPN-setup-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$staging = Join-Path $work 'staging'
New-Item -ItemType Directory -Path $staging -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $staging ".cache\extracted\xray-$XrayVersion") -Force | Out-Null

$targetExe = Join-Path $InstallDir 'LocalVPN.exe'
$targetAssets = Join-Path $InstallDir 'assets'
$coreDir = Join-Path $InstallDir ".cache\extracted\xray-$XrayVersion"
$coreExe = Join-Path $coreDir 'lvpn-core.exe'

try {
    # --- 3.1 Клиент ---
    Copy-Item -Path $builtExe -Destination (Join-Path $staging 'LocalVPN.exe') -Force
    $exeSize = [math]::Round((Get-Item $builtExe).Length / 1MB, 1)
    Write-Step "клиент: LocalVPN.exe ($exeSize МБ)"

    # Пути к картинкам и шрифту ищутся от exe: assets\<имя>. Без них окно
    # запустится, но останется без своего шрифта и иконок стран.
    $srcAssets = Join-Path $repoRoot 'assets'
    if (-not (Test-Path $srcAssets)) {
        throw "Нет каталога assets в $repoRoot — установка неполная."
    }
    Copy-Item -Path $srcAssets -Destination (Join-Path $staging 'assets') -Recurse -Force
    $assetCount = (Get-ChildItem (Join-Path $staging 'assets') -Recurse -File | Measure-Object).Count
    Write-Step "ассеты: $assetCount файлов"

    # --- 3.2 Архив ядра ---
    if ($ZipPath) {
        if (-not (Test-Path $ZipPath)) {
            throw "Архив не найден: $ZipPath"
        }
        $zip = (Resolve-Path $ZipPath).Path
        Write-Step "архив: $zip (локальный)"
    } else {
        $zip = Join-Path $work 'Xray-windows-64.zip'
        Write-Step "скачиваю $XrayUrl"
        # PS 5.1 по умолчанию может не согласовать TLS 1.2 с GitHub.
        $oldProtocol = [Net.ServicePointManager]::SecurityProtocol
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -Uri $XrayUrl -OutFile $zip -UseBasicParsing
        } finally {
            [Net.ServicePointManager]::SecurityProtocol = $oldProtocol
        }
        Write-Step "скачано $([math]::Round((Get-Item $zip).Length / 1MB, 1)) МБ"
    }

    Assert-Hash -Path $zip -Expected $ZipSha256 -What 'архив Xray'

    $unpacked = Join-Path $work 'unpacked'
    Expand-Archive -Path $zip -DestinationPath $unpacked -Force

    $sourceExe = Join-Path $unpacked 'xray.exe'
    if (-not (Test-Path $sourceExe)) {
        throw "В архиве нет xray.exe — это не тот файл."
    }
    # Главная проверка: клиент сверяет именно этот хеш и иначе не запустится.
    Assert-Hash -Path $sourceExe -Expected $CoreSha256 -What 'xray.exe'

    $stagingCoreDir = Join-Path $staging ".cache\extracted\xray-$XrayVersion"
    # Имя меняется на lvpn-core.exe: так его ждёт EnginePaths::resolve().
    Copy-Item -Path $sourceExe -Destination (Join-Path $stagingCoreDir 'lvpn-core.exe') -Force
    Write-Step "ядро: .cache\extracted\xray-$XrayVersion\lvpn-core.exe"

    foreach ($name in $CoreSideFiles) {
        $from = Join-Path $unpacked $name
        if (-not (Test-Path $from)) {
            throw "В архиве нет $name — ядро не сможет работать без него."
        }
        Copy-Item -Path $from -Destination (Join-Path $stagingCoreDir $name) -Force
        Write-Step "  $name"
    }

    # --- 3.3 Проверка staging до переноса ---
    $problems = @()
    if (-not (Test-Path (Join-Path $staging 'LocalVPN.exe'))) { $problems += 'нет LocalVPN.exe' }
    if (-not (Test-Path (Join-Path $stagingCoreDir 'lvpn-core.exe'))) { $problems += 'нет lvpn-core.exe' }
    foreach ($name in $CoreSideFiles) {
        if (-not (Test-Path (Join-Path $stagingCoreDir $name))) { $problems += "нет $name" }
    }
    if (-not (Test-Path (Join-Path $staging 'assets\Roboto-Regular.ttf'))) {
        $problems += 'нет шрифта Roboto-Regular.ttf'
    }
    if (-not (Test-Path (Join-Path $staging 'assets\emoji'))) {
        $problems += 'нет иконок стран assets\emoji'
    }
    if (-not (Test-Path (Join-Path $staging 'assets\singleVPN.ico'))) {
        $problems += 'нет иконки assets\singleVPN.ico'
    }
    if ($problems.Count -gt 0) {
        throw ("Подготовка неполная:`n  " + ($problems -join "`n  "))
    }
    Write-Step 'проверка подготовки пройдена'

    # --- 4. Перенос в каталог установки ---

    Write-Head '4. Установка'

    if (-not (Test-Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        Write-Step "создан каталог $InstallDir"
    }

    $oldRemoved = Install-Exe -Source (Join-Path $staging 'LocalVPN.exe') -Destination $targetExe
    Write-Step 'клиент установлен'
    if (-not $oldRemoved) {
        Write-Step 'прежний exe остался как LocalVPN.exe.old: он запущен, удалится после выхода'
    }

    # Каталог ассетов заменяется целиком: старые иконки от прошлой версии
    # иначе смешивались бы с новыми. Копируем рядом и только потом
    # подменяем, чтобы при сбое не остаться без шрифта и иконок.
    $assetsNew = "$targetAssets.new"
    if (Test-Path $assetsNew) {
        Remove-Item -Path $assetsNew -Recurse -Force
    }
    Copy-Item -Path (Join-Path $staging 'assets') -Destination $assetsNew -Recurse -Force
    if (Test-Path $targetAssets) {
        # assets мог быть файлом, а не каталогом — тогда -Recurse не нужен.
        if ((Get-Item $targetAssets).PSIsContainer) {
            Remove-Item -Path $targetAssets -Recurse -Force
        } else {
            Remove-Item -Path $targetAssets -Force
        }
    }
    Move-Item -Path $assetsNew -Destination $targetAssets -Force
    Write-Step 'ассеты установлены'

    if (-not (Test-Path $coreDir)) {
        New-Item -ItemType Directory -Path $coreDir -Force | Out-Null
    }
    Copy-Item -Path (Join-Path $stagingCoreDir '*') -Destination $coreDir -Force
    Write-Step 'ядро установлено'
} finally {
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}

# --- 5. Итог --------------------------------------------------------------

Write-Head '5. Проверка установки'

$problems = @()
if (-not (Test-Path $targetExe)) { $problems += 'нет LocalVPN.exe' }
if (-not (Test-Path $coreExe)) { $problems += 'нет lvpn-core.exe' }
foreach ($name in $CoreSideFiles) {
    if (-not (Test-Path (Join-Path $coreDir $name))) { $problems += "нет $name" }
}
if (-not (Test-Path (Join-Path $targetAssets 'Roboto-Regular.ttf'))) {
    $problems += 'нет шрифта Roboto-Regular.ttf'
}
if (-not (Test-Path (Join-Path $targetAssets 'emoji'))) {
    $problems += 'нет иконок стран assets\emoji'
}
if (-not (Test-Path (Join-Path $targetAssets 'singleVPN.ico'))) {
    $problems += 'нет иконки assets\singleVPN.ico'
}

if ($problems.Count -gt 0) {
    throw ("Установка неполная:`n  " + ($problems -join "`n  "))
}

Write-Step 'всё на месте'
if ((Get-Sha256 $coreExe) -eq $CoreSha256) {
    Write-Step 'ядро совпадает с закреплённым хешем'
}

# --- 6. Ярлык на рабочем столе -------------------------------------------

# Ярлык нужен с иконкой: если IconLocation указывает на несуществующий файл,
# Windows рисует белый лист, и ярлык выглядит битым. Раньше .ico не было в
# assets вовсе, и ярлык с такой ссылкой показывался пустой страницей.
$desktop = [Environment]::GetFolderPath('Desktop')
$iconPath = Join-Path $targetAssets 'singleVPN.ico'
if ($desktop -and (Test-Path -LiteralPath $iconPath)) {
    $linkPath = Join-Path $desktop 'singleVPN.lnk'
    try {
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($linkPath)
        $shortcut.TargetPath = $targetExe
        $shortcut.WorkingDirectory = $InstallDir
        $shortcut.IconLocation = "$iconPath,0"
        $shortcut.Description = 'singleVPN'
        $shortcut.Save()
        Write-Step "ярлык на рабочем столе: $linkPath"
    } catch {
        # Ярлык — удобство, а не часть установки: его отсутствие не должно
        # валить уже выполненную установку.
        Write-Step "ярлык не создан: $($_.Exception.Message)"
    }
}

Write-Host ''
Write-Host 'Готово.' -ForegroundColor Green
Write-Host ''
Write-Host 'Дальше:'
Write-Host "  1. Запусти $targetExe"
Write-Host '  2. Нажми кнопку + подписка и вставь ссылку на подписку'
Write-Host '  3. Режим "весь трафик" (TUN) требует прав администратора:'
Write-Host '     создание адаптера, маршруты и WFP-блокировки без них не работают.'
Write-Host ''
Write-Host 'Данные клиента (подписка, настройки, скрытые серверы):'
Write-Host "  $env:USERPROFILE\.local-share\local-vpn-client\"
Write-Host 'Они не в каталоге установки: переустановка их не затрагивает.'
