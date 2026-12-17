param(
    [string]$ReleaseNotes = "Updated build with latest fixes."
)

$ErrorActionPreference = "Stop"
$jdk = (Get-ChildItem "C:\Program Files\Eclipse Adoptium\jdk-17*" | Select-Object -First 1).FullName
if (-not $jdk) { throw "JDK 17 not found under C:\Program Files\Eclipse Adoptium" }

$env:JAVA_HOME = $jdk
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$env:PATH = "$jdk\bin;$env:ANDROID_HOME\platform-tools;$env:PATH"

$androidDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $androidDir
$gradleFile = Join-Path $androidDir "app\build.gradle.kts"
$gradleText = Get-Content $gradleFile -Raw

$versionCode = [regex]::Match($gradleText, 'versionCode\s*=\s*(\d+)').Groups[1].Value
$versionName = [regex]::Match($gradleText, 'versionName\s*=\s*"([^"]+)"').Groups[1].Value
if (-not $versionCode -or -not $versionName) {
    throw "Could not parse versionCode / versionName from app/build.gradle.kts"
}

Push-Location $androidDir
try {
    .\gradlew assembleDebug --no-daemon
} finally {
    Pop-Location
}

$apkSrc = Join-Path $androidDir "app\build\outputs\apk\debug\app-debug.apk"
$relDir = Join-Path $repoRoot "backend\releases"
$docsDir = Join-Path $repoRoot "docs"
New-Item -ItemType Directory -Force $relDir, $docsDir | Out-Null

Copy-Item $apkSrc (Join-Path $relDir "inbox-shield.apk") -Force
Copy-Item $apkSrc (Join-Path $docsDir "inbox-shield.apk") -Force

$metaObj = @{
    version_code = [int]$versionCode
    version_name = $versionName
    release_notes = $ReleaseNotes
    download_page_url = "https://sargonitish.github.io/HackNorth/"
    apk_url = "https://sargonitish.github.io/HackNorth/inbox-shield.apk"
}
$metaJson = $metaObj | ConvertTo-Json -Depth 2
Set-Content -Path (Join-Path $relDir "latest.json") -Value $metaJson -Encoding UTF8
Set-Content -Path (Join-Path $docsDir "latest.json") -Value $metaJson -Encoding UTF8

$pyExe = Join-Path $repoRoot "backend\.venv\Scripts\python.exe"
$backendDir = Join-Path $repoRoot "backend"
& $pyExe -c "import json, sys; from pathlib import Path; sys.path.insert(0, r'$backendDir'); import website; meta = json.loads(Path(r'$docsDir\latest.json').read_text(encoding='utf-8-sig')); size = Path(r'$docsDir\inbox-shield.apk').stat().st_size; Path(r'$docsDir\index.html').write_text(website.render_download_page(meta, size, apk_href='./inbox-shield.apk'), encoding='utf-8')"

Write-Output "Published Inbox Shield v$versionName (build $versionCode) to $relDir and $docsDir"
