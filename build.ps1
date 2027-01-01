$ErrorActionPreference = 'Stop'
$proj = $PSScriptRoot
$sdk = 'D:\android-sdk'
$buildTools = "$sdk\build-tools\30.0.3"
$androidJar = "$sdk\platforms\android-33\android.jar"
$jdk = 'C:\Program Files\Java\jdk-17\bin'
$py = 'C:\msys64\mingw64\bin\python3.exe'

Set-Location $proj
foreach ($d in @('build\stubs-classes','build\app-classes','build\dex')) {
    if (Test-Path $d) { Remove-Item -Recurse -Force $d }
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}

Write-Host '[1] compile xposed stubs'
& "$jdk\javac.exe" -encoding UTF-8 -source 8 -target 8 -bootclasspath "$androidJar" -d build\stubs-classes (Get-ChildItem stubs -Recurse -Filter *.java | ForEach-Object FullName | ForEach-Object { $_ }) 2>&1 | Out-String | Write-Host

Write-Host '[2] compile module'
$src = (Get-ChildItem src -Recurse -Filter *.java | ForEach-Object FullName | ForEach-Object { $_ })
& "$jdk\javac.exe" -encoding UTF-8 -source 8 -target 8 -classpath "$androidJar;build\stubs-classes" -bootclasspath "$androidJar" -d build\app-classes $src 2>&1 | Out-String | Write-Host

Write-Host '[3] jar app classes'
& "$jdk\jar.exe" cf build\app.jar -C build\app-classes . 2>&1 | Out-String | Write-Host

Write-Host '[4] d8'
& "$jdk\java.exe" -cp "$buildTools\lib\*" com.android.tools.r8.D8 --min-api 26 --lib $androidJar --output build\dex build\app.jar 2>&1 | Out-String | Write-Host

Write-Host '[5] aapt2 compile'
if (Test-Path build\res.zip) { Remove-Item -Force build\res.zip }
& "$buildTools\aapt2.exe" compile --dir res -o build\res.zip 2>&1 | Out-String | Write-Host

Write-Host '[6] aapt2 link'
if (Test-Path build\base.apk) { Remove-Item -Force build\base.apk }
if (Test-Path build\gen) { Remove-Item -Recurse -Force build\gen }
& "$buildTools\aapt2.exe" link -I $androidJar --manifest AndroidManifest.xml -A assets -o build\base.apk --java build\gen build\res.zip 2>&1 | Out-String | Write-Host

Write-Host '[7] package classes.dex'
$pyScript = @'
import sys, zipfile, os
base, dex, out = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(base) as zin, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        if item.filename == 'classes.dex':
            continue
        zout.writestr(item, zin.read(item.filename))
    zout.write(dex, 'classes.dex')
print('wrote', out, os.path.getsize(out))
'@
Set-Content -LiteralPath build\pack.py -Value $pyScript -Encoding UTF8
& $py build\pack.py build\base.apk build\dex\classes.dex build\unsigned.apk 2>&1 | Out-String | Write-Host

Write-Host '[8] zipalign'
if (Test-Path build\aligned.apk) { Remove-Item -Force build\aligned.apk }
& "$buildTools\zipalign.exe" -f 4 build\unsigned.apk build\aligned.apk 2>&1 | Out-String | Write-Host

Write-Host '[9] sign'
if (-not (Test-Path build\key.jks)) {
    & "$jdk\keytool.exe" -genkeypair -keystore build\key.jks -alias key -keyalg RSA -keysize 2048 -validity 10000 -storepass android -keypass android -dname "CN=FUNLOADER" 2>&1 | Out-String | Write-Host
}
if (Test-Path build\signed.apk) { Remove-Item -Force build\signed.apk }
& "$jdk\java.exe" -jar "$buildTools\lib\apksigner.jar" sign --ks build\key.jks --ks-pass pass:android --key-pass pass:android --v1-signing-enabled true --v2-signing-enabled true --out build\signed.apk build\aligned.apk 2>&1 | Out-String | Write-Host
& "$buildTools\zipalign.exe" -c -v 4 build\signed.apk 2>&1 | Select-Object -Last 3 | Out-String | Write-Host
Get-Item build\signed.apk | Select-Object FullName,Length

