#Requires -Version 7.2
param([string]$Makensis)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows required' }
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$payload = Join-Path $dist 'LeeSandbox'
$version = (Get-Content -Raw -LiteralPath "$root/VERSION").Trim()
if($version -notmatch '^(\d+\.\d+\.\d+)(?:-[a-zA-Z0-9.-]+)?$'){throw 'Bad VERSION'}
$numeric = $Matches[1] + '.0'
$base = "LeeSandbox-$version-windows-amd64"
$installer = Join-Path $dist "$base-setup.exe"
$zip = Join-Path $dist "$base.zip"
$hashes = Join-Path $dist "$base-SHA256SUMS.txt"
foreach($path in $dist,$payload,"$payload/runtime-assets") {
  $item=Get-Item -LiteralPath $path
  if(!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Unexpected location $path"}
}
foreach($target in $installer,$zip,$hashes){if(Test-Path -LiteralPath $target){throw "Output exists $target"}}
$manifest=Get-Content -LiteralPath "$payload/update-manifest.json" -Raw | ConvertFrom-Json
$meta=Get-Content -LiteralPath "$payload/build-info.json" -Raw | ConvertFrom-Json
$commit=(git -C $root rev-parse HEAD)
if ($LASTEXITCODE -or $commit -notmatch '^[0-9a-f]{40}$' -or $meta.git_dirty -or $manifest.git_commit -cne $commit -or $meta.git_commit -cne $commit -or $meta.version -cne $version -or $manifest.version -cne $version) {throw 'Payload has different source or version'}
$expected=@('LeeSandbox.exe','sandbox.exe','sandbox.cmd','claude-sandbox.cmd','LICENSE.txt','build-info.json','runtime-assets/manifest.json','runtime-assets/guestd-linux-amd64','runtime-assets/sbx-guestd.service','runtime-assets/mihomo-windows-amd64.exe','runtime-assets/sing-box-windows-amd64.exe','runtime-assets/xray-windows-amd64.exe')
if(Compare-Object -CaseSensitive -ReferenceObject $expected -DifferenceObject @($manifest.files.path)){throw 'Unexpected Windows files'}
foreach($item in $manifest.files){
  $p=Join-Path $payload $item.path
  $f=Get-Item -LiteralPath $p
  if($f.Length -ne $item.size -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $p).Hash -ne $item.sha256){throw "Changed payload $p"}
}
$zipInput=Join-Path $dist 'LeeSandbox.zip'
$archive=[IO.Compression.ZipFile]::OpenRead($zipInput)
try {
  $entries=@($archive.Entries | Where-Object { $_.Name })
  if(Compare-Object -CaseSensitive -ReferenceObject ($expected+'update-manifest.json') -DifferenceObject @($entries | ForEach-Object { $_.FullName.Replace('\','/') -creplace '^LeeSandbox/','' })){throw 'ZIP file set mismatch'}
  foreach ($entry in $entries) {
    $name=$entry.FullName.Replace('\','/')
    if(!$name.StartsWith('LeeSandbox/')){throw 'ZIP path mismatch'}
    $stream=$entry.Open()
    try {$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))}
    finally {$stream.Dispose()}
    if((Get-FileHash -LiteralPath (Join-Path $dist $name)).Hash -ne $hash){throw "ZIP differs $name"}
  }
}finally{$archive.Dispose()}
if(!$Makensis){
  $Makensis=(Get-Command makensis.exe -ErrorAction SilentlyContinue).Source
  if(!$Makensis){$Makensis=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'NSIS/makensis.exe'}
}
$Makensis=(Resolve-Path -LiteralPath $Makensis).Path
Push-Location -LiteralPath "$root/packaging/windows"
try{
  & $Makensis '/V3' "/DAPP_DIR=$payload" "/DVERSION=$version" "/DVERSION_NUMERIC=$numeric" "/DOUTPUT_FILE=$installer" 'Sbx.nsi'
  if($LASTEXITCODE -or (Get-Item -LiteralPath $installer).VersionInfo.ProductVersion -cne $version){throw 'Installer verification failed'}
} finally {Pop-Location}
Copy-Item -LiteralPath $zipInput -Destination $zip
@($zip,$installer) | ForEach-Object { (Get-FileHash -LiteralPath $_).Hash.ToLowerInvariant()+'  '+[IO.Path]::GetFileName($_) } | Set-Content -LiteralPath $hashes -Encoding ascii
Get-Content -LiteralPath $hashes
