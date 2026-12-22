# Compare PEGlance's verdict on signatures with the one Windows gives itself.
#
#   ./scripts/compare_with_windows.ps1 -Tool path/to/peglance.dll
#
# Takes signed programs that are installed on this computer, asks both, then
# changes one byte in copies of some of them and asks both again. The copies are
# only read, never started, and are removed at the end.
param(
    [Parameter(Mandatory)] [string] $Tool,
    [string[]] $Folder = @("$env:ProgramFiles\dotnet", "$env:ProgramFiles\Git", "$env:ProgramFiles\PowerShell", "$env:ProgramFiles\Common Files"),
    [int] $Limit = 600,
    [int] $Changed = 60
)
$ErrorActionPreference = 'Stop'

function Ask([string[]] $Paths) {
    $answer = @{}
    for ($i = 0; $i -lt $Paths.Count; $i += 50) {
        $part = $Paths[$i..([Math]::Min($i + 49, $Paths.Count - 1))]
        $json = & dotnet $Tool --json @part 2>$null | Out-String | ConvertFrom-Json
        foreach ($f in $json.files) { $answer[$f.path] = $f.signature.state }
    }
    $answer
}

function Compare-Verdict([string[]] $Paths, [string] $Title) {
    $ours = Ask $Paths
    $count = @{}; $wrong = 0
    foreach ($p in $Paths) {
        if (-not $ours.ContainsKey($p)) { continue }
        $windows = Get-AuthenticodeSignature -LiteralPath $p
        if ($windows.SignatureType -eq 'Catalog') { continue }   # signed outside the file
        $expected = switch ($windows.Status) { 'Valid' { 'intact' } 'NotSigned' { 'none' } 'HashMismatch' { 'fileChanged' } default { $null } }
        if (-not $expected) { $count["left out: $($windows.Status)"]++; continue }
        $count["$expected"]++
        if ($ours[$p] -ne $expected) { $wrong++; Write-Host "$p`: PEGlance $($ours[$p]), Windows $($windows.Status)" }
    }
    Write-Host "$Title`: $wrong different; $(($count.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', ')"
    if ($wrong -or -not $count.Count) { $script:failed = $true }
}

$failed = $false
$files = $Folder | Where-Object { Test-Path $_ } |
    ForEach-Object { Get-ChildItem $_ -Recurse -File -Include *.dll, *.exe -ErrorAction SilentlyContinue } |
    Where-Object { $_.Length -lt 20MB } | Sort-Object FullName | ForEach-Object FullName
if ($files.Count -gt $Limit) { $step = $files.Count / $Limit; $files = 0..($Limit - 1) | ForEach-Object { $files[[int][Math]::Floor($_ * $step)] } }
Compare-Verdict $files 'As installed'

$temp = Join-Path ([IO.Path]::GetTempPath()) "peglance-$PID"
New-Item -ItemType Directory $temp | Out-Null
try {
    $random = [Random]::new(1)
    $copies = $files | Where-Object { (Get-AuthenticodeSignature -LiteralPath $_).SignatureType -eq 'Authenticode' } | Select-Object -First $Changed | ForEach-Object {
        $bytes = [IO.File]::ReadAllBytes($_)
        $at = $random.Next(1024, [int]($bytes.Length / 2))
        $bytes[$at] = $bytes[$at] -bxor 1
        $copy = Join-Path $temp "$($random.Next()).dll"
        [IO.File]::WriteAllBytes($copy, $bytes)
        $copy
    }
    Compare-Verdict $copies 'One byte changed'
}
finally { Remove-Item $temp -Recurse -Force }
exit [int]$failed
