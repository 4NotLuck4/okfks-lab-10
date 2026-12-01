param([string]$OutputDirectory = (Join-Path $PSScriptRoot 'Результаты VirusTotal'))
$ErrorActionPreference = 'Stop'
$secureKey = Read-Host 'API-ключ VirusTotal (ввод скрыт)' -AsSecureString
$key = [System.Net.NetworkCredential]::new('', $secureKey).Password
$headers = @{ 'x-apikey' = $key }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$hashes = @(
 '0fc83e059237b6abe43e4c839ea73c265d9eba6be0a816cdc8a189bae60f9d1b',
 '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
 '7f4f467a8a5274cf7ae5d3565149e0eea55e0e794649d2482a297b6a37f8791d',
 'b45a8ed74a4fa6897139bf9c616639811f0304d6f59efef8fc55301e9ab43998',
 'c6fc1cb7a045dadcf3b23e9f9fc100d7f93997bf0e1d10ea5a9216bf5e11a4b4'
)
$urls = @('https://www.microsoft.com/', 'https://www.wikipedia.org/', 'https://www.python.org/', 'https://github.com/', 'https://www.mozilla.org/')
$items = @()
foreach ($hash in $hashes) { $items += @{ Kind='file'; Value=$hash; Id=$hash } }
foreach ($url in $urls) {
 $id = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($url)).TrimEnd('=').Replace('+','-').Replace('/','_')
 $items += @{ Kind='url'; Value=$url; Id=$id }
}
$rows = @()
$index = 0
foreach ($item in $items) {
 if ($index -gt 0) { Start-Sleep -Seconds 16 }
 $index++
 Write-Host "[$index/10] $($item.Value)"
 $endpoint = if ($item.Kind -eq 'file') { 'files' } else { 'urls' }
 $link = "https://www.virustotal.com/gui/$($item.Kind)/$($item.Id)"
 try {
  $response = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/$endpoint/$($item.Id)" -Headers $headers -TimeoutSec 60
  $response | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath (Join-Path $OutputDirectory "$index.json") -Encoding utf8
  $a = $response.data.attributes
  $s = $a.last_analysis_stats
  $date = if ($a.last_analysis_date) { [DateTimeOffset]::FromUnixTimeSeconds($a.last_analysis_date).ToString('u') } else { '' }
  $status = if (-not $s) { 'Нет статистики анализа' } elseif ($s.malicious -gt 0) { 'Есть вредоносные детекты; оценить названия угроз' } elseif ($s.suspicious -gt 0) { 'Есть подозрительные детекты' } else { 'Вредоносные и подозрительные детекты отсутствуют' }
  $rows += [pscustomobject]@{ Object=$item.Value; Name=$a.meaningful_name; Type=$a.type_description; Size=$a.size; AnalysisUTC=$date; Malicious=$s.malicious; Suspicious=$s.suspicious; Harmless=$s.harmless; Undetected=$s.undetected; Status=$status; Report=$link }
 } catch {
  $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
  $status = switch ($code) { 401 { 'Ошибка авторизации' }; 403 { 'Доступ запрещён' }; 404 { 'Объект отсутствует в базе; это не оценка безопасности' }; 429 { 'Превышена квота API' }; default { "Не удалось получить отчёт (HTTP $code)" } }
  $rows += [pscustomobject]@{ Object=$item.Value; Name=''; Type=''; Size=''; AnalysisUTC=''; Malicious=''; Suspicious=''; Harmless=''; Undetected=''; Status=$status; Report=$link }
  Write-Warning $status
  if ($code -in @(401,403,429)) { break }
 }
}
$rows | Export-Csv -LiteralPath (Join-Path $OutputDirectory 'summary.csv') -NoTypeInformation -Encoding utf8BOM
$key = $null
$headers.Clear()
Write-Host "Готово: $OutputDirectory. Сохранены исходные JSON и таблица summary.csv. Выполнено получение существующих отчётов, без повторного сканирования."
