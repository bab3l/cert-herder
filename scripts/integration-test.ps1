$ErrorActionPreference = "Stop"
if (Test-Path -LiteralPath .env) {
	Get-Content -LiteralPath .env | ForEach-Object {
		$line = $_.Trim()
		if ($line -match '^\s*#' -or $line -eq "") { return }
		$eq = $line.IndexOf("=")
		if ($eq -lt 1) { return }
		$key = $line.Substring(0, $eq).Trim()
		$val = $line.Substring($eq + 1).Trim()
		if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
			$val = $val.Substring(1, $val.Length - 2)
		}
		Set-Item -Path "env:$key" -Value $val
	}
}
$env:CERT_HERDER_INTEGRATION = "1"
# Defaults for docker-compose.integration.yml (override via .env or shell).
if (-not $env:CERT_HERDER_SESSION_REDIS_ADDR) {
	$env:CERT_HERDER_SESSION_REDIS_ADDR = "127.0.0.1:6379"
}
go test -tags=integration -count=1 -timeout=15m ./...
