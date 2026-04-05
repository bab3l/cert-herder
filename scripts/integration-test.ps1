param(
	[string] $Run = "",
	[switch] $TestVerbose,
	[Parameter(ValueFromRemainingArguments = $true)]
	[string[]] $GoTestArgs = @()
)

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

# Friendly aliases if .env uses shorter names
if (-not $env:CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID) {
	if ($env:CERT_HERDER_INTEGRATION_ZONE_ID) {
		$env:CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID = $env:CERT_HERDER_INTEGRATION_ZONE_ID
	}
	elseif ($env:R53_HOSTED_ZONE_ID) {
		$env:CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID = $env:R53_HOSTED_ZONE_ID
	}
	elseif ($env:ZONE_ID) {
		$env:CERT_HERDER_INTEGRATION_R53_HOSTED_ZONE_ID = $env:ZONE_ID
	}
}
if (-not $env:CERT_HERDER_INTEGRATION_LE_DOMAIN) {
	if ($env:LE_DOMAIN) { $env:CERT_HERDER_INTEGRATION_LE_DOMAIN = $env:LE_DOMAIN }
}

$env:CERT_HERDER_INTEGRATION = "1"
# Defaults for docker-compose.integration.yml (override via .env or shell).
if (-not $env:CERT_HERDER_SESSION_REDIS_ADDR) {
	$env:CERT_HERDER_SESSION_REDIS_ADDR = "127.0.0.1:6379"
}
if (-not $env:CERT_HERDER_DATABASE_URL) {
	$env:CERT_HERDER_DATABASE_URL = "postgres://cert:cert@127.0.0.1:5433/certherder?sslmode=disable"
}

$pkgs = $GoTestArgs
if ($null -eq $pkgs -or $pkgs.Count -eq 0) {
	$pkgs = @("./...")
}
$gt = @("test", "-tags=integration", "-count=1", "-timeout=35m")
if ($Run -ne "") {
	$gt += "-run", $Run
}
if ($TestVerbose) {
	$gt += "-v"
}
$gt += $pkgs
& go @gt
