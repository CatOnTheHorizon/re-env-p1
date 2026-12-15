param(
  [string]$Endpoint = "http://localhost:13337/mcp",
  [string]$Tool,
  [string]$ArgumentsJson = "{}",
  [string]$Method = "tools/call",
  [int]$TimeoutSec = 60
)

if ($Method -eq "initialize") {
  $payload = @{
    jsonrpc = "2.0"
    id = 1
    method = "initialize"
    params = @{
      protocolVersion = "2024-11-05"
      capabilities = @{}
      clientInfo = @{ name = "codex"; version = "1.0" }
    }
  }
} elseif ($Method -eq "tools/list") {
  $payload = @{ jsonrpc = "2.0"; id = 1; method = "tools/list"; params = @{} }
} else {
  if (-not $Tool) {
    throw "Tool is required when Method is tools/call"
  }
  $arguments = $ArgumentsJson | ConvertFrom-Json
  $payload = @{
    jsonrpc = "2.0"
    id = 1
    method = "tools/call"
    params = @{ name = $Tool; arguments = $arguments }
  }
}

$body = $payload | ConvertTo-Json -Depth 30
$response = Invoke-WebRequest -UseBasicParsing -Method Post -Uri $Endpoint -ContentType "application/json" -Body $body -TimeoutSec $TimeoutSec
$json = $response.Content | ConvertFrom-Json

if ($json.error) {
  $json.error | ConvertTo-Json -Depth 20
  exit 1
}

if ($json.result.structuredContent) {
  $json.result.structuredContent | ConvertTo-Json -Depth 50
} elseif ($json.result.content) {
  $json.result.content | ConvertTo-Json -Depth 50
} else {
  $json | ConvertTo-Json -Depth 50
}
