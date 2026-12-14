[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "down", "ps", "migrate", "smoke", "test", "chat", "e2e", "tunnel", "setup-domains")]
    [string]$Command = "ps",

    [string]$Prompt = "Halo AI Gateway, apakah koneksi aman dan aktif?",
    [string]$Model = "internal-chat",
    [string]$ApiKey = "gw_dev_local_test_key_0001",
    [string]$BindHost = "0.0.0.0",
    [switch]$Background
)

$ErrorActionPreference = "Stop"

# Ensure Podman, Go, and Python 3.13 Scripts (podman-compose) are on PATH for child processes
foreach ($dir in @(
    (Join-Path $env:LOCALAPPDATA "Programs\Podman"),
    "C:\Program Files\Go\bin",
    (Join-Path $env:APPDATA "Python\Python313\Scripts"),
    (Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\Scripts")
)) {
    if ((Test-Path $dir) -and -not (($env:PATH -split ";") -contains $dir)) {
        $env:PATH = "$dir;$env:PATH"
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ComposeFile = Join-Path $RepoRoot "deploy\compose\docker-compose.yml"
$EnvFile = Join-Path $RepoRoot ".env"

function Resolve-GoBin {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = "C:\Program Files\Go\bin\go.exe"
    if (Test-Path $fallback) { return $fallback }
    throw "Go binary not found in PATH or $fallback"
}

function Resolve-ContainerCli {
    $podmanCmd = Get-Command podman -ErrorAction SilentlyContinue
    if ($podmanCmd) { return @{ Cli = $podmanCmd.Source; Kind = "podman" } }
    $podmanFallback = Join-Path $env:LOCALAPPDATA "Programs\Podman\podman.exe"
    if (Test-Path $podmanFallback) { return @{ Cli = $podmanFallback; Kind = "podman" } }

    $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
    if ($dockerCmd) { return @{ Cli = $dockerCmd.Source; Kind = "docker" } }

    throw "Neither podman nor docker was found."
}

function Ensure-ContainerConnection {
    param([hashtable]$Runtime)
    if ($Runtime.Kind -ne "podman") { return $true }

    & $Runtime.Cli ps -q 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { return $true }

    if (-not $env:CONTAINER_HOST) {
        $ssOut = & wsl -d podman-machine-default -- ss -tlnp 2>$null
        $sshdLine = $ssOut | Where-Object { $_ -match "sshd" } | Select-Object -First 1
        $sshKey = Join-Path $env:USERPROFILE ".local\share\containers\podman\machine\machine"
        if ($sshdLine -and ($sshdLine -match ":(\d+)\s") -and (Test-Path $sshKey)) {
            $port = $Matches[1]
            $env:CONTAINER_HOST = "ssh://root@127.0.0.1:$port/run/podman/podman.sock"
            $env:CONTAINER_SSHKEY = $sshKey
            Write-Host "Auto-detected Podman WSL socket on 127.0.0.1:$port"
            & $Runtime.Cli ps -q 2>$null | Out-Null
            return ($LASTEXITCODE -eq 0)
        }
    }
    return $false
}

function Invoke-Compose {
    param([string[]]$ComposeArgs)
    $runtime = Resolve-ContainerCli
    if (-not (Ensure-ContainerConnection -Runtime $runtime)) {
        throw "Unable to connect to container runtime ($($runtime.Kind)). Check 'podman machine list' / 'wsl -l -v'."
    }
    $envArgs = @()
    if (Test-Path $EnvFile) {
        $envArgs = @("--env-file", $EnvFile)
    }
    $allArgs = @("compose") + $envArgs + @("-f", $ComposeFile) + $ComposeArgs
    & $runtime.Cli @allArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Compose command failed with exit code $LASTEXITCODE"
    }
}

function Get-EnvValue {
    param([string]$Key, [string]$DefaultValue)
    if (Test-Path $EnvFile) {
        $line = Get-Content $EnvFile | Where-Object { $_ -match "^\s*$([regex]::Escape($Key))=" } | Select-Object -First 1
        if ($line) {
            return ($line -split "=", 2)[1].Trim()
        }
    }
    return $DefaultValue
}

function Invoke-SmokeHttp {
    param(
        [string]$Method,
        [string]$Url,
        [string]$BodyJson = "",
        [hashtable]$Headers = @{},
        [bool]$UseWsl = $false
    )
    if (-not $UseWsl) {
        $params = @{ Uri = $Url; Method = $Method; TimeoutSec = 15 }
        if ($Headers.Count -gt 0) { $params.Headers = $Headers }
        if ($BodyJson -ne "") {
            $params.ContentType = "application/json"
            $params.Body = $BodyJson
        }
        return Invoke-RestMethod @params
    }

    $curlArgs = @("-d", "podman-machine-default", "--", "curl", "-sfS", "-X", $Method.ToUpperInvariant())
    foreach ($k in $Headers.Keys) {
        $curlArgs += @("-H", "${k}: $($Headers[$k])")
    }
    if ($BodyJson -ne "") {
        $curlArgs += @("-H", "Content-Type: application/json", "--data-binary", "@-")
        $raw = $BodyJson | & wsl @curlArgs $Url
    }
    else {
        $raw = & wsl @curlArgs $Url
    }
    if ($LASTEXITCODE -ne 0) {
        throw "WSL curl failed for $Method $Url (exit $LASTEXITCODE)"
    }
    $text = ($raw -join "`n").Trim()
    if ($text -eq "") { return $null }
    try {
        return ($text | ConvertFrom-Json)
    }
    catch {
        return $text
    }
}

function Invoke-SmokeRaw {
    param(
        [string]$Method,
        [string]$Url,
        [string]$BodyJson = "",
        [hashtable]$Headers = @{},
        [bool]$UseWsl = $false
    )
    if (-not $UseWsl) {
        $params = @{ Uri = $Url; Method = $Method; TimeoutSec = 15 }
        if ($Headers.Count -gt 0) { $params.Headers = $Headers }
        if ($BodyJson -ne "") {
            $params.ContentType = "application/json"
            $params.Body = $BodyJson
        }
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            $params.SkipHttpErrorCheck = $true
            $resp = Invoke-WebRequest @params
            $statusCode = [int]$resp.StatusCode
            $rawContent = $resp.Content
        }
        else {
            try {
                $resp = Invoke-WebRequest @params -UseBasicParsing
                $statusCode = [int]$resp.StatusCode
                $rawContent = $resp.Content
            }
            catch {
                $webResp = $_.Exception.Response
                if (-not $webResp) { throw }
                $statusCode = [int]$webResp.StatusCode
                $reader = New-Object System.IO.StreamReader($webResp.GetResponseStream())
                $rawContent = $reader.ReadToEnd()
                $reader.Dispose()
            }
        }
        $parsed = $rawContent
        if ($parsed) {
            try { $parsed = ($parsed | ConvertFrom-Json) } catch {}
        }
        return @{ StatusCode = $statusCode; Body = $parsed }
    }

    $curlArgs = @("-d", "podman-machine-default", "--", "curl", "-sS", "-w", "`n__HTTP_CODE__%{http_code}", "-X", $Method.ToUpperInvariant())
    foreach ($k in $Headers.Keys) {
        $curlArgs += @("-H", "${k}: $($Headers[$k])")
    }
    if ($BodyJson -ne "") {
        $curlArgs += @("-H", "Content-Type: application/json", "--data-binary", "@-")
        $raw = $BodyJson | & wsl @curlArgs $Url
    }
    else {
        $raw = & wsl @curlArgs $Url
    }
    if ($LASTEXITCODE -ne 0) {
        throw "WSL curl failed for $Method $Url (exit $LASTEXITCODE)"
    }
    $joined = ($raw -join "`n")
    $idx = $joined.LastIndexOf("__HTTP_CODE__")
    if ($idx -lt 0) {
        throw "Unexpected curl output without HTTP status marker"
    }
    $bodyText = $joined.Substring(0, $idx).Trim()
    $code = [int]($joined.Substring($idx + "__HTTP_CODE__".Length).Trim())
    $parsed = $bodyText
    if ($bodyText -ne "") {
        try { $parsed = ($bodyText | ConvertFrom-Json) } catch {}
    }
    return @{ StatusCode = $code; Body = $parsed }
}

function Get-WslContainerIp {
    param([string]$ContainerName)
    $runtime = Resolve-ContainerCli
    if ($runtime.Kind -eq "podman") {
        $wslIp = (& wsl -d podman-machine-default -- podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $ContainerName 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -eq 0 -and $wslIp -and $wslIp.Trim() -ne "") {
            return $wslIp.Trim()
        }
    }
    $null = Ensure-ContainerConnection -Runtime $runtime
    $ip = (& $runtime.Cli inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $ContainerName 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or -not $ip) {
        throw "Unable to resolve IP for container $ContainerName"
    }
    return $ip.Trim()
}

switch ($Command) {
    "up" {
        if (-not (Test-Path $EnvFile)) {
            Copy-Item (Join-Path $RepoRoot ".env.example") $EnvFile
            Write-Host "Created .env from .env.example"
        }
        $runtime = Resolve-ContainerCli
        if ($runtime.Kind -eq "podman") {
            if (-not (Ensure-ContainerConnection -Runtime $runtime)) {
                throw "Unable to connect to Podman runtime."
            }
            $buildTargets = @(
                @{ Service = "mock-provider"; Container = "ai-guardrails-mock-provider"; Tag = "localhost/ai-guardrails_mock-provider:latest"; Dir = (Join-Path $RepoRoot "integrations\mock-provider") },
                @{ Service = "gateway"; Container = "ai-guardrails-gateway"; Tag = "localhost/ai-guardrails_gateway:latest"; Dir = (Join-Path $RepoRoot "services\gateway") },
                @{ Service = "guardrails"; Container = "ai-guardrails-guardrails"; Tag = "localhost/ai-guardrails_guardrails:latest"; Dir = (Join-Path $RepoRoot "services\guardrails") },
                @{ Service = "control-plane"; Container = "ai-guardrails-control-plane"; Tag = "localhost/ai-guardrails_control-plane:latest"; Dir = (Join-Path $RepoRoot "services\control-plane") },
                @{ Service = "portal"; Container = "ai-guardrails-portal"; Tag = "localhost/ai-guardrails_portal:latest"; Dir = (Join-Path $RepoRoot "apps\portal") },
                @{ Service = "chat-portal"; Container = "ai-guardrails-chat-portal"; Tag = "localhost/ai-guardrails_chat-portal:latest"; Dir = (Join-Path $RepoRoot "apps\chat-portal") }
            )
            $needsRecreate = $false
            foreach ($bt in $buildTargets) {
                Write-Host "Building $($bt.Tag) with --network=host ..."
                & $runtime.Cli build --network=host -t $bt.Tag $bt.Dir
                if ($LASTEXITCODE -ne 0) {
                    throw "Podman build failed for $($bt.Tag)"
                }
                $newImgId = (& $runtime.Cli image inspect -f "{{.Id}}" $bt.Tag 2>$null | Select-Object -First 1)
                $curImgId = (& $runtime.Cli inspect -f "{{.Image}}" $bt.Container 2>$null | Select-Object -First 1)
                if ($curImgId -and $newImgId -and ($curImgId.Trim() -ne $newImgId.Trim())) {
                    Write-Host "Image changed for $($bt.Container)."
                    $needsRecreate = $true
                }
            }
            if ($needsRecreate) {
                Write-Host "Stopping stack cleanly to recreate updated containers (preserving pg_data volume)..."
                Invoke-Compose -ComposeArgs @("down")
            }
            Invoke-Compose -ComposeArgs @("up", "-d", "--no-build")
        }
        else {
            Invoke-Compose -ComposeArgs @("up", "-d", "--build")
        }
    }
    "down" {
        Invoke-Compose -ComposeArgs @("down")
    }
    "ps" {
        Invoke-Compose -ComposeArgs @("ps")
    }
    "migrate" {
        $runtime = Resolve-ContainerCli
        if (-not (Ensure-ContainerConnection -Runtime $runtime)) {
            throw "Unable to connect to container runtime ($($runtime.Kind))."
        }
        $pgUser = Get-EnvValue -Key "POSTGRES_USER" -DefaultValue "postgres"
        $pgDb = Get-EnvValue -Key "POSTGRES_DB" -DefaultValue "ai_guardrails"

        # Ensure schema_migrations table exists and backfill 00001/00002 if already applied prior to tracking
        $bootstrapSql = @"
CREATE TABLE IF NOT EXISTS schema_migrations (
    filename TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DO `$`$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tenants')
       AND NOT EXISTS (SELECT 1 FROM schema_migrations) THEN
        INSERT INTO schema_migrations (filename) VALUES ('00001_initial_schema.sql'), ('00002_rls_policies.sql') ON CONFLICT DO NOTHING;
    END IF;
END
`$`$;
"@
        $bootstrapSql | & $runtime.Cli exec -i ai-guardrails-postgres psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U $pgUser -d $pgDb
        if ($LASTEXITCODE -ne 0) {
            throw "Failed bootstrapping schema_migrations"
        }

        $migrationFiles = Get-ChildItem (Join-Path $RepoRoot "database\migrations\*.sql") | Sort-Object Name
        foreach ($mf in $migrationFiles) {
            $fname = $mf.Name
            $alreadyRaw = & $runtime.Cli exec ai-guardrails-postgres psql -h 127.0.0.1 -p 18432 -tAc "SELECT 1 FROM schema_migrations WHERE filename = '$fname'" -U $pgUser -d $pgDb
            $already = ("$alreadyRaw").Trim()
            if ($already -eq "1") {
                Write-Host "Skipping $fname (already applied)"
                continue
            }
            Write-Host "Applying /migrations/$fname ..."
            & $runtime.Cli exec ai-guardrails-postgres sh -c "sed '/^-- +goose Down/q' /migrations/$fname | grep -v '^-- +goose' | psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U $pgUser -d $pgDb"
            if ($LASTEXITCODE -ne 0) {
                throw "Failed applying $fname"
            }
            & $runtime.Cli exec ai-guardrails-postgres psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U $pgUser -d $pgDb -c "INSERT INTO schema_migrations (filename) VALUES ('$fname') ON CONFLICT DO NOTHING;"
            if ($LASTEXITCODE -ne 0) {
                throw "Failed recording migration $fname"
            }
        }

        Write-Host "Applying /seeds/dev_seed.sql ..."
        & $runtime.Cli exec ai-guardrails-postgres psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 18432 -U $pgUser -d $pgDb -f /seeds/dev_seed.sql
        if ($LASTEXITCODE -ne 0) {
            throw "Failed applying /seeds/dev_seed.sql"
        }
        Write-Host "Migrations and dev seed applied cleanly."
    }
    "test" {
        $goBin = Resolve-GoBin
        Write-Host "Running Go gateway unit tests..."
        Push-Location (Join-Path $RepoRoot "services\gateway")
        try {
            & $goBin test -v ./...
            if ($LASTEXITCODE -ne 0) { throw "Go gateway tests failed" }
        }
        finally {
            Pop-Location
        }

        Write-Host "Running Go control-plane unit tests..."
        Push-Location (Join-Path $RepoRoot "services\control-plane")
        try {
            & $goBin test -v ./...
            if ($LASTEXITCODE -ne 0) { throw "Go control-plane tests failed" }
        }
        finally {
            Pop-Location
        }

        Write-Host "Running Portal TypeScript/Vite build check..."
        Push-Location (Join-Path $RepoRoot "apps\portal")
        try {
            & npm run build
            if ($LASTEXITCODE -ne 0) { throw "Portal build failed" }
        }
        finally {
            Pop-Location
        }

        Write-Host "Running Chat Portal TypeScript/Vite build check..."
        Push-Location (Join-Path $RepoRoot "apps\chat-portal")
        try {
            & npm run build
            if ($LASTEXITCODE -ne 0) { throw "Chat Portal build failed" }
        }
        finally {
            Pop-Location
        }

        Write-Host "Running mock-provider unit tests..."
        & python -m unittest discover -s (Join-Path $RepoRoot "integrations\mock-provider") -v
        if ($LASTEXITCODE -ne 0) { throw "Mock provider tests failed" }

        $opaCmd = Get-Command opa -ErrorAction SilentlyContinue
        if ($opaCmd) {
            Write-Host "Running OPA Rego unit tests (local opa)..."
            & $opaCmd.Source test (Join-Path $RepoRoot "policies") -v
            if ($LASTEXITCODE -ne 0) { throw "OPA tests failed" }
        }
        else {
            $runtime = Resolve-ContainerCli
            if (Ensure-ContainerConnection -Runtime $runtime) {
                Write-Host "Running OPA Rego unit tests (container)..."
                $policiesPath = Join-Path $RepoRoot "policies"
                & $runtime.Cli run --rm -v "${policiesPath}:/policies:ro" docker.io/openpolicyagent/opa:1.4.2-static test /policies -v
                if ($LASTEXITCODE -ne 0) { throw "OPA tests failed" }

                & $runtime.Cli image exists localhost/ai-guardrails_guardrails:latest 2>$null
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "Running Guardrails pytest suite (container with Presidio)..."
                    & $runtime.Cli run --rm localhost/ai-guardrails_guardrails:latest pytest -p no:cacheprovider -v
                    if ($LASTEXITCODE -ne 0) { throw "Guardrails tests failed" }
                }
                else {
                    Write-Host "Guardrails image not built yet; run '.\scripts\dev.ps1 up' first to run container pytest."
                }
            }
            else {
                Write-Host "OPA CLI not installed and container runtime unreachable; skipping OPA/Guardrails container tests."
            }
        }
    }
    "smoke" {
        $useWsl = $false
        $opaBase = "http://127.0.0.1:18481"
        $mockBase = "http://127.0.0.1:18409"
        $litellmBase = "http://127.0.0.1:18404"
        $gatewayBase = "http://127.0.0.1:18480"
        $guardrailsBase = "http://127.0.0.1:18401"
        $controlBase = "http://127.0.0.1:18488"
        $portalBase = "http://127.0.0.1:18430"
        $chatPortalBase = "http://127.0.0.1:18431"
        $edgeBase = "http://127.0.0.1:18400"

        Write-Host "Checking OPA health..."
        try {
            $null = Invoke-SmokeHttp -Method "Get" -Url "$opaBase/health" -UseWsl $false
        }
        catch {
            $useWsl = $true
            Write-Host "Windows 127.0.0.1 tunnel not active for internal ports; running smoke checks via Podman WSL host network (127.0.0.1:184xx)."
            $null = Invoke-SmokeHttp -Method "Get" -Url "$opaBase/health" -UseWsl $true
        }
        Write-Host "OPA /health OK"

        Write-Host "Evaluating OPA policy decisions (ALLOW, MASK, BLOCK default-deny)..."
        $opaCases = @(
            @{ Name = "ALLOW"; Expected = "ALLOW"; Input = @{ route_allowed = $true; mandatory_ok = $true; block_findings = 0; mask_findings = 0; mask_supported = $true } },
            @{ Name = "MASK"; Expected = "MASK"; Input = @{ route_allowed = $true; mandatory_ok = $true; block_findings = 0; mask_findings = 1; mask_supported = $true } },
            @{ Name = "BLOCK_DEFAULT_DENY"; Expected = "BLOCK"; Input = @{} }
        )
        foreach ($case in $opaCases) {
            $body = (@{ input = $case.Input } | ConvertTo-Json -Depth 4 -Compress)
            $resp = Invoke-SmokeHttp -Method "Post" -Url "$opaBase/v1/data/ai/guardrails/decision" -BodyJson $body -UseWsl $useWsl
            if ($resp.result -ne $case.Expected) {
                throw "OPA case $($case.Name) expected $($case.Expected), got $($resp.result)"
            }
            Write-Host "OPA $($case.Name): $($resp.result)"
        }

        Write-Host "Checking mock-provider /healthz..."
        $mockHealth = Invoke-SmokeHttp -Method "Get" -Url "$mockBase/healthz" -UseWsl $useWsl
        if ($mockHealth.status -ne "ok") { throw "mock-provider unhealthy: $($mockHealth | ConvertTo-Json -Compress)" }
        Write-Host "mock-provider status: $($mockHealth.status)"

        Write-Host "Checking LiteLLM /health/liveliness..."
        $null = Invoke-SmokeHttp -Method "Get" -Url "$litellmBase/health/liveliness" -UseWsl $useWsl
        Write-Host "LiteLLM liveliness OK"

        $masterKey = Get-EnvValue -Key "LITELLM_MASTER_KEY" -DefaultValue "sk-litellm-dev-master-key-change-me"
        Write-Host "Running mock chat completion via LiteLLM..."
        $chatBody = (@{
            model = "internal-chat"
            messages = @(@{ role = "user"; content = "Hello smoke test" })
        } | ConvertTo-Json -Depth 4 -Compress)
        $chatResp = Invoke-SmokeHttp -Method "Post" -Url "$litellmBase/v1/chat/completions" -BodyJson $chatBody -Headers @{ Authorization = "Bearer $masterKey" } -UseWsl $useWsl
        Write-Host "LiteLLM -> mock-provider response: $($chatResp.choices[0].message.content)"

        Write-Host "Checking Go Gateway /healthz and /readyz..."
        $gwHealth = Invoke-SmokeRaw -Method "Get" -Url "$gatewayBase/healthz" -UseWsl $useWsl
        if ($gwHealth.StatusCode -ne 200) { throw "Gateway /healthz expected 200, got $($gwHealth.StatusCode)" }
        $gwReady = Invoke-SmokeRaw -Method "Get" -Url "$gatewayBase/readyz" -UseWsl $useWsl
        if ($gwReady.StatusCode -ne 200) { throw "Gateway /readyz expected 200, got $($gwReady.StatusCode)" }
        Write-Host "Gateway /healthz & /readyz OK"

        Write-Host "Checking Go Gateway auth & authorized models..."
        $badAuth = Invoke-SmokeRaw -Method "Get" -Url "$gatewayBase/v1/models" -Headers @{ Authorization = "Bearer wrong_key" } -UseWsl $useWsl
        if ($badAuth.StatusCode -ne 401) { throw "Expected 401 for bad API key, got $($badAuth.StatusCode)" }
        Write-Host "Gateway bad key -> 401 OK"

        $modelsResp = Invoke-SmokeRaw -Method "Get" -Url "$gatewayBase/v1/models" -Headers @{ Authorization = "Bearer $ApiKey" } -UseWsl $useWsl
        if ($modelsResp.StatusCode -ne 200) { throw "Expected 200 on /v1/models, got $($modelsResp.StatusCode)" }
        $modelIds = @($modelsResp.Body.data | ForEach-Object { $_.id })
        Write-Host "Gateway /v1/models OK: $($modelIds -join ', ')"

        Write-Host "Checking Go Gateway POST /v1/chat/completions (200, 403, 400)..."
        $gwChatBody = (@{ model = "internal-chat"; messages = @(@{ role = "user"; content = "Gateway E2E smoke test" }) } | ConvertTo-Json -Depth 4 -Compress)
        $gwChat = Invoke-SmokeRaw -Method "Post" -Url "$gatewayBase/v1/chat/completions" -BodyJson $gwChatBody -Headers @{ Authorization = "Bearer $ApiKey" } -UseWsl $useWsl
        if ($gwChat.StatusCode -ne 200) { throw "Expected 200 on /v1/chat/completions, got $($gwChat.StatusCode): $($gwChat.Body | ConvertTo-Json -Compress)" }
        Write-Host "Gateway 200 OK (request_id=$($gwChat.Body.request_id)): $($gwChat.Body.choices[0].message.content)"

        $forbBody = (@{ model = "forbidden-model"; messages = @(@{ role = "user"; content = "test" }) } | ConvertTo-Json -Depth 4 -Compress)
        $forbResp = Invoke-SmokeRaw -Method "Post" -Url "$gatewayBase/v1/chat/completions" -BodyJson $forbBody -Headers @{ Authorization = "Bearer $ApiKey" } -UseWsl $useWsl
        if ($forbResp.StatusCode -ne 403) { throw "Expected 403 on forbidden-model, got $($forbResp.StatusCode)" }
        Write-Host "Gateway forbidden-model -> 403 OK"

        $streamBody = (@{ model = "internal-chat"; stream = $true; messages = @(@{ role = "user"; content = "test" }) } | ConvertTo-Json -Depth 4 -Compress)
        $streamResp = Invoke-SmokeRaw -Method "Post" -Url "$gatewayBase/v1/chat/completions" -BodyJson $streamBody -Headers @{ Authorization = "Bearer $ApiKey" } -UseWsl $useWsl
        if ($streamResp.StatusCode -ne 400) { throw "Expected 400 on stream=true, got $($streamResp.StatusCode)" }
        Write-Host "Gateway stream=true -> 400 OK"

        Write-Host "Checking Guardrails /healthz and /readyz..."
        $grHealth = Invoke-SmokeRaw -Method "Get" -Url "$guardrailsBase/healthz" -UseWsl $useWsl
        if ($grHealth.StatusCode -ne 200) { throw "Guardrails /healthz expected 200, got $($grHealth.StatusCode)" }
        $grReady = Invoke-SmokeRaw -Method "Get" -Url "$guardrailsBase/readyz" -UseWsl $useWsl
        if ($grReady.StatusCode -ne 200) { throw "Guardrails /readyz expected 200, got $($grReady.StatusCode)" }
        Write-Host "Guardrails /healthz & /readyz OK"

        $internalToken = Get-EnvValue -Key "GATEWAY_INTERNAL_TOKEN" -DefaultValue "dev-internal-token-change-me"
        $grUnauth = Invoke-SmokeRaw -Method "Post" -Url "$guardrailsBase/internal/v1/inspect/input" -BodyJson (@{
            request_id = "req_smoke_0"; tenant_id = "t01"; application_id = "a01"; policy_version = "v1"; model_alias = "internal-chat"
            segments = @(@{ id = "m1"; role = "user"; text = "halo" })
        } | ConvertTo-Json -Depth 4 -Compress) -UseWsl $useWsl
        if ($grUnauth.StatusCode -ne 401) { throw "Expected 401 without internal token, got $($grUnauth.StatusCode)" }
        Write-Host "Guardrails unauthorized -> 401 OK"

        $grPii = Invoke-SmokeRaw -Method "Post" -Url "$guardrailsBase/internal/v1/inspect/input" -Headers @{ Authorization = "Bearer $internalToken" } -BodyJson (@{
            request_id = "req_smoke_1"; tenant_id = "t01"; application_id = "a01"; policy_version = "v1"; model_alias = "internal-chat"
            segments = @(@{ id = "m1"; role = "user"; text = "Email: demo@example.com, NIK: 3171230508950001" })
        } | ConvertTo-Json -Depth 4 -Compress) -UseWsl $useWsl
        if ($grPii.StatusCode -ne 200 -or $grPii.Body.decision -ne "MASK") { throw "Expected MASK for PII input" }
        $maskedText = $grPii.Body.sanitized_segments[0].text
        if ($maskedText -notmatch "\[EMAIL_01\]" -or $maskedText -notmatch "\[NIK_01\]" -or $maskedText -match "demo@example.com" -or $maskedText -match "3171230508950001") {
            throw "Unexpected masked text: $maskedText"
        }
        Write-Host "Guardrails PII input -> MASK OK ($maskedText)"

        $grSecret = Invoke-SmokeRaw -Method "Post" -Url "$guardrailsBase/internal/v1/inspect/input" -Headers @{ Authorization = "Bearer $internalToken" } -BodyJson (@{
            request_id = "req_smoke_2"; tenant_id = "t01"; application_id = "a01"; policy_version = "v1"; model_alias = "internal-chat"
            segments = @(@{ id = "m1"; role = "user"; text = "AKIAIOSFODNN7EXAMPLE" })
        } | ConvertTo-Json -Depth 4 -Compress) -UseWsl $useWsl
        if ($grSecret.StatusCode -ne 200 -or $grSecret.Body.decision -ne "BLOCK") { throw "Expected BLOCK for secret input" }
        Write-Host "Guardrails secret input -> BLOCK OK"

        $grOutput = Invoke-SmokeRaw -Method "Post" -Url "$guardrailsBase/internal/v1/inspect/output" -Headers @{ Authorization = "Bearer $internalToken" } -BodyJson (@{
            request_id = "req_smoke_3"; tenant_id = "t01"; application_id = "a01"; policy_version = "v1"; model_alias = "internal-chat"
            segments = @(@{ id = "out1"; role = "assistant"; text = "Synthetic test leak: Email: leak.test@example.com, NIK: 3171230508950001" })
        } | ConvertTo-Json -Depth 4 -Compress) -UseWsl $useWsl
        if ($grOutput.StatusCode -ne 200 -or $grOutput.Body.decision -ne "MASK") { throw "Expected MASK for output PII leak" }
        Write-Host "Guardrails output PII -> MASK OK ($($grOutput.Body.sanitized_segments[0].text))"

        Write-Host "Checking Control Plane /healthz, auth & overview..."
        $cpHealth = Invoke-SmokeRaw -Method "Get" -Url "$controlBase/healthz" -UseWsl $useWsl
        if ($cpHealth.StatusCode -ne 200) { throw "Control Plane /healthz expected 200, got $($cpHealth.StatusCode)" }
        $cpUnauth = Invoke-SmokeRaw -Method "Get" -Url "$controlBase/admin/v1/overview" -UseWsl $useWsl
        if ($cpUnauth.StatusCode -ne 401) { throw "Control Plane expected 401 without admin token, got $($cpUnauth.StatusCode)" }

        $adminToken = Get-EnvValue -Key "CONTROL_PLANE_ADMIN_TOKEN" -DefaultValue "adm_dev_local_admin_token_0001"
        $cpOverview = Invoke-SmokeRaw -Method "Get" -Url "$controlBase/admin/v1/overview" -Headers @{ Authorization = "Bearer $adminToken" } -UseWsl $useWsl
        if ($cpOverview.StatusCode -ne 200) { throw "Control Plane /admin/v1/overview expected 200, got $($cpOverview.StatusCode)" }
        $cpEvents = Invoke-SmokeRaw -Method "Get" -Url "$controlBase/admin/v1/events" -Headers @{ Authorization = "Bearer $adminToken" } -UseWsl $useWsl
        if ($cpEvents.StatusCode -ne 200) { throw "Control Plane /admin/v1/events expected 200, got $($cpEvents.StatusCode)" }
        $cpRequests = Invoke-SmokeRaw -Method "Get" -Url "$controlBase/admin/v1/requests" -Headers @{ Authorization = "Bearer $adminToken" } -UseWsl $useWsl
        if ($cpRequests.StatusCode -ne 200) { throw "Control Plane /admin/v1/requests expected 200, got $($cpRequests.StatusCode)" }
        $cpSettings = Invoke-SmokeRaw -Method "Get" -Url "$controlBase/admin/v1/settings" -Headers @{ Authorization = "Bearer $adminToken" } -UseWsl $useWsl
        if ($cpSettings.StatusCode -ne 200) { throw "Control Plane /admin/v1/settings expected 200, got $($cpSettings.StatusCode)" }
        Write-Host "Control Plane OK (total_requests=$($cpOverview.Body.stats.total_requests), events=$($cpEvents.Body.items.Count), traces=$($cpRequests.Body.items.Count))"

        Write-Host "Checking Management Portal UI & nginx /admin proxy..."
        $portalHtml = Invoke-SmokeRaw -Method "Get" -Url "$portalBase/" -UseWsl $useWsl
        if ($portalHtml.StatusCode -ne 200 -or ($portalHtml.Body -notmatch "AI Gateway")) {
            throw "Portal / failed: HTTP $($portalHtml.StatusCode)"
        }
        $portalProxy = Invoke-SmokeRaw -Method "Get" -Url "$portalBase/admin/v1/overview" -Headers @{ Authorization = "Bearer $adminToken" } -UseWsl $useWsl
        if ($portalProxy.StatusCode -ne 200) { throw "Portal /admin/v1/overview proxy expected 200, got $($portalProxy.StatusCode)" }
        Write-Host "Portal UI & /admin proxy OK"

        Write-Host "Checking End-User Chat Portal UI & /api/auth/methods proxy..."
        $chatHtml = Invoke-SmokeRaw -Method "Get" -Url "$chatPortalBase/" -UseWsl $useWsl
        if ($chatHtml.StatusCode -ne 200 -or ($chatHtml.Body -notmatch "AI Workspace")) {
            throw "Chat Portal / failed: HTTP $($chatHtml.StatusCode)"
        }
        $chatAuth = Invoke-SmokeRaw -Method "Get" -Url "$chatPortalBase/api/auth/methods" -UseWsl $useWsl
        if ($chatAuth.StatusCode -ne 200) { throw "Chat Portal /api/auth/methods expected 200, got $($chatAuth.StatusCode)" }
        Write-Host "Chat Portal UI & /api proxy OK (ldap_host=$($chatAuth.Body.ldap_host))"

        Write-Host "Checking Edge Local Domain Router (:18400 Host-based routing)..."
        $hubResp = Invoke-SmokeRaw -Method "Get" -Url "$edgeBase/" -UseWsl $useWsl
        if ($hubResp.StatusCode -ne 200 -or ($hubResp.Body -notmatch "Local Enterprise AI Platform Hub")) {
            throw "Edge Hub failed: HTTP $($hubResp.StatusCode)"
        }
        foreach ($hostCheck in @(
            @{ Host = "admin.ai-guardrails.local:18400"; Path = "/"; Match = "AI Gateway" },
            @{ Host = "docs.ai-guardrails.local:18400"; Path = "/"; Match = "AI Gateway" },
            @{ Host = "chat.ai-guardrails.local:18400"; Path = "/"; Match = "AI Workspace" },
            @{ Host = "api.ai-guardrails.local:18400"; Path = "/healthz"; Match = "ok" },
            @{ Host = "cp.ai-guardrails.local:18400"; Path = "/healthz"; Match = "ok" }
        )) {
            $hr = Invoke-SmokeRaw -Method "Get" -Url "$edgeBase$($hostCheck.Path)" -Headers @{ Host = $hostCheck.Host } -UseWsl $useWsl
            if ($hr.StatusCode -ne 200 -or ("$($hr.Body)" -notmatch $hostCheck.Match)) {
                throw "Edge Host routing failed for $($hostCheck.Host)$($hostCheck.Path): HTTP $($hr.StatusCode)"
            }
        }
        Write-Host "Edge Local Domain Router (*.ai-guardrails.local) OK"
    }
    "chat" {
        $useWsl = $false
        $gatewayBase = "http://127.0.0.1:18480"
        try {
            $null = Invoke-SmokeHttp -Method "Get" -Url "$gatewayBase/healthz" -UseWsl $false
        }
        catch {
            $useWsl = $true
        }

        $chatBody = (@{
            model = $Model
            messages = @(@{ role = "user"; content = $Prompt })
        } | ConvertTo-Json -Depth 4 -Compress)

        $resp = Invoke-SmokeRaw -Method "Post" -Url "$gatewayBase/v1/chat/completions" -BodyJson $chatBody -Headers @{ Authorization = "Bearer $ApiKey" } -UseWsl $useWsl
        if ($resp.StatusCode -ne 200) {
            Write-Host "HTTP $($resp.StatusCode): $($resp.Body | ConvertTo-Json -Depth 5)"
            exit 1
        }
        Write-Host "Model     : $($resp.Body.model)"
        Write-Host "Request ID: $($resp.Body.request_id)"
        Write-Host "Tokens    : prompt=$($resp.Body.usage.prompt_tokens), completion=$($resp.Body.usage.completion_tokens), total=$($resp.Body.usage.total_tokens)"
        Write-Host "Reply     : $($resp.Body.choices[0].message.content)"
    }
    "e2e" {
        $runtime = Resolve-ContainerCli
        $null = Ensure-ContainerConnection -Runtime $runtime
        Write-Host "Running P0 E2E acceptance test suite..."
        & python -m unittest (Join-Path $RepoRoot "tests\integration\test_e2e.py") -v
        if ($LASTEXITCODE -ne 0) {
            throw "E2E acceptance tests failed"
        }
    }
    "tunnel" {
        $escapedBind = [regex]::Escape($BindHost)
        $alreadyBound = netstat -ano 2>$null | Select-String -Pattern "\s+${escapedBind}:18400\s+.*LISTENING"
        if ($alreadyBound) {
            Write-Host "Edge Hub is already listening on ${BindHost}:18400"
            exit 0
        }

        $ssOut = & wsl -d podman-machine-default -- ss -tlnp 2>$null
        $sshdLine = $ssOut | Where-Object { $_ -match "sshd" } | Select-Object -First 1
        $sshKey = Join-Path $env:USERPROFILE ".local\share\containers\podman\machine\machine"
        if (-not ($sshdLine -and ($sshdLine -match ":(\d+)\s") -and (Test-Path $sshKey))) {
            throw "Unable to locate Podman WSL sshd port or SSH key."
        }
        $sshPort = $Matches[1]

        $sshArgs = @(
            "-N",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=NUL",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-i", $sshKey,
            "-p", $sshPort,
            "-L", "${BindHost}:18400:127.0.0.1:18400",
            "-L", "[::1]:18400:127.0.0.1:18400",
            "-L", "${BindHost}:18430:127.0.0.1:18430",
            "-L", "[::1]:18430:127.0.0.1:18430",
            "-L", "${BindHost}:18431:127.0.0.1:18431",
            "-L", "[::1]:18431:127.0.0.1:18431",
            "-L", "${BindHost}:18480:127.0.0.1:18480",
            "-L", "[::1]:18480:127.0.0.1:18480",
            "-L", "${BindHost}:18488:127.0.0.1:18488",
            "-L", "[::1]:18488:127.0.0.1:18488",
            "root@127.0.0.1"
        )

        $lanIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object {
                $_.IPAddress -notlike "127.*" -and
                $_.IPAddress -notlike "169.254.*" -and
                $_.InterfaceAlias -notlike "*WSL*" -and
                $_.InterfaceAlias -notlike "*vEthernet*"
            } |
            Select-Object -ExpandProperty IPAddress -Unique)

        if ($Background) {
            $proc = Start-Process -FilePath "ssh.exe" -ArgumentList $sshArgs -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 2
            Write-Host "SSH tunnel started in background on ${BindHost} (PID $($proc.Id))."
            Write-Host "Service Hub (domain) : http://ai-guardrails.local:18400"
            foreach ($ip in $lanIps) {
                Write-Host "LAN Hub              : http://${ip}:18400"
                Write-Host "LAN Admin Console    : http://${ip}:18430"
                Write-Host "LAN Chat Portal      : http://${ip}:18431"
                Write-Host "LAN Docs Guide       : http://${ip}:18430/docs"
                Write-Host "LAN Gateway API      : http://${ip}:18480/v1"
                Write-Host "LAN Control Plane    : http://${ip}:18488"
            }
        }
        else {
            Write-Host "Forwarding ${BindHost} ports -> Podman WSL ports (Ctrl+C to stop):"
            Write-Host "  Local Domains  : http://ai-guardrails.local:18400 (chat.*, admin.*, docs.*, api.*, cp.*)"
            Write-Host "  Localhost      : http://127.0.0.1:18400 | :18430 (Admin) | :18431 (Chat) | :18480 (GW) | :18488 (CP)"
            foreach ($ip in $lanIps) {
                Write-Host "  LAN Hub        : http://${ip}:18400"
                Write-Host "  LAN Admin      : http://${ip}:18430"
                Write-Host "  LAN ChatPortal : http://${ip}:18431"
                Write-Host "  LAN Docs       : http://${ip}:18430/docs"
                Write-Host "  LAN Gateway    : http://${ip}:18480"
                Write-Host "  LAN ControlPl  : http://${ip}:18488"
            }
            & ssh.exe @sshArgs
        }
    }
    "setup-domains" {
        & (Join-Path $PSScriptRoot "setup-local-domains.ps1")
    }
}
