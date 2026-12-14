# Team 3's own copy of Team 1's database, restored from Team 1's full dump (handover Option B).
# It is a SEPARATE container (team3_demo_db, 127.0.0.1:5544) and never touches Team 1's threat_postgres.
#
#   powershell -File tools\demo_db.ps1 start     # create (first time) or start it
#   powershell -File tools\demo_db.ps1 restore   # load the dump into it (first time, or to reset)
#   powershell -File tools\demo_db.ps1 check     # read-only counts: demo session, use cases, KB
#   powershell -File tools\demo_db.ps1 stop
#
# Credentials: .env.demo_db (POSTGRES_USER / POSTGRES_PASSWORD / POSTGRES_DB), git-ignored, never printed.
# Dump: $env:TEAM1_DUMP, default E:\Infineon\inputs\team1\option_B_team1_full_database.dump

param([ValidateSet('start', 'restore', 'check', 'stop')][string]$Action = 'check')
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $Root '.env.demo_db'
$Name = 'team3_demo_db'
$Dump = if ($env:TEAM1_DUMP) { $env:TEAM1_DUMP } else { 'E:\Infineon\inputs\team1\option_B_team1_full_database.dump' }

function Invoke-Psql([string]$Sql) {
  $Sql | docker exec -i $Name sh -c 'psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
}

if (-not (Test-Path $EnvFile)) {
  Add-Type -AssemblyName System.Web
  $pw = [System.Web.Security.Membership]::GeneratePassword(28, 0) -replace '[^A-Za-z0-9]', 'x'
  "POSTGRES_USER=team3demo`nPOSTGRES_PASSWORD=$pw`nPOSTGRES_DB=threat_demo`nDEMO_DB_PORT=5544" | Set-Content -Encoding ascii $EnvFile
  Write-Host "created $EnvFile (git-ignored)"
}

switch ($Action) {
  'start' {
    $exists = docker ps -a --filter "name=^$Name$" --format '{{.Names}}'
    if ($exists) { docker start $Name | Out-Null }
    else {
      docker run -d --name $Name --env-file $EnvFile -p 127.0.0.1:5544:5432 `
        -v team3_demo_db_data:/var/lib/postgresql/data pgvector/pgvector:pg16 | Out-Null
    }
    for ($i = 0; $i -lt 40; $i++) {
      docker exec $Name sh -c 'pg_isready -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' 2>$null
      if ($LASTEXITCODE -eq 0) { Write-Host "$Name ready on 127.0.0.1:5544"; break }
      Start-Sleep -Seconds 1
    }
  }
  'restore' {
    if (-not (Test-Path $Dump)) { throw "dump not found: $Dump" }
    # --clean --if-exists: a re-run resets the copy to the dump exactly.
    cmd /c "docker exec -i $Name sh -c `"pg_restore --clean --if-exists --no-owner --no-acl -U `$POSTGRES_USER -d `$POSTGRES_DB`" < `"$Dump`""
    if ($LASTEXITCODE -ne 0) { throw "pg_restore failed ($LASTEXITCODE)" }
    Write-Host "restored $Dump into $Name"
  }
  'check' {
    Invoke-Psql @"
BEGIN READ ONLY;
SELECT 'demo session', count(*) FROM tara_sessions WHERE id::text LIKE '4a3ef5b1%';
SELECT 'demo use cases', string_agg(usecase_id || ' ' || approval_status, ', ' ORDER BY usecase_id) FROM usecase_artefacts WHERE session_id::text LIKE '4a3ef5b1%';
SELECT 'demo diagrams / assets', (SELECT count(*) FROM diagram_artefacts WHERE session_id::text LIKE '4a3ef5b1%') || ' / ' || (SELECT count(*) FROM asset_artefacts WHERE session_id::text LIKE '4a3ef5b1%');
SELECT 'demo audit entries', count(*) FROM audit_log WHERE session_id::text LIKE '4a3ef5b1%';
SELECT 'kb', count(*) || ' entries, ' || (SELECT string_agg(family || '@' || version, ', ') FROM kb_releases) FROM kb_entries;
ROLLBACK;
"@
  }
  'stop' { docker stop $Name | Out-Null; Write-Host "$Name stopped (data kept in volume team3_demo_db_data)" }
}
