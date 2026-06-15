#Requires -RunAsAdministrator

<#
.SYNOPSIS
AD CS Benchmark & Performance Analysis Toolkit.

.DESCRIPTION
The AD CS Benchmark & Performance Analysis Toolkit is designed to benchmark,
analyze, and populate Microsoft Active Directory Certificate Services (AD CS)
Certification Authorities in a controlled lab environment.

The toolkit generates realistic PKCS#10 certificate requests using certreq.exe
and submits them directly to an Enterprise Certification Authority through the
ICertRequest2 COM interface. Unlike simple request generators, this toolkit
measures every stage of the enrollment process independently, allowing
administrators and architects to identify performance bottlenecks within both
the Certification Authority and the surrounding infrastructure.

Performance metrics include:

    • CSR generation time
    • Pure CA submission latency
    • Post-submit processing time
    • Certificate retrieval time
    • Certificate file write time
    • Total enrollment time
    • Throughput (certificates per second/minute/hour)
    • Median (P50)
    • 95th percentile (P95)
    • 99th percentile (P99)
    • Standard deviation
    • Fastest and slowest request

The toolkit supports realistic benchmark scenarios by allowing requests to be
generated against one or multiple certificate templates. A configurable warm-up
phase ensures that initialization overhead, caching, and cryptographic provider
startup do not influence benchmark results.

Multiple benchmark modes are supported:

    • Random mixed-template workloads
    • Single-template benchmarking
    • Template comparison benchmarking
    • High-volume CA database population
    • Performance regression testing

The optional Template Benchmark mode automatically executes separate benchmark
runs for each configured certificate template and produces comparative
statistics, making it possible to identify template-specific latency caused by
factors such as:

    • Publishing certificates to Active Directory
    • Subject construction from Active Directory
    • Issuance policy processing
    • Custom policy modules
    • Exit modules
    • LDAP write operations

Because the toolkit measures the pure CA submission latency separately from
client-side processing, it can distinguish between Certification Authority
performance issues and delays introduced by template configuration or Active
Directory integration.

Optional features include:

    • Automatic creation of matching Active Directory computer objects
    • Automatic creation of matching Active Directory user objects
    • Cleanup of generated Active Directory objects
    • Local certificate installation
    • Detailed CSV metric export
    • Failed request export
    • Operational logging
    • Deterministic benchmark execution using a random seed
    • Preservation of generated request files for troubleshooting

The toolkit generates a comprehensive benchmark report containing latency
statistics, throughput calculations, template summaries, percentile analysis,
standard deviation, and an overall performance rating to assist with capacity
planning, troubleshooting, hardware validation, and Certification Authority
performance tuning.

This tool is intended for laboratory, testing, proof-of-concept, migration,
and performance validation environments and should not be used to generate
artificial load against production Certification Authorities without proper
planning and authorization.


.PARAMETER Count
Number of measured certificate requests to generate.

.PARAMETER WarmupCount
Number of warm-up requests executed before benchmarking begins.

.PARAMETER CAConfig
Certification Authority configuration string in the format
ServerFQDN\CAName.

.PARAMETER WorkFolder
Temporary working directory used for INF, REQ and CER files.

.PARAMETER Templates
One or more certificate templates used during benchmarking.

.PARAMETER TemplateBenchmark
Executes an independent benchmark for each configured certificate
template and generates comparative performance statistics.

.PARAMETER RetrieveCertificates
Retrieves issued certificates from the CA after successful issuance.
Disabling this option allows measurement of pure CA submission latency
without certificate retrieval overhead.

.PARAMETER KeyLength
RSA key length used for generated certificate requests.

.PARAMETER Seed
Initializes the random number generator to produce deterministic
benchmark runs.

.PARAMETER CreateADObjects
Creates matching Active Directory computer or user objects before
enrollment.

.PARAMETER CleanupADObjects
Removes Active Directory objects created during the benchmark.

.PARAMETER ComputerOU
Distinguished Name of the Organizational Unit used for computer
object creation.

.PARAMETER UserOU
Distinguished Name of the Organizational Unit used for user object
creation.

.PARAMETER DomainSuffix
UPN suffix assigned to generated user accounts.

.PARAMETER DefaultUserPassword
Password assigned to generated Active Directory user accounts.

.PARAMETER InstallCertificates
Installs successfully issued certificates into the local certificate
store.

.PARAMETER KeepFiles
Preserves generated INF, REQ and CER files after completion.

.PARAMETER ExportMetricsCsv
Exports detailed benchmark metrics to CSV.

.PARAMETER ExportFailedCsv
Exports failed or denied requests to CSV.

.PARAMETER LogFile
Writes operational logging information to a text file.

.PARAMETER Performance
Displays an extended benchmark report including latency analysis,
throughput, percentile statistics, standard deviation and performance
rating.

.EXAMPLE
.\Invoke-AdcsBenchmark.ps1 `        -Count 10000`
-WarmupCount 100 `        -CAConfig "LABCA01.contoso.com\IssuingCA"`
-Templates CorpComputer `
-Performance

Executes a benchmark against the CorpComputer template and displays
detailed latency statistics.

.EXAMPLE
.\Invoke-AdcsBenchmark.ps1 `        -TemplateBenchmark`
-Count 1000 `        -WarmupCount 50`
-Templates CorpComputer,CorpWebServer,CorpUser `
-Performance

Executes an independent benchmark for each configured template and
generates comparative performance statistics.

.EXAMPLE
.\Invoke-AdcsBenchmark.ps1 `        -Count 50000`
-RetrieveCertificates:$false `
-Performance

Measures pure Certification Authority processing latency without
certificate retrieval overhead.

.NOTES
Version:
    1.0

Author:
    Michael Waterman
    https://michaelwaterman.nl

Purpose:
    AD CS Benchmarking, Template Performance Analysis and CA Database
    Population.

Intended for:
    • Active Directory PKI Architects
    • Enterprise PKI Engineers
    • Microsoft AD CS Administrators
    • Performance Validation
    • Capacity Planning
    • Lab and Proof-of-Concept Environments

The toolkit is designed to distinguish Certification Authority engine
performance from client-side and Active Directory-related processing,
enabling accurate performance analysis of Enterprise PKI deployments.
#>


[CmdletBinding()]
param(
    [ValidateRange(1, 1000000)]
    [int]$Count = 1000,

    [ValidateRange(0, 100000)]
    [int]$WarmupCount = 0,

    [string]$CAConfig,

    [string]$WorkFolder = "C:\Temp\CertRequests",

    [string[]]$Templates = @(
        "CorpComputer",
        "CorpWebServer",
        "CorpUser"
    ),

    [ValidateSet(1024, 2048, 3072, 4096, 8192, 16384)]
    [int]$KeyLength = 2048,

    [int]$Seed,

    [switch]$CreateADObjects,

    [switch]$CleanupADObjects,

    [string]$ComputerOU,

    [string]$UserOU,

    [string]$DomainSuffix,

    [string]$DefaultUserPassword = "P@ssw0rd123!",

    [switch]$InstallCertificates,

    [switch]$RetrieveCertificates,

    [switch]$KeepFiles,

    [string]$ExportMetricsCsv,

    [string]$ExportFailedCsv,

    [string]$LogFile,

    [switch]$Performance,

    [switch]$TemplateBenchmark
)

function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )

    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $Line = "$Timestamp [$Level] $Message"

    if ($LogFile) {
        $LogDirectory = Split-Path -Path $LogFile -Parent
        if ($LogDirectory -and -not (Test-Path -Path $LogDirectory)) {
            New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null
        }
        $Line | Out-File -FilePath $LogFile -Append -Encoding UTF8
    }
}

function Import-OrInstallADModule {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        Write-Host "Active Directory PowerShell module loaded." -ForegroundColor Green
        Write-Log "Active Directory PowerShell module loaded."
        return
    }
    catch {
        Write-Host "Active Directory PowerShell module not found. Attempting installation..." -ForegroundColor Yellow
        Write-Log "Active Directory PowerShell module not found. Attempting installation." "WARN"
    }

    try {
        $OperatingSystem = Get-CimInstance Win32_OperatingSystem
        $IsServer = $OperatingSystem.ProductType -ne 1

        if ($IsServer) {
            Install-WindowsFeature RSAT-AD-PowerShell -IncludeAllSubFeature -ErrorAction Stop | Out-Null
        }
        else {
            Add-WindowsCapability -Online -Name "Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0" -ErrorAction Stop | Out-Null
        }

        Import-Module ActiveDirectory -ErrorAction Stop
        Write-Host "Active Directory PowerShell module installed and loaded." -ForegroundColor Green
        Write-Log "Active Directory PowerShell module installed and loaded."
    }
    catch {
        Write-Log "Failed to install or import the Active Directory PowerShell module. Error: $($_.Exception.Message)" "ERROR"
        throw "Failed to install or import the Active Directory PowerShell module. Error: $($_.Exception.Message)"
    }
}

function Remove-CreatedADObjects {
    param(
        [string[]]$CreatedComputers,
        [string[]]$CreatedUsers
    )

    if (-not $CleanupADObjects) { return }

    Write-Host "Cleaning up AD objects created during this run..." -ForegroundColor Yellow
    Write-Log "Cleaning up AD objects created during this run."

    foreach ($Computer in $CreatedComputers) {
        try {
            Remove-ADComputer -Identity $Computer -Confirm:$false -ErrorAction Stop
            Write-Log "Removed AD computer: $Computer"
        }
        catch {
            Write-Log "Failed to remove AD computer $Computer. Error: $($_.Exception.Message)" "WARN"
        }
    }

    foreach ($User in $CreatedUsers) {
        try {
            Remove-ADUser -Identity $User -Confirm:$false -ErrorAction Stop
            Write-Log "Removed AD user: $User"
        }
        catch {
            Write-Log "Failed to remove AD user $User. Error: $($_.Exception.Message)" "WARN"
        }
    }
}

function Get-CAConfigFromCertutil {
    $DetectedConfigRaw = certutil.exe -getconfig 2>$null
    foreach ($Line in $DetectedConfigRaw) {
        if ($Line -match 'Config String:\s*"(.+)"') {
            return $Matches[1].Trim()
        }
    }
    return $null
}

function Get-Percentile {
    param(
        [AllowNull()]$Values,
        [ValidateRange(0, 1)]
        [double]$Percentile
    )

    $CleanValues = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    if ($CleanValues.Count -eq 0) { return 0 }

    $Sorted = @($CleanValues | Sort-Object)
    $Index = [math]::Ceiling($Percentile * $Sorted.Count) - 1
    if ($Index -lt 0) { $Index = 0 }
    if ($Index -ge $Sorted.Count) { $Index = $Sorted.Count - 1 }

    return [math]::Round($Sorted[$Index], 2)
}

function Get-StandardDeviation {
    param([AllowNull()]$Values)

    $CleanValues = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    if ($CleanValues.Count -le 1) { return 0 }

    $Average = ($CleanValues | Measure-Object -Average).Average
    $Variance = ($CleanValues | ForEach-Object { [math]::Pow(($_ - $Average), 2) } | Measure-Object -Average).Average
    return [math]::Round([math]::Sqrt($Variance), 2)
}

function Get-AverageValue {
    param([AllowNull()]$Values)
    $CleanValues = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    if ($CleanValues.Count -eq 0) { return 0 }
    return [math]::Round(($CleanValues | Measure-Object -Average).Average, 2)
}

function Get-MinValue {
    param([AllowNull()]$Values)
    $CleanValues = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    if ($CleanValues.Count -eq 0) { return 0 }
    return [math]::Round(($CleanValues | Measure-Object -Minimum).Minimum, 2)
}

function Get-MaxValue {
    param([AllowNull()]$Values)
    $CleanValues = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    if ($CleanValues.Count -eq 0) { return 0 }
    return [math]::Round(($CleanValues | Measure-Object -Maximum).Maximum, 2)
}

function Get-LatencyRating {
    param([double]$AverageSubmitMs)

    if ($AverageSubmitMs -lt 50) { return "Excellent" }
    elseif ($AverageSubmitMs -lt 100) { return "Good" }
    elseif ($AverageSubmitMs -lt 200) { return "Acceptable" }
    else { return "Investigate" }
}

function New-MetricSummary {
    param(
        [object[]]$InputMetrics,
        [string]$TemplateName = "All"
    )

    $Succeeded = @($InputMetrics | Where-Object { $_.Succeeded }).Count
    $Failed = @($InputMetrics | Where-Object { -not $_.Succeeded }).Count
    $AverageSubmitMs = Get-AverageValue $InputMetrics.SubmitMs
    $AverageTotalMs = Get-AverageValue $InputMetrics.TotalMs

    [PSCustomObject]@{
        Template                    = $TemplateName
        Requests                    = @($InputMetrics).Count
        Succeeded                   = $Succeeded
        Failed                      = $Failed
        AverageCsrMs                = Get-AverageValue $InputMetrics.CsrMs
        AverageSubmitMs             = $AverageSubmitMs
        MedianSubmitMs              = Get-Percentile $InputMetrics.SubmitMs 0.50
        P95SubmitMs                 = Get-Percentile $InputMetrics.SubmitMs 0.95
        P99SubmitMs                 = Get-Percentile $InputMetrics.SubmitMs 0.99
        FastestSubmitMs             = Get-MinValue $InputMetrics.SubmitMs
        SlowestSubmitMs             = Get-MaxValue $InputMetrics.SubmitMs
        StdDevSubmitMs              = Get-StandardDeviation $InputMetrics.SubmitMs
        AveragePostSubmitMs         = Get-AverageValue $InputMetrics.PostSubmitMs
        AverageCertRetrievalMs      = Get-AverageValue $InputMetrics.CertificateRetrievalMs
        AverageCertFileWriteMs      = Get-AverageValue $InputMetrics.CertificateFileWriteMs
        AverageTotalMs              = $AverageTotalMs
        Rating                      = Get-LatencyRating $AverageSubmitMs
    }
}

function Get-TemplateRequestIdentity {
    param(
        [string]$Template,
        [int]$ObjectIndex
    )

    switch ($Template) {
        "CorpComputer" {
            $CN = "LAB-PC-{0:d5}" -f $ObjectIndex
            return [PSCustomObject]@{
                CN            = $CN
                ComputerName  = $CN
                UserName      = $null
                MachineKeySet = "TRUE"
            }
        }

        "CorpWebServer" {
            $CN = "LAB-WEB-{0:d5}.contoso.local" -f $ObjectIndex
            return [PSCustomObject]@{
                CN            = $CN
                ComputerName  = $CN.Split(".")[0]
                UserName      = $null
                MachineKeySet = "TRUE"
            }
        }

        "CorpUser" {
            $CN = "User{0:d5}" -f $ObjectIndex
            return [PSCustomObject]@{
                CN            = $CN
                ComputerName  = $null
                UserName      = $CN
                MachineKeySet = "FALSE"
            }
        }

        default {
            $CN = "LAB-SRV-{0:d5}" -f $ObjectIndex
            return [PSCustomObject]@{
                CN            = $CN
                ComputerName  = $null
                UserName      = $null
                MachineKeySet = "TRUE"
            }
        }
    }
}

function Invoke-AdcsBenchmarkRun {
    param(
        [string[]]$RunTemplates,
        [string]$RunLabel,
        [int]$ObjectIndexOffset = 0,
        [switch]$FixedTemplateMode
    )

    $CR_IN_BASE64HEADER = 0
    $CR_OUT_BASE64HEADER = 0
    $CR_DISP_ISSUED = 3

    $CertRequest = New-Object -ComObject CertificateAuthority.Request
    $LocalMetrics = @()
    $LocalWarmupMetrics = @()
    $CreatedComputers = @()
    $CreatedUsers = @()

    $TotalIterations = $WarmupCount + $Count
    $MeasuredIndex = 0

    for ($i = 1; $i -le $TotalIterations; $i++) {
        $IsWarmup = $i -le $WarmupCount

        if ($IsWarmup) {
            $Phase = "Warm-up"
            $PhaseIndex = $i
            $PhaseCount = $WarmupCount
        }
        else {
            $Phase = "Benchmark"
            $MeasuredIndex++
            $PhaseIndex = $MeasuredIndex
            $PhaseCount = $Count
        }

        $TotalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        if ($FixedTemplateMode) {
            $Template = $RunTemplates[0]
        }
        else {
            $Template = Get-Random -InputObject $RunTemplates
        }

        $ObjectIndex = $ObjectIndexOffset + $i
        $Identity = Get-TemplateRequestIdentity -Template $Template -ObjectIndex $ObjectIndex
        $CN = $Identity.CN
        $ComputerName = $Identity.ComputerName
        $UserName = $Identity.UserName
        $MachineKeySet = $Identity.MachineKeySet

        if ($CreateADObjects) {
            if ($ComputerName) {
                $ExistingComputer = Get-ADComputer `
                    -LDAPFilter "(sAMAccountName=$ComputerName`$)" `
                    -SearchBase $ComputerOU `
                    -ErrorAction Stop

                if (-not $ExistingComputer) {
                    New-ADComputer `
                        -Name $ComputerName `
                        -SamAccountName "$ComputerName$" `
                        -Path $ComputerOU `
                        -Enabled $true

                    $CreatedComputers += $ComputerName
                    Write-Log "Created AD computer: $ComputerName"
                }
            }

            if ($UserName) {
                $ExistingUser = Get-ADUser `
                    -LDAPFilter "(sAMAccountName=$UserName)" `
                    -SearchBase $UserOU `
                    -ErrorAction Stop

                if (-not $ExistingUser) {
                    $GivenName = "User"
                    $Surname = "{0:d5}" -f $ObjectIndex
                    $DisplayName = "$GivenName $Surname"

                    New-ADUser `
                        -Name $DisplayName `
                        -GivenName $GivenName `
                        -Surname $Surname `
                        -DisplayName $DisplayName `
                        -SamAccountName $UserName `
                        -UserPrincipalName "$UserName@$DomainSuffix" `
                        -EmailAddress "$UserName@$DomainSuffix" `
                        -Path $UserOU `
                        -AccountPassword $SecurePassword `
                        -Enabled $true `
                        -PasswordNeverExpires $true

                    $CreatedUsers += $UserName
                    Write-Log "Created AD user: $UserName"
                }
            }
        }

        $SafeRunLabel = $RunLabel -replace '[^a-zA-Z0-9_-]', '_'
        $FilePrefix = if ($IsWarmup) { "$SafeRunLabel-warmup-$i" } else { "$SafeRunLabel-run-$MeasuredIndex" }
        $InfFile = Join-Path $WorkFolder "$FilePrefix.inf"
        $ReqFile = Join-Path $WorkFolder "$FilePrefix.req"
        $CerFile = Join-Path $WorkFolder "$FilePrefix.cer"

@"
[Version]
Signature=`"`$Windows NT`$`"

[NewRequest]
Subject = "CN=$CN"
KeySpec = 1
KeyLength = $KeyLength
Exportable = TRUE
MachineKeySet = $MachineKeySet
SMIME = FALSE
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = PKCS10
HashAlgorithm = sha256
KeyUsage = 0xa0
"@ | Set-Content $InfFile -Encoding ASCII

        $CsrStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $CsrError = $null
        try {
            certreq.exe -new $InfFile $ReqFile | Out-Null
        }
        catch {
            $CsrError = $_.Exception.Message
        }
        $CsrStopwatch.Stop()

        $RequestId = $null
        $Disposition = $null
        $DispositionMessage = $null
        $SubmitMs = 0
        $PostSubmitMs = 0
        $CertificateRetrievalMs = 0
        $CertificateFileWriteMs = 0
        $CertificateRetrieved = $false

        if ($CsrError) {
            $DispositionMessage = "CSR generation failed: $CsrError"
            Write-Log "$Phase CSR generation failed for $CN. Error: $CsrError" "ERROR"
        }
        else {
            $RequestContent = Get-Content -Path $ReqFile -Raw
            $Attributes = "CertificateTemplate:$Template"

            try {
                $SubmitStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                $Disposition = $CertRequest.Submit(
                    $CR_IN_BASE64HEADER,
                    $RequestContent,
                    $Attributes,
                    $CAConfig
                )
                $SubmitStopwatch.Stop()
                $SubmitMs = $SubmitStopwatch.Elapsed.TotalMilliseconds

                $PostSubmitStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                $RequestId = $CertRequest.GetRequestId()
                $DispositionMessage = $CertRequest.GetDispositionMessage()
                $PostSubmitStopwatch.Stop()
                $PostSubmitMs = $PostSubmitStopwatch.Elapsed.TotalMilliseconds

                if ($Disposition -eq $CR_DISP_ISSUED) {
                    if ($RetrieveCertificates -or $InstallCertificates) {
                        $CertificateRetrievalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                        $Certificate = $CertRequest.GetCertificate($CR_OUT_BASE64HEADER)
                        $CertificateRetrievalStopwatch.Stop()
                        $CertificateRetrievalMs = $CertificateRetrievalStopwatch.Elapsed.TotalMilliseconds
                        $CertificateRetrieved = $true

                        $CertificateFileWriteStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                        $Certificate | Set-Content -Path $CerFile -Encoding ASCII
                        $CertificateFileWriteStopwatch.Stop()
                        $CertificateFileWriteMs = $CertificateFileWriteStopwatch.Elapsed.TotalMilliseconds
                    }

                    Write-Log "$Phase issued certificate. RequestId: $RequestId, Template: $Template, CN: $CN"
                }
                else {
                    Write-Log "$Phase request not issued. RequestId: $RequestId, Template: $Template, CN: $CN, Disposition: $Disposition, Message: $DispositionMessage" "WARN"
                }
            }
            catch {
                if ($SubmitStopwatch -and $SubmitStopwatch.IsRunning) {
                    $SubmitStopwatch.Stop()
                    $SubmitMs = $SubmitStopwatch.Elapsed.TotalMilliseconds
                }

                $DispositionMessage = $_.Exception.Message
                Write-Log "$Phase submit failed for $CN. Template: $Template. Error: $DispositionMessage" "ERROR"
            }
        }

        if ($InstallCertificates -and (Test-Path $CerFile)) {
            certreq.exe -accept $CerFile | Out-Null
        }

        if (-not $KeepFiles) {
            Remove-Item $InfFile, $ReqFile, $CerFile -Force -ErrorAction SilentlyContinue
        }

        $TotalStopwatch.Stop()
        $Succeeded = $Disposition -eq $CR_DISP_ISSUED

        $MetricObject = [PSCustomObject]@{
            Number                  = if ($IsWarmup) { $i } else { $MeasuredIndex }
            RunLabel                = $RunLabel
            Phase                   = $Phase
            Warmup                  = $IsWarmup
            RequestId               = $RequestId
            Template                = $Template
            CommonName              = $CN
            RequesterMode           = "CurrentUser"
            ADObjectType            = if ($ComputerName) { "Computer" } elseif ($UserName) { "User" } else { "None" }
            ADObjectName            = if ($ComputerName) { $ComputerName } elseif ($UserName) { $UserName } else { $null }
            Disposition             = $Disposition
            Succeeded               = $Succeeded
            Failed                  = -not $Succeeded
            DispositionMessage      = $DispositionMessage
            CsrMs                   = [math]::Round($CsrStopwatch.Elapsed.TotalMilliseconds, 2)
            SubmitMs                = [math]::Round($SubmitMs, 2)
            PostSubmitMs            = [math]::Round($PostSubmitMs, 2)
            CertificateRetrievalMs  = [math]::Round($CertificateRetrievalMs, 2)
            CertificateFileWriteMs  = [math]::Round($CertificateFileWriteMs, 2)
            CertificateRetrieved    = $CertificateRetrieved
            TotalMs                 = [math]::Round($TotalStopwatch.Elapsed.TotalMilliseconds, 2)
        }

        if ($IsWarmup) {
            $LocalWarmupMetrics += $MetricObject
        }
        else {
            $LocalMetrics += $MetricObject
        }

        if (-not $Succeeded) {
            Write-Warning "$Phase request failed or denied. Template: $Template, CN: $CN, Message: $DispositionMessage"
        }

        $PercentComplete = [math]::Round(($i / $TotalIterations) * 100, 0)
        Write-Progress `
            -Activity "AD CS benchmark - $RunLabel" `
            -Status "$Phase $PhaseIndex of $PhaseCount [$Template] - RequestId: $RequestId" `
            -CurrentOperation $CN `
            -PercentComplete $PercentComplete
    }

    Write-Progress -Activity "AD CS benchmark - $RunLabel" -Completed

    return [PSCustomObject]@{
        Metrics         = $LocalMetrics
        WarmupMetrics   = $LocalWarmupMetrics
        CreatedComputers = $CreatedComputers
        CreatedUsers     = $CreatedUsers
    }
}

function Write-PerformanceReport {
    param(
        [object[]]$InputMetrics,
        [TimeSpan]$Elapsed,
        [string]$ReportTitle = "AD CS Performance Report"
    )

    if (@($InputMetrics).Count -eq 0) {
        Write-Host "No measured metrics available for performance report." -ForegroundColor Yellow
        return
    }

    $Summary = New-MetricSummary -InputMetrics $InputMetrics -TemplateName "All"
    $TotalSeconds = [math]::Round($Elapsed.TotalSeconds, 2)

    if ($Elapsed.TotalSeconds -gt 0) {
        $CertificatesPerSecond = [math]::Round(($Summary.Succeeded / $Elapsed.TotalSeconds), 2)
    }
    else { $CertificatesPerSecond = 0 }

    if ($Elapsed.TotalMinutes -gt 0) {
        $CertificatesPerMinute = [math]::Round(($Summary.Succeeded / $Elapsed.TotalMinutes), 2)
    }
    else { $CertificatesPerMinute = 0 }

    if ($Elapsed.TotalHours -gt 0) {
        $CertificatesPerHour = [math]::Round(($Summary.Succeeded / $Elapsed.TotalHours), 2)
    }
    else { $CertificatesPerHour = 0 }

    if ($Summary.AverageTotalMs -gt 0) {
        $CsrPercentage = [math]::Round(($Summary.AverageCsrMs / $Summary.AverageTotalMs) * 100, 4)
        $SubmitPercentage = [math]::Round(($Summary.AverageSubmitMs / $Summary.AverageTotalMs) * 100, 4)
        $PostSubmitPercentage = [math]::Round(($Summary.AveragePostSubmitMs / $Summary.AverageTotalMs) * 100, 4)
        $CertificateRetrievalPercentage = [math]::Round(($Summary.AverageCertRetrievalMs / $Summary.AverageTotalMs) * 100, 4)
        $CertificateFileWritePercentage = [math]::Round(($Summary.AverageCertFileWriteMs / $Summary.AverageTotalMs) * 100, 4)
    }
    else {
        $CsrPercentage = 0
        $SubmitPercentage = 0
        $PostSubmitPercentage = 0
        $CertificateRetrievalPercentage = 0
        $CertificateFileWritePercentage = 0
    }

    Write-Host ""
    Write-Host "=========================================================="
    Write-Host $ReportTitle
    Write-Host "=========================================================="
    Write-Host "CA                         : $CAConfig"
    Write-Host "Mode                       : $(if ($TemplateBenchmark) { 'TemplateBenchmark' } else { 'Mixed workload' })"
    Write-Host "Templates                  : $($Templates -join ', ')"
    Write-Host "Warm-up Requests           : $WarmupCount"
    Write-Host "Measured Requests          : $($Summary.Requests)"
    Write-Host "Succeeded                  : $($Summary.Succeeded)"
    Write-Host "Failed                     : $($Summary.Failed)"
    Write-Host "Total Runtime Seconds      : $TotalSeconds"
    Write-Host "Overall Rating             : $($Summary.Rating)"

    Write-Host ""
    Write-Host "Latency - CA Submit Only"
    Write-Host "----------------------------------------------------------"
    Write-Host "Average CA Submit Only     : $($Summary.AverageSubmitMs) ms"
    Write-Host "Median CA Submit Only      : $($Summary.MedianSubmitMs) ms"
    Write-Host "P95 CA Submit Only         : $($Summary.P95SubmitMs) ms"
    Write-Host "P99 CA Submit Only         : $($Summary.P99SubmitMs) ms"
    Write-Host "Fastest Submit             : $($Summary.FastestSubmitMs) ms"
    Write-Host "Slowest Submit             : $($Summary.SlowestSubmitMs) ms"
    Write-Host "StdDev Submit              : $($Summary.StdDevSubmitMs) ms"

    Write-Host ""
    Write-Host "Breakdown"
    Write-Host "----------------------------------------------------------"
    Write-Host "Average CSR Generation     : $($Summary.AverageCsrMs) ms"
    Write-Host "Average CA Submit Only     : $($Summary.AverageSubmitMs) ms"
    Write-Host "Average Post Submit        : $($Summary.AveragePostSubmitMs) ms"
    Write-Host "Average Cert Retrieval     : $($Summary.AverageCertRetrievalMs) ms"
    Write-Host "Average Cert File Write    : $($Summary.AverageCertFileWriteMs) ms"
    Write-Host "Average Total Operation    : $($Summary.AverageTotalMs) ms"

    Write-Host ""
    Write-Host "Share of Total Operation"
    Write-Host "----------------------------------------------------------"
    Write-Host "CSR Generation Share       : $CsrPercentage %"
    Write-Host "CA Submit Only Share       : $SubmitPercentage %"
    Write-Host "Post Submit Share          : $PostSubmitPercentage %"
    Write-Host "Cert Retrieval Share       : $CertificateRetrievalPercentage %"
    Write-Host "Cert File Write Share      : $CertificateFileWritePercentage %"

    Write-Host ""
    Write-Host "Throughput"
    Write-Host "----------------------------------------------------------"
    Write-Host "Certificates / Second      : $CertificatesPerSecond"
    Write-Host "Certificates / Minute      : $CertificatesPerMinute"
    Write-Host "Certificates / Hour        : $CertificatesPerHour"

    Write-Host ""
    Write-Host "Template Summary"
    Write-Host "----------------------------------------------------------"
    $TemplateSummary = $InputMetrics |
        Group-Object Template |
        ForEach-Object { New-MetricSummary -InputMetrics $_.Group -TemplateName $_.Name } |
        Select-Object Template, Requests, Succeeded, Failed, AverageSubmitMs, MedianSubmitMs, P95SubmitMs, P99SubmitMs, StdDevSubmitMs, AverageTotalMs, Rating

    $TemplateSummary | Format-Table -AutoSize

    $InvestigateTemplates = @($TemplateSummary | Where-Object { $_.Rating -eq "Investigate" })
    if ($InvestigateTemplates.Count -gt 0) {
        Write-Host ""
        Write-Host "Analysis Notes" -ForegroundColor Yellow
        Write-Host "----------------------------------------------------------"
        foreach ($Template in $InvestigateTemplates) {
            Write-Host "Template '$($Template.Template)' has high CA Submit Only latency: $($Template.AverageSubmitMs) ms." -ForegroundColor Yellow
            Write-Host "Possible causes: Publish certificate in Active Directory, custom policy or exit modules, LDAP write latency, template ACL complexity, issuance requirements, or subject/SAN construction from directory data."
        }
    }

    Write-Host "=========================================================="
}

if ($PSBoundParameters.ContainsKey("Seed")) {
    Get-Random -SetSeed $Seed | Out-Null
}

if ($InstallCertificates) {
    $RetrieveCertificates = $true
}

if ($CreateADObjects -or $CleanupADObjects) {
    Import-OrInstallADModule
}

if ($CreateADObjects) {
    if (-not $ComputerOU) { throw "ComputerOU is required when using -CreateADObjects." }
    if (-not $UserOU) { throw "UserOU is required when using -CreateADObjects." }
    if (-not $DomainSuffix) { throw "DomainSuffix is required when using -CreateADObjects." }
    $SecurePassword = ConvertTo-SecureString $DefaultUserPassword -AsPlainText -Force
}

if (-not (Test-Path $WorkFolder)) {
    New-Item -ItemType Directory -Path $WorkFolder -Force | Out-Null
}

if (-not $CAConfig) {
    Write-Host "No CAConfig specified. Trying to detect CA configuration..." -ForegroundColor Yellow
    Write-Log "No CAConfig specified. Trying to detect CA configuration." "WARN"
    $CAConfig = Get-CAConfigFromCertutil

    if ($CAConfig) {
        Write-Host "Detected CAConfig: $CAConfig" -ForegroundColor Green
        Write-Log "Detected CAConfig: $CAConfig"
    }
    else {
        throw "CAConfig could not be detected. Please specify -CAConfig in the format 'ServerFQDN\CAName'."
    }
}

Write-Host ""
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "AD CS Performance Benchmark Toolkit" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "CA              : $CAConfig"
Write-Host "Templates       : $($Templates -join ', ')"
Write-Host "Template Bench  : $TemplateBenchmark"
Write-Host "Warmup Count    : $WarmupCount"
Write-Host "Measured Count  : $Count"
Write-Host "KeyLength       : $KeyLength"
Write-Host "Seed            : $(if ($PSBoundParameters.ContainsKey('Seed')) { $Seed } else { 'Random' })"
Write-Host "Create AD Obj   : $CreateADObjects"
Write-Host "Cleanup AD Obj  : $CleanupADObjects"
Write-Host "Install Certs   : $InstallCertificates"
Write-Host "Retrieve Certs  : $RetrieveCertificates"
Write-Host "Work Folder     : $WorkFolder"
Write-Host "========================================="
Write-Host ""

Write-Log "Starting AD CS Performance Benchmark Toolkit."
Write-Log "WarmupCount: $WarmupCount"
Write-Log "Count: $Count"
Write-Log "CAConfig: $CAConfig"
Write-Log "Templates: $($Templates -join ', ')"
Write-Log "TemplateBenchmark: $TemplateBenchmark"
Write-Log "KeyLength: $KeyLength"
Write-Log "Seed: $(if ($PSBoundParameters.ContainsKey('Seed')) { $Seed } else { 'Random' })"
Write-Log "WorkFolder: $WorkFolder"
Write-Log "RetrieveCertificates: $RetrieveCertificates"

$AllMetrics = @()
$AllWarmupMetrics = @()
$AllCreatedComputers = @()
$AllCreatedUsers = @()
$RunStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

try {
    if ($TemplateBenchmark) {
        $TemplateNumber = 0
        foreach ($Template in $Templates) {
            $TemplateNumber++
            Write-Host ""
            Write-Host "Running template benchmark for: $Template" -ForegroundColor Cyan
            $Result = Invoke-AdcsBenchmarkRun `
                -RunTemplates @($Template) `
                -RunLabel $Template `
                -ObjectIndexOffset (($TemplateNumber - 1) * ($WarmupCount + $Count + 100000)) `
                -FixedTemplateMode

            $AllMetrics += $Result.Metrics
            $AllWarmupMetrics += $Result.WarmupMetrics
            $AllCreatedComputers += $Result.CreatedComputers
            $AllCreatedUsers += $Result.CreatedUsers
        }
    }
    else {
        $Result = Invoke-AdcsBenchmarkRun `
            -RunTemplates $Templates `
            -RunLabel "Mixed" `
            -ObjectIndexOffset 0

        $AllMetrics += $Result.Metrics
        $AllWarmupMetrics += $Result.WarmupMetrics
        $AllCreatedComputers += $Result.CreatedComputers
        $AllCreatedUsers += $Result.CreatedUsers
    }
}
finally {
    $RunStopwatch.Stop()
    Remove-CreatedADObjects -CreatedComputers $AllCreatedComputers -CreatedUsers $AllCreatedUsers
}

if ($ExportMetricsCsv) {
    $ExportDirectory = Split-Path -Path $ExportMetricsCsv -Parent
    if ($ExportDirectory -and -not (Test-Path -Path $ExportDirectory)) {
        New-Item -ItemType Directory -Path $ExportDirectory -Force | Out-Null
    }

    $AllMetrics | Export-Csv -Path $ExportMetricsCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Metrics exported to $ExportMetricsCsv" -ForegroundColor Green
    Write-Log "Measured metrics exported to $ExportMetricsCsv"
}

if ($ExportFailedCsv) {
    $ExportDirectory = Split-Path -Path $ExportFailedCsv -Parent
    if ($ExportDirectory -and -not (Test-Path -Path $ExportDirectory)) {
        New-Item -ItemType Directory -Path $ExportDirectory -Force | Out-Null
    }

    $AllMetrics |
        Where-Object { $_.Succeeded -ne $true } |
        Export-Csv -Path $ExportFailedCsv -NoTypeInformation -Encoding UTF8

    Write-Host "Failed measured requests exported to $ExportFailedCsv" -ForegroundColor Yellow
    Write-Log "Failed measured requests exported to $ExportFailedCsv"
}

Write-Host ""
Write-Host "Completed certificate request generation." -ForegroundColor Green
Write-Host "Warm-up requests : $(if ($TemplateBenchmark) { $WarmupCount * $Templates.Count } else { $WarmupCount })" -ForegroundColor Cyan
Write-Host "Measured requests: $($AllMetrics.Count)" -ForegroundColor Cyan
Write-Host "CA used          : $CAConfig" -ForegroundColor Cyan
Write-Host "Work folder      : $WorkFolder" -ForegroundColor Cyan

if ($CreateADObjects) {
    Write-Host "AD objects were created or reused where needed." -ForegroundColor Yellow
}

if ($CleanupADObjects) {
    Write-Host "AD objects created during this run were removed." -ForegroundColor Yellow
}

if ($InstallCertificates) {
    Write-Host "Issued certificates were installed into the local certificate store." -ForegroundColor Yellow
}
else {
    Write-Host "Issued certificates were not installed locally. Only the CA database was populated." -ForegroundColor Yellow
}

if ($RetrieveCertificates) {
    Write-Host "Issued certificates were retrieved from the CA." -ForegroundColor Yellow
}
else {
    Write-Host "Issued certificates were not retrieved from the CA. Submit latency is measured without GetCertificate()." -ForegroundColor Yellow
}

if ($KeepFiles) {
    Write-Host "Temporary request files were kept in: $WorkFolder" -ForegroundColor Yellow
}

if ($WarmupCount -gt 0) {
    $WarmupSummary = $AllWarmupMetrics |
        Group-Object Template |
        Select-Object @{
            Name       = "Template"
            Expression = { $_.Name }
        }, @{
            Name       = "WarmupRequests"
            Expression = { $_.Count }
        }, @{
            Name       = "Succeeded"
            Expression = { ($_.Group | Where-Object { $_.Succeeded }).Count }
        }, @{
            Name       = "Failed"
            Expression = { ($_.Group | Where-Object { -not $_.Succeeded }).Count }
        }

    Write-Host ""
    Write-Host "Warm-up Summary" -ForegroundColor Cyan
    $WarmupSummary | Format-Table -AutoSize
}

Write-Host ""
Write-Host "Measured Benchmark Summary" -ForegroundColor Cyan
$AllMetrics |
    Group-Object Template |
    ForEach-Object { New-MetricSummary -InputMetrics $_.Group -TemplateName $_.Name } |
    Select-Object Template, Requests, Succeeded, Failed, AverageCsrMs, AverageSubmitMs, MedianSubmitMs, P95SubmitMs, P99SubmitMs, StdDevSubmitMs, AverageTotalMs, Rating |
    Format-Table -AutoSize

if ($Performance) {
    Write-PerformanceReport -InputMetrics $AllMetrics -Elapsed $RunStopwatch.Elapsed -ReportTitle "AD CS Performance Benchmark Report"
}

Write-Log "Script completed."
