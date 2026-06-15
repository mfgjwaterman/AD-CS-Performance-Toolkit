# AD CS Benchmark & Performance Analysis Toolkit

A PowerShell toolkit for benchmarking, analyzing, and populating **Microsoft Active Directory Certificate Services (AD CS)** Certification Authorities.

The toolkit generates realistic PKCS#10 certificate requests and submits them directly to an Enterprise Certification Authority using the native **ICertRequest2 COM interface**. Unlike simple certificate generators, it measures every stage of the enrollment process independently, allowing PKI administrators and architects to identify performance bottlenecks within both the Certification Authority and the surrounding infrastructure.

---

## Features

* Generate realistic certificate requests
* Benchmark Active Directory Certificate Services performance
* Measure CSR generation time separately from CA processing
* Support multiple certificate templates
* Benchmark templates individually using **Template Benchmark** mode
* Populate realistic Certification Authority databases
* Optional Active Directory user and computer object creation
* Automatic cleanup of generated Active Directory objects
* Optional certificate retrieval and installation
* CSV export of benchmark metrics
* Failed request reporting
* Operational logging
* Deterministic benchmark execution using a configurable random seed
* Detailed performance reports including percentile analysis and throughput calculations

---

## Performance Metrics

The toolkit measures the following stages independently:

* CSR generation time
* CA submission latency
* Post-submit processing
* Certificate retrieval
* Certificate file write
* Total enrollment time

It also calculates:

* Certificates per second
* Certificates per minute
* Certificates per hour
* Median (P50)
* 95th percentile (P95)
* 99th percentile (P99)
* Standard deviation
* Fastest and slowest requests
* Overall performance rating

Separating client-side cryptographic operations from Certification Authority processing provides much more meaningful benchmark results than measuring only the total execution time.

---

## Benchmark Modes

The toolkit supports multiple benchmarking scenarios:

* Mixed template workloads
* Single template benchmarking
* Template comparison benchmarking
* High-volume CA database population
* Performance regression testing

When **Template Benchmark** mode is enabled, each configured certificate template is benchmarked independently, making it easy to identify template-specific latency caused by:

* Active Directory publication
* Subject construction from directory attributes
* Issuance policy processing
* Custom policy modules
* Exit modules
* LDAP operations

---

## Typical Use Cases

The toolkit can be used for:

* AD CS performance benchmarking
* Capacity planning
* Hardware validation
* Certification Authority tuning
* Template validation
* Policy module testing
* Lab automation
* Proof-of-concept environments
* Populating realistic CA databases
* Developing reporting and inventory tools

---

## Examples

### Basic benchmark

```powershell
.\Invoke-AdcsBenchmark.ps1 `
    -Count 1000 `
    -Performance
```

---

### Benchmark a single certificate template

```powershell
.\Invoke-AdcsBenchmark.ps1 `
    -Count 5000 `
    -Templates CorpComputer `
    -WarmupCount 50 `
    -Performance
```

---

### Compare multiple certificate templates

```powershell
.\Invoke-AdcsBenchmark.ps1 `
    -TemplateBenchmark `
    -Count 1000 `
    -WarmupCount 50 `
    -Templates CorpComputer,CorpWebServer,CorpUser `
    -Performance
```

Each template is benchmarked independently, allowing direct comparison of enrollment latency and throughput.

---

### Measure pure CA processing latency

```powershell
.\Invoke-AdcsBenchmark.ps1 `
    -Count 50000 `
    -RetrieveCertificates:$false `
    -Performance
```

Disabling certificate retrieval allows the benchmark to focus on the Certification Authority processing time without client-side retrieval overhead.

---

## Future Development

Planned enhancements include:

* Native PowerShell request generation with reduced dependency on external utilities
* Support for Elliptic Curve Cryptography (ECC)
* Support for post-quantum cryptographic algorithms as platform support becomes available
* Graphical HTML benchmark reports
* Trend analysis across benchmark runs
* Benchmark comparison between Certification Authorities
* Cryptographic provider and HSM comparison
* Additional enrollment scenarios using different requester identities

---

## Requirements

* Windows PowerShell 5.1 or later
* Enterprise Active Directory Certificate Services
* Appropriate enrollment permissions
* Active Directory PowerShell module (only required when using `-CreateADObjects`)

---

## Disclaimer

This toolkit is intended for **laboratory, testing, proof-of-concept, migration, and performance validation environments**.

Do **not** generate artificial load against production Certification Authorities without proper planning, authorization, and understanding of the potential impact.

---

## Author

**Michael Waterman**

*PKI Architect • Security Consultant • Blogger*

Website: **https://michaelwaterman.nl**

---

## License

This project is released under the MIT License.

