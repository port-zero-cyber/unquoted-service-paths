# Windows Unquoted Service Paths

### Security Assessment, Remediation & Cybersecurity Laboratory

Developed by Richard (Rick) Kelly  
PORT::ZERO Cyber Solutions, LLC

---

## Repository Overview

This repository provides a collection of PowerShell
security assessment utilities and cybersecurity laboratory
resources focused on Windows unquoted service paths.

The project combines vulnerability identification,
directory permission assessment, service account context,
risk prioritization, remediation research, reporting,
and practical cybersecurity education.

## Vulnerability Background

Improperly quoted Windows service executable paths can
introduce local privilege escalation risks under certain
service configurations and filesystem permission conditions.

An unquoted service path alone does not establish
exploitability. Effective assessment requires additional
validation of permissions, service configuration,
execution context, and operating conditions.

## Repository Navigation

| Resource | Purpose |
|---|---|
| Detection and assessment scripts | Identify and prioritize potential misconfigurations |
| Remediation script | Demonstrate automated configuration correction concepts |
| [Cybersecurity Laboratory](lab-demo/) | Original laboratory documentation and supporting files |
| [MIT License](LICENSE) | Software licensing and attribution |

## Detection and Assessment Toolkit

| Script | Function |
|---|---|
| FindUnquotedPaths.ps1 | Initial service enumeration and directory writability assessment |
| RefinedUnquotedPaths.ps1 | User-context-aware directory writability assessment |
| ContextUnquotedServicePaths.ps1 | Service account context and directory writability assessment |
| HighRiskFlagUnquotedServicePaths.ps1 | Heuristic risk flagging using directory writability and service account context |
| FixUnquotedPaths.ps1 | Experimental automated service configuration remediation |

The assessment scripts provide progressively more
contextual information to support vulnerability triage.

## Assessment Reporting

Depending on the selected script, CSV reports may contain:

- Service name and display name
- Service startup mode
- Configured executable path
- Directory path
- Directory writability indicators
- Service account context
- High-risk indicators

Reports are generated when matching services are found.

The original scripts use configured output locations
under the user's OneDrive Desktop directory. These paths
must be reviewed and adjusted where necessary.

## Cybersecurity Laboratory

The accompanying laboratory materials provide educational
context for understanding service path misconfigurations,
security assessment, and defensive remediation.

The laboratory collection contains:

- Original PDF laboratory documentation
- Laboratory environment setup and cleanup utilities
- Original laboratory demonstration README
- Original MIT license

[Browse Laboratory Resources](lab-demo/)

These materials were originally published in a separate
repository and have been consolidated here to provide
a centralized technical and educational resource.

The original laboratory files remain unchanged.

## Prerequisites and Authorized Use

The existing utilities target Windows environments
using Windows PowerShell and WMI service enumeration.

- Obtain explicit authorization before assessing systems.
- Review source code and configured output locations.
- Validate behavior in an isolated test environment.
- Understand the privileges of the executing account.
- Protect assessment reports as potentially sensitive data.

Directory writability checks attempt to create and
remove temporary files. Assessment utilities should
therefore not be considered strictly read-only.

Laboratory setup and cleanup utilities are intended
for controlled test environments, not production systems.

## Known Limitations

The original scripts represent educational and
experimental security assessment utilities.

- Simplified executable path parsing may produce
  inaccurate results for paths containing spaces.
- Detection heuristics may generate false positives
  or false negatives.
- Directory writability results depend on the
  executing user's privileges.
- Certain scripts skip writability testing when
  executed with administrative privileges.
- High-risk flags are indicators requiring further
  validation, not proof of exploitability.
- Service account classifications are simplified
  and do not represent complete privilege analysis.
- Report generation is dependent on valid output paths.

## Remediation Safety

The remediation utility modifies Windows service
configuration and requires administrative privileges.

The current implementation has known path-parsing and
command-result verification limitations.

Do not use the current remediation script on production
systems. Its implementation requires correction and
validation before operational deployment.

Production remediation should follow authorized change
management, configuration backup, rollback planning,
service validation, and post-remediation assessment.

## Demonstrated Technical Competencies

- Windows security configuration assessment
- PowerShell scripting
- Windows service enumeration
- Filesystem permission assessment
- Vulnerability identification and risk triage
- Security reporting
- Defensive remediation research
- Cybersecurity laboratory development
- Technical documentation
- Security education

## Professional Portfolio

Additional cybersecurity research, secure software
engineering, commercial product case studies, and
educational publications are available through the
author's professional portfolio.

- [Professional Technical Portfolio](https://github.com/port-zero-cyber/professional-portfolio)
- [GitHub Professional Profile](https://github.com/port-zero-cyber)
- [PORT::ZERO Cyber Solutions](https://portzerocyber.com)

## License

This repository retains its original MIT license.

Copyright (c) 2025 Rick Kelly (PORT::ZERO).

See [LICENSE](LICENSE) and the original
[laboratory license](lab-demo/LICENSE).

---

**Readiness. Risk. Response. Resilience.**
