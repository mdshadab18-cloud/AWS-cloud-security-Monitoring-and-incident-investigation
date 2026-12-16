# 🛡️ AWS Cloud Security Monitoring & Incident Investigation

<p align="center">
  <img src="https://img.shields.io/badge/Cloud-AWS-orange?logo=amazonaws&logoColor=white" />
  <img src="https://img.shields.io/badge/SIEM-Splunk-black?logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/SOAR-Incident%20Response-blue" />
  <img src="https://img.shields.io/badge/Focus-SOC%20Analyst%20L1-success" />
  <img src="https://img.shields.io/badge/Project-Hands--On-brightgreen" />
</p>

## 📌 Project Overview

This project demonstrates a practical AWS Cloud Security Monitoring and Incident Investigation environment built using **AWS, Splunk Enterprise, CloudTrail, VPC Flow Logs and Amazon CloudWatch**.

The objective was to simulate real-world cloud security incidents, generate controlled security events, collect AWS telemetry, develop SIEM detection rules, investigate suspicious activities, perform containment and document incidents.

The project includes **six major security detection scenarios**, supported by additional investigations covering AWS IAM, authentication activity, network traffic, cloud storage security and Windows security events.

### Project Highlights

- AWS CloudTrail management event monitoring.
- VPC Flow Logs collection and network investigation.
- Splunk SIEM integration and SPL detection engineering.
- Scheduled security alerts.
- IAM privilege and authentication monitoring.
- Network port-scanning investigation.
- Threat intelligence using AbuseIPDB and VirusTotal.
- Network containment using AWS Network ACLs.
- CloudTrail tampering detection using EventBridge and SNS.
- Incident documentation using Jira.

**Focus:** SOC Analyst L1 | AWS Cloud Security | SIEM | Incident Investigation

---

## 🏗️ Architecture

The architecture below represents the main security monitoring and investigation workflow.

```mermaid
flowchart TD
    A["AWS Environment"] --> B["AWS CloudTrail"]
    A --> C["VPC Flow Logs"]

    B --> D["CloudWatch Logs"]
    C --> D

    D --> E["Splunk Enterprise"]
    E --> F["AWS Security Index"]
    F --> G["SPL Detection Rules"]
    G --> H["Scheduled Alerts"]

    H --> I["SOC Investigation"]

    I --> J["AbuseIPDB"]
    I --> K["VirusTotal"]
    I --> L["Jira Incident Management"]

    I --> M["AWS Network ACL"]
    M --> N["Containment and Verification"]

    B --> O["Amazon EventBridge"]
    O --> P["Amazon SNS"]
    P --> Q["Email Notification"]
```

### Monitoring Components

| Component | Purpose |
|---|---|
| AWS CloudTrail | Records AWS account activity and API events |
| Amazon VPC Flow Logs | Captures network traffic metadata |
| Amazon CloudWatch | Collects and stores AWS log data |
| Splunk Enterprise | SIEM searches, correlation, detection and alerts |
| EventBridge | Detects selected CloudTrail management events |
| Amazon SNS | Sends security notifications through email |
| Jira | Incident tracking and investigation documentation |
| AbuseIPDB | External IP reputation investigation |
| VirusTotal | IP and indicator reputation analysis |
| AWS Network ACL | Network-level containment |

---

# 🔍 Six Major Security Detection Scenarios

These six scenarios form the primary portfolio of this project.

## 1. AWS Console Brute Force & Root Login Detection

**Objective:** Identify repeated failed AWS Console authentication attempts and monitor root account login activity.

### A. IAM Console Brute Force Detection

- Log Source: AWS CloudTrail
- Event: `ConsoleLogin`
- Test IAM User: `soc-test-user`
- Splunk Alert: `AWS_IAM_Console_Brute_Force_Detection`

**Detection Logic:**
- Five or more failed login attempts.
- Same IAM username and source IP.
- Within a five-minute time window.

**Test Results:**

| Field | Result |
|---|---|
| IAM User | `soc-test-user` |
| Failed Attempts | 10 |
| Successful Logins | 0 |
| Source IP | `122.168.64.44` |
| Detection Threshold | 5 attempts / 5 minutes |
| Detection Result | Triggered |
| Jira Ticket | SOC-128 |

Ten deliberately incorrect passwords were entered against the test IAM account. The failed authentication events were recorded in CloudTrail and ingested into Splunk.

The SPL detection search identified all ten failures and satisfied the detection threshold.

### B. AWS Root Account Login Detection

- Log Source: AWS CloudTrail
- Event: `ConsoleLogin`
- Splunk Alert: `AWS_Root_Login_Detection`
- Severity: High

The detection identifies root account authentication activity.

Investigation included reviewing:
- Source IP address.
- Authentication result.
- MFA information.
- Root account identity.
- CloudTrail event details.

The scheduled detection successfully triggered during the controlled root login test.

**SOC Skills:** Authentication monitoring, brute-force detection, root account monitoring and alert investigation.

---

## 2. Suspicious IAM Changes & Administrator Policy Attachment

**Objective:** Detect unexpected IAM permission changes and privilege escalation activity.

### Detection Details

- Log Source: AWS CloudTrail
- Event: `AttachUserPolicy`
- Target Policy: `AdministratorAccess`
- Test IAM User: `soc-test-user`
- Splunk Alert: `AWS_Admin_Policy_Attachment`
- Jira Ticket: SOC-118

### Investigation

A controlled IAM privilege-change test was performed by attaching the AWS managed `AdministratorAccess` policy to the test IAM user.

CloudTrail recorded the policy attachment activity.

The investigation examined:

- IAM user receiving the policy.
- Identity performing the action.
- Attached policy ARN.
- MFA status.
- Event timestamp.
- Duration of elevated permissions.

### Results

| Investigation Field | Result |
|---|---|
| IAM User | `soc-test-user` |
| Policy Attached | `AdministratorAccess` |
| Initiating Identity | Root |
| MFA | True |
| Elevated Permission Duration | Approximately 14 seconds |
| Remediation | Policy detached |

The elevated policy was removed after testing. The test IAM user's remaining permission was `AmazonS3ReadOnlyAccess`.

**SOC Skills:** IAM security monitoring, privilege escalation detection, permission auditing and least-privilege investigation.

---

## 3. Suspicious Access Key Usage & Unauthorized API Calls

**Objective:** Identify suspicious access-key usage and unauthorized AWS API activity.

### A. Suspicious Access Key Usage

- Log Source: AWS CloudTrail
- Splunk Alert: `AWS_Suspicious_Access_Key_Detection`

**Detection Logic:**

Identify the same IAM access key being used from multiple unique public IP addresses.

### Test Results

A temporary IAM access key was used to generate controlled AWS API activity from two different public IP addresses.

Splunk identified:

| Field | Result |
|---|---|
| Access Key Activity | Same access key |
| Unique Public IPs | 2 |
| Detection Result | Triggered |
| Investigation | User, IP addresses and API activities reviewed |
| Remediation | Temporary access key deactivated and deleted |

### B. Unauthorized API Request Investigation

A separate investigation examined an unauthorized IAM API request.

**CloudTrail Event:** `ListUsers`

The test IAM identity attempted to perform an action without the required IAM permission.

CloudTrail recorded the `AccessDenied` result.

Investigation included:
- IAM identity.
- Requested API operation.
- Source IP.
- Error message.
- Permission requirements.

**SOC Skills:** Access-key monitoring, unauthorized API investigation, IAM permission analysis and credential security.

---

## 4. Open Security Group & S3 Public Access Detection

**Objective:** Detect potentially dangerous network exposure and changes to S3 public-access protection.

### A. Open Security Group Detection

- Log Source: AWS CloudTrail
- Event: `AuthorizeSecurityGroupIngress`
- Splunk Alert: `AWS_Open_SSH_Security_Group`
- Severity: High

**Test Configuration:**

| Field | Value |
|---|---|
| Protocol | TCP |
| Port | 22 (SSH) |
| Source | `0.0.0.0/0` |
| Action | Inbound access authorization |

A dedicated test security group was used to simulate an exposed SSH configuration.

Splunk successfully detected the configuration change.

The test security group was subsequently deleted, and its deletion was checked in CloudTrail.

### B. S3 Public Access Protection Detection

- Log Source: AWS CloudTrail
- Event: `PutBucketPublicAccessBlock`
- Splunk Alert: `AWS_S3_Public_Access_Detection`

**Detection Objective:**

Identify modifications that weaken S3 Block Public Access protection.

The controlled test involved modifying S3 Block Public Access settings.

Splunk identified the configuration modification and the scheduled alert triggered.

**Remediation:**

All four S3 Block Public Access settings were restored.

### Combined Security Focus

- AWS network exposure monitoring.
- SSH access configuration investigation.
- S3 public-access protection monitoring.
- CloudTrail management event investigation.
- Security configuration remediation.

**SOC Skills:** AWS network security, security group monitoring, S3 security and cloud configuration investigation.

---

## 5. CloudTrail Logging Stopped Detection

**Objective:** Detect attempts to stop or modify AWS CloudTrail logging.

This scenario uses AWS EventBridge and SNS to provide an additional security notification mechanism.

### Configuration

| Component | Configuration |
|---|---|
| Main Trail | `SOC-CloudTrail` |
| EventBridge Rule | `Detect-CloudTrail-Logging-Tampering` |
| SNS Topic | `SOC-CloudTrail-Tampering-Alerts` |
| Notification | Email |
| Jira Incident | SOC-127 |

### Events Monitored

- `StopLogging`
- `DeleteTrail`
- `UpdateTrail`

### Detection Workflow

1. CloudTrail records management events.
2. EventBridge evaluates matching events.
3. Matching events trigger the configured notification workflow.
4. SNS sends an email notification.
5. The security analyst investigates the activity.

### Validation

The `StopLogging` action was tested against the project trail.

The following activities were completed:

- CloudTrail recorded the logging-stop activity.
- EventBridge detected the matching event.
- SNS email notification was received.
- CloudTrail logging was restarted.
- The `StartLogging` event was checked.
- Trail status was confirmed as Logging.

**SOC Skills:** Cloud audit monitoring, logging protection, security notification configuration and incident investigation.

---

## 6. Port Scanning Detection Using AWS VPC Flow Logs

**Objective:** Identify suspicious network scanning activity using AWS VPC Flow Logs and investigate potentially malicious source IP addresses.

This was a complete network security investigation involving real AWS network telemetry.

### Log Collection Architecture

- AWS VPC Flow Logs
- Amazon CloudWatch
- Splunk Enterprise
- Splunk Index: `aws_security`

VPC Flow Logs were collected and ingested into Splunk for network traffic analysis.

### Investigation Results

| Field | Result |
|---|---|
| Source IP | `79.124.40.142` |
| Network Records Investigated | 4,519 |
| Targeted Destination Ports | 38 |
| Rejected Traffic Records | 38 |
| Traffic Result | Rejected |
| Splunk Alert | `AWS_Port_Scanning_Detection` |
| Severity | High |
| Jira Ticket | SOC-117 |

### Investigation Process

1. Collected VPC Flow Logs through CloudWatch.
2. Analyzed network records using Splunk SPL.
3. Identified suspicious traffic targeting multiple destination ports.
4. Investigated the source IP using AbuseIPDB.
5. Reviewed the IP using VirusTotal.
6. Applied network containment using an AWS Network ACL.
7. Verified the containment configuration through CloudTrail.
8. Reviewed subsequent network traffic.

### Threat Intelligence Findings

| Service | Result |
|---|---|
| AbuseIPDB | Abuse confidence score: 100/100 |
| VirusTotal | 12 malicious vendor detections |

### Containment

An AWS Network ACL deny rule was created:

| Field | Value |
|---|---|
| Rule Number | 90 |
| Action | DENY |
| Direction | Inbound |
| Source CIDR | `79.124.40.142/32` |

CloudTrail recorded the successful `CreateNetworkAclEntry` action, including the deny rule configuration.

Post-containment monitoring showed no further matching traffic in the subsequent search window.

### Final Result

- Port-scanning activity investigated.
- Threat intelligence enrichment completed.
- Network ACL containment implemented.
- CloudTrail verification completed.
- Post-containment monitoring completed.
- Jira incident documented and closed.

**SOC Skills:** VPC Flow Logs analysis, network threat detection, IP reputation investigation, network containment and incident response.

---

# ➕ Additional Security Detections & Investigations

Apart from the six major scenarios, the project includes additional detection rules and practical security investigations.

These provide broader experience with AWS, Windows authentication, IAM and network security.

## Additional Splunk Detection Rules

| Detection | Purpose |
|---|---|
| Multiple Failed Windows Logins | Identify repeated failed Windows authentication attempts |
| Multiple Invalid SSH Login Attempts | Detect repeated unsuccessful SSH authentication |
| Suspicious Domain Admins Membership Change | Monitor unexpected changes to privileged Windows domain groups |
| AWS IAM User Creation | Investigate IAM account creation activity |
| AWS Unauthorized API Activity | Identify denied AWS API requests |
| AWS IAM Permission Changes | Monitor changes to IAM permissions |
| AWS Root Login Activity | Investigate root authentication events |
| AWS Security Group Modifications | Monitor inbound network configuration changes |

## Additional Network Investigations

| Investigation | Activity |
|---|---|
| VPC Flow Logs Analysis | Investigated network traffic records |
| TCP Port Scanning | Analyzed rejected connections across multiple ports |
| Source IP Reputation | Used AbuseIPDB and VirusTotal |
| Accepted and Rejected Traffic | Investigated network connection results |
| NACL Configuration | Examined network containment rules |
| Post-Containment Monitoring | Reviewed subsequent network activity |

---

# 🕵️ Threat Intelligence Investigation

External threat intelligence services were used to enrich network investigations.

### AbuseIPDB

Used to investigate suspicious source IP addresses and review reported abuse confidence scores.

### VirusTotal

Used to review IP reputation and available security vendor detections.

### Investigation Workflow

1. Identify suspicious source IP addresses from VPC Flow Logs.
2. Examine accepted and rejected network traffic.
3. Investigate IP reputation using external intelligence.
4. Correlate findings with AWS network activity.
5. Determine appropriate investigation and containment actions.
6. Document findings in Jira.

Threat intelligence results were used as supporting evidence alongside AWS telemetry.

---

# 🛡️ Incident Response & Containment

The project included a controlled network containment exercise.

**Containment Method:** AWS Network ACL

The investigation involved:

- Identifying suspicious network traffic.
- Investigating the source IP address.
- Reviewing threat intelligence.
- Creating a deny rule for the suspicious IP.
- Verifying the configuration through CloudTrail.
- Monitoring subsequent network activity.
- Documenting the incident in Jira.

**Jira Incident:** SOC-117

**Result:** Network containment and incident documentation completed.

---

# 🎫 Jira Incident Management

Jira was used to document security incidents, record investigation findings, assign priorities and maintain incident records.

| Jira Ticket | Incident | Priority |
|---|---|---|
| SOC-117 | Network Port Scanning Investigation | High |
| SOC-118 | Administrator Policy Attachment | High |
| SOC-127 | CloudTrail Logging Stopped | High |
| SOC-128 | AWS IAM Console Brute Force | High |

Incident documentation includes:

- Incident description.
- Affected AWS resource or IAM identity.
- Source IP information.
- Detection evidence.
- Investigation findings.
- Authentication and API activity.
- Containment or remediation actions.

---

# 📊 Splunk Detection Inventory

The following are the main Splunk detection alerts developed during the project.

| Alert Name | Detection |
|---|---|
| `AWS_Root_Login_Detection` | Root account login |
| `AWS_IAM_Console_Brute_Force_Detection` | Repeated failed IAM Console logins |
| `AWS_Admin_Policy_Attachment` | Administrator policy attachment |
| `AWS_Suspicious_Access_Key_Detection` | Same access key used from multiple IPs |
| `AWS_Open_SSH_Security_Group` | Open SSH security group configuration |
| `AWS_S3_Public_Access_Detection` | S3 public-access protection changes |
| `AWS_Port_Scanning_Detection` | Network port scanning |

**Splunk Index:** `aws_security`

Detection searches use SPL to filter events, extract relevant fields, aggregate activity and identify suspicious patterns.

---

# 🧰 Tools & Technologies

| Category | Technology |
|---|---|
| Cloud Platform | Amazon Web Services |
| Identity Management | AWS IAM |
| Cloud Audit | AWS CloudTrail |
| Network Monitoring | Amazon VPC Flow Logs |
| Log Management | Amazon CloudWatch |
| SIEM | Splunk Enterprise |
| Detection Language | Splunk SPL |
| Security Notifications | Amazon EventBridge, Amazon SNS |
| Threat Intelligence | AbuseIPDB, VirusTotal |
| Incident Management | Jira |
| Network Containment | AWS Network ACL |
| Testing Environment | Kali Linux |
| Browser Automation | Python, Playwright |
| Documentation | GitHub, Markdown |

---

# 🎯 MITRE ATT&CK Mapping

| Technique ID | Technique | Related Detection |
|---|---|---|
| T1110.001 | Password Guessing | IAM Console Brute Force |
| T1078.004 | Valid Accounts: Cloud Accounts | AWS Account Monitoring |
| T1098.003 | Account Manipulation: Additional Cloud Roles | IAM Privilege Changes |
| T1046 | Network Service Discovery | Port Scanning |
| T1087.004 | Account Discovery: Cloud Account | IAM Account Investigation |

Reference: [MITRE ATT&CK](https://attack.mitre.org/)

---

# 📸 Project Evidence

Screenshots and investigation evidence are organized around the following project structure.

```text
screenshots/
│
├── architecture/
│
├── cloudtrail/
│
├── vpc-flow-logs/
│
├── splunk/
│   ├── detections/
│   ├── alerts/
│   └── dashboards/
│
├── iam-investigation/
│
├── security-group-s3/
│
├── threat-intelligence/
│
├── incident-response/
│
└── jira/
```

Evidence includes:

- AWS CloudTrail events.
- VPC Flow Logs analysis.
- Splunk detection search results.
- Triggered alert evidence.
- IAM investigation results.
- Security group and S3 configuration changes.
- Threat intelligence findings.
- NACL containment.
- Jira incident records.

Sensitive AWS account information, credentials, access-key IDs and personal IP addresses should be redacted before publication.

---

# 📈 Skills Demonstrated

Through this project, I gained hands-on experience with:

- AWS security monitoring and auditing.
- CloudTrail event investigation.
- VPC Flow Logs analysis.
- IAM authentication and permission monitoring.
- Splunk SPL detection engineering.
- Scheduled SIEM alert configuration.
- Brute-force and suspicious access detection.
- Root account monitoring.
- IAM privilege escalation investigation.
- Security group and S3 configuration monitoring.
- Network port-scanning investigation.
- Threat intelligence enrichment.
- AWS Network ACL containment.
- CloudTrail logging protection.
- EventBridge and SNS security notifications.
- Incident documentation using Jira.
- MITRE ATT&CK mapping.

---

# 🚀 Conclusion

This project demonstrates a practical cloud security monitoring and incident investigation workflow using AWS and Splunk Enterprise.

By working with real AWS CloudTrail events, VPC Flow Logs, IAM activity, network configurations, scheduled SIEM detections, threat intelligence and controlled containment actions, I developed practical experience with the investigation process followed by a SOC analyst.

The project focuses on understanding how security events are:

**Collected → Detected → Investigated → Enriched → Contained → Documented**

The main objective was to develop practical SOC Analyst L1 skills while building a foundation for AWS Cloud Security.

---

<p align="center">
  <b>AWS Cloud Security Monitoring & Incident Investigation</b>
  <br/>
  Hands-on Learning | SIEM Detection | Cloud Security | SOC Operations
</p>
