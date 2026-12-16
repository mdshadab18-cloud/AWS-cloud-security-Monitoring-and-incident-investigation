# AWS Cloud Security Monitoring & Incident Investigation

<p align="center">
  <strong>Cloud Security | SIEM | Threat Intelligence | Incident Response</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Cloud-AWS-orange?logo=amazonaws" />
  <img src="https://img.shields.io/badge/SIEM-Splunk-black?logo=splunk" />
  <img src="https://img.shields.io/badge/Logs-CloudTrail%20%7C%20VPC%20Flow%20Logs-blue" />
  <img src="https://img.shields.io/badge/Focus-SOC%20L1-red" />
</p>

## 1. Project Overview

A hands-on AWS Cloud Security Monitoring and Incident Investigation project built around **Splunk Enterprise**.

The project demonstrates how AWS security events and network traffic can be collected, analyzed, detected and investigated using a SIEM platform.

It covers identity and access monitoring, suspicious authentication activity, access key misuse, cloud resource exposure, CloudTrail security monitoring and network scanning investigations.

The implementation combines:

- AWS CloudTrail and VPC Flow Logs for security visibility.
- CloudWatch Logs for centralized log collection.
- Splunk Enterprise for detection searches, scheduled alerts and investigations.
- VirusTotal and AbuseIPDB for threat intelligence enrichment.
- Jira for security incident documentation.
- AWS Network ACLs for network containment.

**Project workflow**

`Log Collection → Detection → Alert Triage → Investigation → Threat Intelligence → Incident Documentation → Response`

---

## 2. Project Architecture

The architecture is divided into five layers: AWS activity generation, log collection, SIEM detection, investigation and response.

```mermaid
flowchart TB

    subgraph AWS["1. AWS ENVIRONMENT"]
        IAM["AWS IAM<br/>Users, Policies, Access Keys"]
        EC2["Amazon EC2<br/>Instances & Security Groups"]
        S3["Amazon S3<br/>Bucket Security"]
        CT["AWS CloudTrail<br/>Management & API Events"]
        VPC["Amazon VPC<br/>Network Traffic"]
        FL["VPC Flow Logs"]
    end

    subgraph COLLECTION["2. LOG COLLECTION"]
        CW1["CloudWatch Logs<br/>SOC-CloudTrail-Logs"]
        CW2["CloudWatch Logs<br/>SOC-VPC-FlowLogs"]
    end

    subgraph SIEM["3. SIEM & DETECTION"]
        SPL["Splunk Enterprise<br/>EC2"]
        IDX["Index: aws_security"]
        SEARCH["SPL Detection Searches"]
        ALERT["Scheduled Alerts"]
        DASH["Security Monitoring & Analysis"]
    end

    subgraph INVESTIGATION["4. INVESTIGATION & ENRICHMENT"]
        TI1["VirusTotal"]
        TI2["AbuseIPDB"]
        JIRA["Jira<br/>Incident Management"]
    end

    subgraph RESPONSE["5. SECURITY RESPONSE"]
        NACL["AWS Network ACL<br/>IP Blocking"]
        VERIFY["Post-Containment<br/>Log Verification"]
    end

    IAM --> CT
    EC2 --> CT
    S3 --> CT
    CT --> CW1

    VPC --> FL
    FL --> CW2

    CW1 --> SPL
    CW2 --> SPL

    SPL --> IDX
    IDX --> SEARCH
    SEARCH --> ALERT
    IDX --> DASH

    ALERT --> JIRA
    DASH --> TI1
    DASH --> TI2
    TI1 --> JIRA
    TI2 --> JIRA

    JIRA --> NACL
    NACL --> VERIFY
    VERIFY --> SPL

    style AWS fill:#172b4d,stroke:#4c9aff,color:#ffffff
    style COLLECTION fill:#163d35,stroke:#36b37e,color:#ffffff
    style SIEM fill:#3d2b5c,stroke:#998dd9,color:#ffffff
    style INVESTIGATION fill:#4a3518,stroke:#ffab00,color:#ffffff
    style RESPONSE fill:#4a2025,stroke:#ff7452,color:#ffffff
```

### CloudTrail Logging Tampering Notification Path

An additional notification architecture was designed around CloudTrail management events to provide a separate alert path for important logging configuration changes.

```mermaid
flowchart LR
    A["CloudTrail<br/>Management Events"]
    B["Amazon EventBridge"]
    C["Amazon SNS"]
    D["Email Notification"]

    A --> B --> C --> D

    style A fill:#263b53,stroke:#4c9aff,color:#fff
    style B fill:#3d2b5c,stroke:#998dd9,color:#fff
    style C fill:#163d35,stroke:#36b37e,color:#fff
    style D fill:#4a3518,stroke:#ffab00,color:#fff
```

---

## 3. Tools & Technologies

The tools are grouped by their role in the project rather than presented as one long list.

### AWS Infrastructure & Security

| Technology | Role in This Project |
|---|---|
| **AWS IAM** | Created test identities and access keys; generated and investigated IAM user, policy and permission events. |
| **Amazon EC2** | Hosted the Splunk Enterprise SIEM instance. |
| **Amazon VPC** | Provided the network environment for traffic monitoring and network security investigations. |
| **Amazon S3** | Used to investigate Block Public Access configuration changes. |
| **EC2 Security Groups** | Tested and investigated permissive inbound rules, including SSH access from `0.0.0.0/0`. |
| **AWS Network ACLs** | Blocked the suspicious source IP identified during the port scanning investigation. |

### Log Collection & Monitoring

| Technology | Role in This Project |
|---|---|
| **AWS CloudTrail** | Captured AWS API and management events for authentication, IAM changes, access key activity and security configuration modifications. |
| **Amazon VPC Flow Logs** | Captured network traffic metadata, including source IPs, destination ports and ACCEPT/REJECT records. |
| **Amazon CloudWatch Logs** | Centralized CloudTrail and VPC Flow Logs before ingestion into Splunk. |
| **AWS CLI** | Generated real AWS API activity and verified IAM identities and resource configurations. |

### SIEM & Detection

| Technology | Role in This Project |
|---|---|
| **Splunk Enterprise** | Central SIEM used for AWS log ingestion, security monitoring, investigation and scheduled alerts. |
| **Splunk SPL** | Created detection searches, identified suspicious activity, analyzed network traffic and correlated events. |

### Threat Intelligence & Incident Management

| Technology | Role in This Project |
|---|---|
| **VirusTotal** | Investigated suspicious source IP reputation using threat intelligence results. |
| **AbuseIPDB** | Checked abuse confidence scores and reported abuse history for suspicious IP addresses. |
| **Jira** | Documented investigation findings, evidence, incident details and response activities. |

### Alert Notification

| Technology | Role in This Project |
|---|---|
| **Amazon EventBridge** | Used in the CloudTrail tampering event notification architecture. |
| **Amazon SNS** | Provided the notification service for the CloudTrail tampering email alert path. |

### How the Tools Work Together

- **CloudTrail** provides visibility into AWS account activity.
- **VPC Flow Logs** provide visibility into network traffic.
- **CloudWatch** collects the logs.
- **Splunk** detects suspicious patterns and generates alerts.
- **VirusTotal and AbuseIPDB** provide additional context for suspicious IP addresses.
- **Jira** maintains the investigation record.
- **Network ACLs** provide a containment mechanism for suspicious network traffic.

---

## 4. Six Major Security Detections

These are the six primary detections selected for the main project.

### 01 — AWS Console Brute Force & Root Login Detection

**Detection names**
- `AWS_IAM_Console_Brute_Force_Detection`
- `AWS_Root_Login_Detection`

**Implementation and investigation**

- Built a Splunk detection for repeated AWS console failed-login activity.
- Applied a threshold of 5 failed attempts within 5 minutes.
- Analyzed 10 real AWS console failed-login records.
- Investigated authentication results and checked for successful logins.
- Found zero successful logins in the investigated activity.
- Configured and tested the scheduled Splunk alert.
- Separately created and tested root account login detection.
- Investigated the root login event and verified the alert appeared in Splunk.
- Reviewed source IP, login result and MFA-related event details.
- Created Jira incident `SOC-128` for the brute-force investigation.

**Investigation results**

| Metric | Result |
|---|---|
| Real failed-login events | 10 |
| Detection threshold | 5 failures / 5 minutes |
| Successful logins found | 0 |
| Scheduled alert | Triggered |
| Root login detection | Triggered |
| Jira incident | SOC-128 |

**Evidence — Brute-force detection search**

![Brute-force SPL search](screenshots/01-console-brute-force-spl.png)

**Evidence — Real CloudTrail failed-login events**

![CloudTrail failed-login events](screenshots/01-console-brute-force-cloudtrail.png)

**Evidence — Scheduled Splunk alert**

![Brute-force scheduled alert](screenshots/01-console-brute-force-alert.png)

**Evidence — Root login detection**

![Root login alert](screenshots/01-root-login-alert.png)

**Evidence — Jira investigation**

![Brute-force Jira incident](screenshots/01-brute-force-jira.png)

---

### 02 — Suspicious IAM Changes & Administrator Policy Attachment

**Detection name:** `AWS_Admin_Policy_Attachment`

**Implementation and investigation**

- Used the test IAM user `soc-test-user`.
- Attached the AWS managed policy `AdministratorAccess`.
- Generated and investigated the CloudTrail `AttachUserPolicy` event.
- Built a Splunk detection for administrator policy attachment.
- Identified the identity responsible for the policy change.
- Confirmed that the action was performed by Root with MFA authentication.
- Removed the temporary administrator policy.
- Investigated the corresponding `DetachUserPolicy` event.
- Confirmed the temporary elevated permission lasted approximately 14 seconds.
- Verified that `AmazonS3ReadOnlyAccess` remained attached.
- Created Jira incident `SOC-118`.

**Investigation results**

| Evidence | Result |
|---|---|
| Test user | `soc-test-user` |
| Policy attached | `AdministratorAccess` |
| CloudTrail events | `AttachUserPolicy`, `DetachUserPolicy` |
| Actor | Root |
| MFA | Authenticated |
| Temporary elevated access | Approximately 14 seconds |
| Jira incident | SOC-118 |

**Evidence — IAM administrator policy attachment**

![IAM administrator policy attachment](screenshots/02-iam-admin-policy-attachment.png)

**Evidence — CloudTrail policy attachment and removal events**

![IAM CloudTrail policy events](screenshots/02-iam-cloudtrail-events.png)

**Evidence — Splunk detection search and results**

![IAM administrator policy detection](screenshots/02-iam-admin-spl.png)

**Evidence — Jira incident**

![IAM Jira incident](screenshots/02-iam-jira.png)

---

### 03 — Suspicious Access Key Usage & Unauthorized API Calls

**Detection name:** `AWS_Suspicious_Access_Key_Detection`

**Implementation and investigation**

- Created the temporary IAM user `soc-test-user`.
- Assigned `AmazonS3ReadOnlyAccess`.
- Created a temporary access key.
- Configured an AWS CLI profile for the test identity.
- Verified the identity using `aws sts get-caller-identity`.
- Generated real AWS API activity using the same access key from two different public IP addresses.
- Used Wi-Fi and a mobile hotspot to generate activity from separate public IPs.
- Verified both sets of activity through CloudTrail.
- Built a Splunk detection to identify access key usage across multiple IPs.
- Detected `unique_ips=2`.
- Configured and tested the scheduled Splunk alert.
- Investigated the IAM user, IP addresses and API activities.
- Deactivated and deleted the temporary access key after testing.

**Investigation results**

| Evidence | Result |
|---|---|
| Test IAM user | `soc-test-user` |
| Access key permissions | `AmazonS3ReadOnlyAccess` |
| Public IP addresses | 2 |
| Detection result | `unique_ips=2` |
| Scheduled alert | Triggered |
| Test access key | Deactivated and deleted |

**Evidence — IAM test user and access key**

![IAM test user and access key](screenshots/03-iam-test-user-access-key.png)

**Evidence — AWS CLI identity verification**

![AWS CLI identity verification](screenshots/03-aws-cli-identity.png)

**Evidence — CloudTrail API activity from both IPs**

![Access key CloudTrail events](screenshots/03-access-key-cloudtrail.png)

**Evidence — Splunk multiple-IP detection**

![Access key Splunk detection](screenshots/03-access-key-spl.png)

**Evidence — Scheduled Splunk alert**

![Access key scheduled alert](screenshots/03-access-key-alert.png)

**Evidence — Access key deactivation and deletion**

![Access key cleanup](screenshots/03-access-key-cleanup.png)

---

### 04 — Open Security Group & Public S3 Access Detection

This detection combines network access configuration monitoring and S3 public access protection monitoring.

**Detection names**
- `AWS_Open_SSH_Security_Group`
- `AWS_S3_Public_Access_Detection`

**Part A: Open SSH Security Group**

- Created the test security group `SOC-Test-SG` in `project-vpc`.
- Configured inbound SSH access on TCP port 22 from `0.0.0.0/0`.
- Kept the test security group unattached to an EC2 instance.
- Built the Splunk detection for open SSH security group configurations.
- Detected the configuration and received a High severity alert.
- Deleted the test security group.
- Verified the `DeleteSecurityGroup` event through CloudTrail.

**Evidence — Open SSH security group configuration**

![Open SSH security group](screenshots/04-open-ssh-security-group.png)

**Evidence — Splunk SSH detection**

![Open SSH Splunk detection](screenshots/04-open-ssh-spl.png)

**Evidence — CloudTrail security group deletion**

![Security group deletion event](screenshots/04-security-group-deletion.png)

**Part B: S3 Block Public Access Modification**

- Used the test bucket `soc-public-bucket-test`.
- Generated the CloudTrail `PutBucketPublicAccessBlock` event.
- Changed all four Block Public Access protection settings to `false` during testing:
  - `BlockPublicAcls`
  - `IgnorePublicAcls`
  - `BlockPublicPolicy`
  - `RestrictPublicBuckets`
- Built the Splunk detection for S3 public access configuration changes.
- Detected the modification and received a High severity alert.
- Restored the S3 protection settings.

**Important:** The test demonstrated a modification to public access protection settings. It did not establish that the bucket or its objects became publicly accessible.

**Evidence — S3 public access settings**

![S3 public access settings](screenshots/04-s3-public-access-settings.png)

**Evidence — CloudTrail S3 configuration event**

![S3 CloudTrail event](screenshots/04-s3-cloudtrail-event.png)

**Evidence — Splunk S3 detection alert**

![S3 Splunk alert](screenshots/04-s3-splunk-alert.png)

**Evidence — Restored S3 protection settings**

![Restored S3 settings](screenshots/04-s3-restored-settings.png)

---

### 05 — CloudTrail Logging Tampering Detection

**Detection focus:** Monitoring important CloudTrail logging configuration changes.

**Events investigated**
- `StopLogging`
- `DeleteTrail`
- `UpdateTrail`

**Implementation**

- Configured the CloudTrail trail `SOC-CloudTrail`.
- Enabled multi-region logging.
- Connected the trail to `SOC-CloudTrail-Logs` in CloudWatch.
- Enabled CloudTrail log file validation.
- Built Splunk searches for important CloudTrail logging configuration events.
- Investigated CloudTrail logging activity through Splunk.
- Created the SNS topic `SOC-CloudTrail-Tampering-Alerts`.
- Set up the separate EventBridge-to-SNS notification architecture for important CloudTrail management events.

**Why a separate notification path matters**

If the same CloudTrail logging pipeline used by Splunk is interrupted, the SIEM may lose visibility into subsequent events from that trail.

The additional EventBridge and SNS architecture provides a separate notification mechanism for selected CloudTrail management events.

**Evidence — CloudTrail trail configuration**

![CloudTrail trail configuration](screenshots/05-cloudtrail-trail-configuration.png)

**Evidence — CloudTrail CloudWatch integration**

![CloudTrail CloudWatch integration](screenshots/05-cloudtrail-cloudwatch-integration.png)

**Evidence — Splunk logging tampering search**

![CloudTrail tampering search](screenshots/05-cloudtrail-tampering-spl.png)

**Evidence — SNS topic configuration**

![CloudTrail SNS topic](screenshots/05-cloudtrail-sns-topic.png)

**Evidence — EventBridge notification path**

![CloudTrail EventBridge configuration](screenshots/05-cloudtrail-eventbridge.png)

---

### 06 — Port Scanning Detection Using VPC Flow Logs

**Detection name:** `AWS_Port_Scanning_Detection`

**Implementation**

- Created VPC Flow Logs for `project-vpc`.
- Sent network logs to the CloudWatch log group `SOC-VPC-FlowLogs`.
- Configured the IAM role `SOC-VPC-FlowLogs-Role`.
- Ingested VPC Flow Logs into Splunk.
- Used the `aws_security` index for network traffic analysis.
- Analyzed source IPs, destination IPs, destination ports and ACCEPT/REJECT records.
- Created the Splunk port scanning detection.
- Identified repeated rejected connection attempts across multiple destination ports.
- Configured scheduled alerting.
- Investigated the suspicious source IP through VirusTotal and AbuseIPDB.
- Created Jira incident `SOC-117`.
- Applied network containment using an AWS Network ACL.

**Network investigation results**

| Metric | Result |
|---|---:|
| Flow Log events analyzed | 4,519 |
| ACCEPT records | 700 |
| REJECT records | 3,818 |
| Suspicious source IP | `79.124.40.142` |
| Target EC2 private IP | `10.0.13.135` |
| Rejected flow records | 38 |
| Unique destination ports | 38 |
| Observed alert executions | 6 |
| Jira incident | SOC-117 |

**Evidence — VPC Flow Logs configuration**

![VPC Flow Logs configuration](screenshots/06-vpc-flow-logs-configuration.png)

**Evidence — CloudWatch network logs**

![CloudWatch VPC Flow Logs](screenshots/06-cloudwatch-vpc-flow-logs.png)

**Evidence — Splunk Flow Logs analysis**

![Splunk Flow Logs analysis](screenshots/06-splunk-flow-log-analysis.png)

**Evidence — Port scanning SPL detection**

![Port scanning SPL](screenshots/06-port-scanning-spl.png)

**Evidence — Port scanning detection results**

![Port scanning detection results](screenshots/06-port-scanning-results.png)

#### Threat Intelligence Investigation

The suspicious source IP `79.124.40.142` was investigated using two threat intelligence services.

| Service | Result |
|---|---|
| AbuseIPDB | Abuse confidence score: 100/100 |
| AbuseIPDB | 5,455 reports in the preceding 90 days |
| VirusTotal | 12 malicious detections |
| VirusTotal | 3 suspicious detections |

**Evidence — AbuseIPDB investigation**

![AbuseIPDB investigation](screenshots/06-abuseipdb-investigation.png)

**Evidence — VirusTotal investigation**

![VirusTotal investigation](screenshots/06-virustotal-investigation.png)

#### Network Containment

- Added inbound NACL rule number `90`.
- Set the rule action to `Deny`.
- Blocked `79.124.40.142/32`.
- Verified the `CreateNetworkAclEntry` event through CloudTrail.
- Confirmed the NACL association with four subnets.
- Reviewed subsequent network traffic in Splunk.
- Found zero further matching traffic during the subsequent search window.

**Evidence — AWS Network ACL deny rule**

![NACL containment](screenshots/06-nacl-containment.png)

**Evidence — CloudTrail NACL change verification**

![CloudTrail NACL verification](screenshots/06-nacl-cloudtrail-verification.png)

**Evidence — Jira incident SOC-117**

![Jira SOC-117 incident](screenshots/06-jira-soc-117.png)

---

## 5. Additional Detections & Investigations

The following completed work provides additional coverage beyond the six primary detections.

| # | Investigation | Work Performed |
|---|---|---|
| 1 | AWS IAM User Creation | Investigated the `CreateUser` event for `soc-test-user` and identified the Root identity responsible. |
| 2 | IAM Permission Changes | Investigated policy attachment and removal events, including `AmazonS3ReadOnlyAccess`. |
| 3 | IAM AccessDenied | Investigated a denied `iam:ListUsers` API request. |
| 4 | TCP Port Scanning | Analyzed rejected network connection attempts across destination ports. |
| 5 | Suspicious IP Investigation | Enriched suspicious IP addresses using VirusTotal and AbuseIPDB. |
| 6 | ACCEPT/REJECT Traffic Analysis | Analyzed VPC Flow Logs to understand accepted and rejected traffic. |
| 7 | NACL IP Blocking | Blocked a suspicious IP and verified the configuration through CloudTrail. |
| 8 | Splunk Forwarder Security Group | Investigated the security group configuration used for Splunk log forwarding. |
| 9 | IAM Console Brute Force | Analyzed real AWS console failed-login activity and checked successful login results. |

### Additional Investigation Evidence

**IAM user creation**

![IAM user creation evidence](screenshots/additional-iam-user-creation.png)

**IAM AccessDenied investigation**

![IAM AccessDenied evidence](screenshots/additional-iam-access-denied.png)

**IAM permission change investigation**

![IAM permission change evidence](screenshots/additional-iam-permission-change.png)

**Network ACCEPT/REJECT analysis**

![Network ACCEPT REJECT analysis](screenshots/additional-network-accept-reject.png)

**Splunk Forwarder Security Group investigation**

![Splunk forwarder security group](screenshots/additional-splunk-forwarder-security-group.png)

---

## 6. Splunk Detection Inventory

| Detection | Splunk Detection Name |
|---|---|
| Root Account Login | `AWS_Root_Login_Detection` |
| Console Brute Force | `AWS_IAM_Console_Brute_Force_Detection` |
| Administrator Policy Attachment | `AWS_Admin_Policy_Attachment` |
| Suspicious Access Key Usage | `AWS_Suspicious_Access_Key_Detection` |
| Open SSH Security Group | `AWS_Open_SSH_Security_Group` |
| S3 Public Access Modification | `AWS_S3_Public_Access_Detection` |
| Port Scanning | `AWS_Port_Scanning_Detection` |

---

## 7. Incident Management — Jira

Jira was used to document security investigations and maintain incident records.

| Incident ID | Investigation |
|---|---|
| `SOC-117` | AWS port scanning and suspicious source IP investigation |
| `SOC-118` | IAM administrator policy attachment investigation |
| `SOC-128` | AWS IAM console brute-force investigation |

Incident records contain investigation findings, relevant security events, affected resources and supporting evidence.

---

## 8. Skills Demonstrated

**AWS Cloud Security**
- IAM and access key investigation.
- CloudTrail management event analysis.
- S3 public access protection monitoring.
- Security group configuration investigation.
- VPC Flow Logs monitoring.
- Network ACL-based containment.

**SIEM & Detection Engineering**
- Splunk Enterprise.
- Splunk SPL.
- AWS log ingestion and analysis.
- Scheduled security alerts.
- Authentication and IAM detection.
- Network traffic detection.

**Threat Intelligence**
- VirusTotal IP reputation investigation.
- AbuseIPDB reputation and abuse history analysis.

**Incident Investigation & Response**
- Cloud security event investigation.
- Source IP analysis.
- Access key activity investigation.
- Privilege change investigation.
- Network containment and verification.
- Jira incident documentation.

---

## 9. Repository Structure

```text
AWS-cloud-security-Monitoring-and-incident-investigation/
│
├── README.md
│
├── screenshots/
│   ├── 01-console-brute-force-spl.png
│   ├── 01-console-brute-force-cloudtrail.png
│   ├── 01-console-brute-force-alert.png
│   ├── 01-root-login-alert.png
│   ├── 01-brute-force-jira.png
│   │
│   ├── 02-iam-admin-policy-attachment.png
│   ├── 02-iam-cloudtrail-events.png
│   ├── 02-iam-admin-spl.png
│   ├── 02-iam-jira.png
│   │
│   ├── 03-iam-test-user-access-key.png
│   ├── 03-aws-cli-identity.png
│   ├── 03-access-key-cloudtrail.png
│   ├── 03-access-key-spl.png
│   ├── 03-access-key-alert.png
│   ├── 03-access-key-cleanup.png
│   │
│   ├── 04-open-ssh-security-group.png
│   ├── 04-open-ssh-spl.png
│   ├── 04-security-group-deletion.png
│   ├── 04-s3-public-access-settings.png
│   ├── 04-s3-cloudtrail-event.png
│   ├── 04-s3-splunk-alert.png
│   ├── 04-s3-restored-settings.png
│   │
│   ├── 05-cloudtrail-trail-configuration.png
│   ├── 05-cloudtrail-cloudwatch-integration.png
│   ├── 05-cloudtrail-tampering-spl.png
│   ├── 05-cloudtrail-sns-topic.png
│   ├── 05-cloudtrail-eventbridge.png
│   │
│   ├── 06-vpc-flow-logs-configuration.png
│   ├── 06-cloudwatch-vpc-flow-logs.png
│   ├── 06-splunk-flow-log-analysis.png
│   ├── 06-port-scanning-spl.png
│   ├── 06-port-scanning-results.png
│   ├── 06-abuseipdb-investigation.png
│   ├── 06-virustotal-investigation.png
│   ├── 06-nacl-containment.png
│   ├── 06-nacl-cloudtrail-verification.png
│   ├── 06-jira-soc-117.png
│   │
│   ├── additional-iam-user-creation.png
│   ├── additional-iam-access-denied.png
│   ├── additional-iam-permission-change.png
│   ├── additional-network-accept-reject.png
│   └── additional-splunk-forwarder-security-group.png
│
└── reports/
    └── incident-investigation-reports/
```

---

## 10. Project Outcome

Built a practical AWS Cloud Security Monitoring and Incident Investigation environment integrating AWS CloudTrail, VPC Flow Logs, CloudWatch Logs and Splunk Enterprise.

The project demonstrates hands-on implementation of:

- AWS security log collection and centralized monitoring.
- Splunk detection searches and scheduled alerts.
- IAM, authentication and access key investigations.
- Security group and S3 public access configuration monitoring.
- Network traffic analysis and port scanning detection.
- Threat intelligence enrichment.
- AWS Network ACL-based IP containment.
- Incident investigation and Jira documentation.

**The main objective was to go beyond simply generating alerts and demonstrate the complete process of collecting evidence, identifying suspicious AWS activity, investigating its context and carrying out appropriate security response actions.**
