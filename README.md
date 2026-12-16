## 2. Project Architecture

The architecture is divided into three main layers: **AWS Log Sources, SIEM Monitoring & Investigation, and Security Response**.

```mermaid
flowchart TB

    subgraph AWS["AWS CLOUD ENVIRONMENT | us-east-1"]
        direction LR
        IAM["AWS IAM<br/>Users • Policies • Access Keys"]
        EC2["Amazon EC2<br/>Instances • Security Groups"]
        S3["Amazon S3<br/>Bucket Security"]
        VPC["Amazon VPC<br/>Network Traffic"]

        CT["AWS CloudTrail<br/>Account & API Activity"]
        VFL["VPC Flow Logs<br/>Network Traffic Metadata"]

        IAM --> CT
        EC2 --> CT
        S3 --> CT
        VPC --> VFL
    end

    subgraph COLLECTION["CENTRALIZED LOG COLLECTION"]
        direction LR
        CW1["CloudWatch Logs<br/>SOC-CloudTrail-Logs"]
        CW2["CloudWatch Logs<br/>SOC-VPC-FlowLogs"]
    end

    CT --> CW1
    VFL --> CW2

    subgraph SIEM["SIEM | SPLUNK ENTERPRISE"]
        direction TB
        SP["Splunk Enterprise on EC2<br/>Index: aws_security"]
        SPL["SPL Detection Searches"]
        ALERT["Scheduled Security Alerts"]
        TRIAGE["Security Investigation<br/>Event Analysis & Correlation"]

        SP --> SPL --> ALERT --> TRIAGE
    end

    CW1 --> SP
    CW2 --> SP

    subgraph INVESTIGATION["THREAT INTELLIGENCE & INCIDENT MANAGEMENT"]
        direction LR
        VT["VirusTotal<br/>IP Reputation"]
        AB["AbuseIPDB<br/>Abuse Reports"]
        JIRA["Jira<br/>Incident Documentation"]
    end

    TRIAGE --> VT
    TRIAGE --> AB
    TRIAGE --> JIRA
    VT --> JIRA
    AB --> JIRA

    subgraph RESPONSE["SECURITY RESPONSE"]
        direction LR
        NACL["AWS Network ACLs<br/>Suspicious IP Blocking"]
        FIX["Security Configuration<br/>Remediation"]
    end

    JIRA --> NACL
    JIRA --> FIX

    subgraph NOTIFICATION["INDEPENDENT CLOUDTRAIL TAMPERING NOTIFICATION PATH"]
        direction LR
        EB["Amazon EventBridge"]
        SNS["Amazon SNS"]
        EMAIL["Email Notification"]

        EB --> SNS --> EMAIL
    end

    CT -.-> EB

    classDef aws fill:#263b52,stroke:#65a9e8,color:#ffffff,stroke-width:1px
    classDef logging fill:#243d36,stroke:#57c99a,color:#ffffff,stroke-width:1px
    classDef siem fill:#49331e,stroke:#f0a34b,color:#ffffff,stroke-width:1px
    classDef investigation fill:#342b50,stroke:#ac91e8,color:#ffffff,stroke-width:1px
    classDef response fill:#4b2828,stroke:#e47d7d,color:#ffffff,stroke-width:1px

    class IAM,EC2,S3,VPC,CT,VFL aws
    class CW1,CW2 logging
    class SP,SPL,ALERT,TRIAGE siem
    class VT,AB,JIRA investigation
    class NACL,FIX,EB,SNS,EMAIL response
```

### Log Collection Flow

| Pipeline | Data Flow | Purpose |
|---|---|---|
| AWS Activity | CloudTrail → CloudWatch → Splunk | Monitor IAM, authentication, API and configuration events. |
| Network Activity | VPC Flow Logs → CloudWatch → Splunk | Analyze network connections, ports and ACCEPT/REJECT traffic. |
| Tampering Notification | CloudTrail Events → EventBridge → SNS → Email | Provide a separate notification path for selected CloudTrail management events. |

---

## 3. Tools & Technologies

The tools are grouped by their actual role in the project to keep the technology stack easy to understand.

### AWS Infrastructure & Security

| Technology | Role in This Project |
|---|---|
| **AWS IAM** | Test users, access keys, policy changes and identity investigations. |
| **Amazon EC2** | Hosted the Splunk Enterprise SIEM. |
| **Amazon VPC** | Network environment for traffic monitoring and investigation. |
| **Amazon S3** | S3 Block Public Access configuration monitoring. |
| **Security Groups** | Investigated permissive inbound rules, including open SSH access. |
| **AWS Network ACLs** | Blocked the suspicious IP identified during port scanning investigation. |

### Log Collection & Monitoring

| Technology | Role in This Project |
|---|---|
| **AWS CloudTrail** | Captured real AWS API, IAM, authentication and configuration events. |
| **VPC Flow Logs** | Captured source IPs, destination IPs, ports and network traffic status. |
| **Amazon CloudWatch Logs** | Centralized CloudTrail and VPC Flow Logs for Splunk ingestion. |

### SIEM & Detection Engineering

| Technology | Role in This Project |
|---|---|
| **Splunk Enterprise** | Central SIEM for AWS log ingestion, detection, investigation and alerts. |
| **Splunk SPL** | Detection searches, event filtering, correlation and scheduled alerts. |
| **AWS CLI** | Generated AWS API activity and verified IAM identities and configurations. |

### Threat Intelligence & Incident Management

| Technology | Role in This Project |
|---|---|
| **VirusTotal** | Investigated suspicious IP reputation and security engine results. |
| **AbuseIPDB** | Checked IP abuse confidence scores and reported abuse history. |
| **Jira** | Documented security findings, evidence and incident investigation work. |

### Security Automation & Notifications

| Technology | Role in This Project |
|---|---|
| **Amazon EventBridge** | Matches selected CloudTrail management events for the tampering notification workflow. |
| **Amazon SNS** | Provides the email notification mechanism for the tampering alert path. |

### Why This Technology Stack?

Each technology has a specific responsibility:

- **AWS services** generate the activity and security events.
- **CloudWatch** collects the AWS logs.
- **Splunk** searches those logs and generates detections.
- **VirusTotal and AbuseIPDB** support suspicious IP investigations.
- **Jira** maintains incident records and investigation evidence.
- **Network ACLs** provide network-level containment.
- **EventBridge and SNS** provide an additional CloudTrail tampering notification path.

This creates a complete monitoring and investigation workflow rather than using separate tools without integration.
