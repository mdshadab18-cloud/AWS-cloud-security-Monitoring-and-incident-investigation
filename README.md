# PROJECT 3 — AWS Cloud Security Monitoring & Incident Investigation

## 1. Project Overview

This project is a hands-on AWS Cloud Security Monitoring and Incident Investigation lab focused on practical SOC Analyst L1 skills.

The project uses AWS security services and Splunk Enterprise to monitor AWS activity, detect suspicious behavior, investigate security alerts, and document incidents.

It demonstrates how a SOC analyst can collect cloud logs, write detection searches using SPL, configure scheduled alerts, investigate suspicious activity, and document findings using Jira.

The project is being developed using controlled security testing in an AWS environment.

## 2. Project Objectives

- Monitor AWS account activity using CloudTrail.
- Collect and analyze AWS logs using CloudWatch and Splunk.
- Detect suspicious IAM and access-key activity.
- Investigate suspicious network traffic.
- Identify insecure AWS security configurations.
- Create SPL detection searches and scheduled alerts.
- Perform basic security alert triage.
- Document investigations and remediation using Jira.

## 3. Tools and Technologies

| Tool | Purpose |
|---|---|
| AWS CloudTrail | Records AWS account activity and API events |
| Amazon CloudWatch Logs | Stores and manages CloudTrail logs |
| AWS IAM | Manages users, permissions, and access keys |
| AWS VPC Flow Logs | Records network traffic metadata |
| Splunk Enterprise | Log analysis, detection searches, dashboards, and alerts |
| Jira | Security incident documentation and tracking |
| AbuseIPDB | IP reputation investigation |
| VirusTotal | IP and domain threat intelligence checks |

## 4. Project Architecture

AWS Account Activity  
↓  
AWS CloudTrail  
↓  
Amazon CloudWatch Logs  
↓  
Splunk AWS Data Collection  
↓  
Splunk Search Processing and Detection Rules  
↓  
Scheduled Security Alerts  
↓  
Security Investigation and Triage  
↓  
Jira Incident Documentation

Network monitoring:

AWS VPC Flow Logs  
↓  
CloudWatch Logs  
↓  
Splunk  
↓  
Network Traffic Investigation and Detection

## 5. Priority Security Detection Scenarios

The following six detection areas are prioritized for SOC Analyst L1 and Cloud Security learning.

### 1. Suspicious IAM Permission Changes

**Status: Implemented**

- Monitored IAM policy attachment activity.
- Detected attachment of the AWS AdministratorAccess policy.
- Investigated the actor, affected IAM user, MFA status, and event details.
- Verified removal of temporary administrator permissions.
- Documented the investigation in Jira.

### 2. Suspicious AWS Access Key Usage

**Status: Implemented and validated**

- Created a temporary IAM test access key.
- Generated real CloudTrail events from two different public IP addresses.
- Used Splunk SPL to identify the same access key being used from multiple IP addresses.
- Configured and validated a scheduled Splunk alert.
- Investigated the associated API activities.
- Deactivated and deleted the temporary access key after testing.

### 3. AWS Console Login Failures and Brute-Force Detection

**Status: mplemented and validated**

- Monitor failed AWS ConsoleLogin events.
- Identify repeated failed authentication attempts.
- Investigate source IP addresses and targeted accounts.
- Identify suspicious login patterns.
- Extend detection to identify successful logins following repeated failures.
- Configure scheduled Splunk alerts.
- Document investigation findings in Jira.

### 4. CloudTrail Logging Stopped Detection

**Status: mplemented and validated**

- Monitor CloudTrail StopLogging and relevant trail modification events.
- Identify the IAM identity responsible for the activity.
- Investigate when and why logging was stopped.
- Detect potentially suspicious changes to AWS audit logging.
- Configure a high-priority Splunk alert.
- Document and escalate the incident.

### 5. Port Scanning and Suspicious Network Traffic Detection

**Status: Implemented and investigated**

- Integrated AWS VPC Flow Logs with CloudWatch and Splunk.
- Collected and investigated real network flow events.
- Analyzed source IP addresses, destination ports, and accepted or rejected traffic.
- Investigated suspicious network activity.
- Used AbuseIPDB and VirusTotal for threat intelligence enrichment.
- Created Splunk detection searches and scheduled alerts.
- Documented investigation and containment actions in Jira.

### 6. AWS Security Configuration Monitoring

**Status: Implemented**

**Open Security Group Detection**
- Created a test security group allowing SSH access from 0.0.0.0/0.
- Monitored the related CloudTrail event.
- Created and validated a Splunk detection.
- Removed the test security group after investigation.

**S3 Public Access Configuration Detection**
- Modified Block Public Access settings on a test S3 bucket.
- Monitored the related CloudTrail API event.
- Created a Splunk detection for disabled public-access protections.
- Restored all four Block Public Access settings.

## 6. Additional Completed Security Monitoring

### AWS Root Login Detection

- Monitored AWS root account console login activity.
- Created an SPL search to identify root login events.
- Configured a scheduled Splunk alert.
- Investigated login details and MFA information.

### Unusual AWS API Activity Monitoring

- Monitored AWS API activity recorded in CloudTrail.
- Investigated API event names, IAM identities, source IP addresses, and event details.
- Used Splunk to search and analyze AWS API activity.
- Practiced identifying unusual or potentially unauthorized API behavior.

### Network Security Investigation

- Investigated suspicious network traffic using AWS VPC Flow Logs.
- Analyzed rejected connections and source IP information.
- Performed external IP reputation checks.
- Documented the investigation in Jira.

## 7. Splunk Security Monitoring

Splunk Enterprise was used for:

- AWS CloudTrail log searches.
- VPC Flow Logs investigation.
- SPL-based detection rules.
- Scheduled security alerts.
- Security event analysis.
- Alert investigation and validation.
- AWS security monitoring dashboard development.

## 8. Incident Investigation and Documentation

Jira was used to document security incidents and investigation findings.

Incident documentation includes:

- Incident summary.
- Detection details.
- Affected AWS resource or IAM identity.
- Source IP addresses and relevant event information.
- Investigation evidence.
- Severity and findings.
- Remediation actions.
- Incident status.

## 9. Skills Demonstrated

- AWS CloudTrail monitoring and investigation.
- Amazon CloudWatch Logs.
- AWS IAM security monitoring.
- AWS VPC Flow Logs.
- Splunk Enterprise.
- SPL search and filtering.
- Scheduled alert configuration.
- Cloud security event investigation.
- Access-key activity analysis.
- IAM permission investigation.
- Network traffic analysis.
- Threat intelligence enrichment.
- Security alert triage.
- Incident documentation using Jira.

## 10. Project Validation

The implemented detection scenarios were tested using controlled activity in an authorized AWS environment.

The suspicious access-key detection was validated using real CloudTrail events generated from two different public IP addresses. The scheduled Splunk alert successfully executed and returned the expected results.

Other implemented scenarios were tested using controlled AWS activity and corresponding Splunk detections.

The two planned scenarios will be marked complete only after implementation and validation.

## 11. Repository Structure

```text
aws-cloud-security-monitoring-incident-investigation/
│
├── README.md
│
├── screenshots/
│   ├── aws-setup/
│   ├── iam-permission-detection/
│   ├── access-key-detection/
│   ├── port-scanning/
│   ├── security-group-detection/
│   ├── s3-public-access/
│   ├── root-login-detection/
│   ├── brute-force-detection/
│   ├── cloudtrail-logging-detection/
│   ├── vpc-flow-logs/
│   └── jira-incidents/
│
├── splunk/
│   └── detection-queries.md
│
└── documentation/
    ├── project-architecture.md
    └── investigation-notes.md
```

## 12. Security Note

All testing was performed using controlled resources and authorized AWS account activity.

Sensitive information must be removed before publishing screenshots or configuration files.

Never publish:
- AWS access keys or secret keys.
- API tokens.
- Passwords.
- Sensitive account information.
- Unredacted configuration files.

## 13. Project Goal

The goal of this project is to develop practical SOC Analyst L1 skills through AWS cloud monitoring, log analysis, threat detection, alert investigation, and incident documentation.

It also provides a foundation for progressing toward Cloud Security roles.
