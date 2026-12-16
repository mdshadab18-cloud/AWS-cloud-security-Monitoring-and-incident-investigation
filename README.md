# AWS Cloud Security Monitoring & Incident Investigation

<p align="center">
  <strong>AWS | Splunk Enterprise | CloudTrail | VPC Flow Logs | CloudWatch | Threat Intelligence</strong>
</p>

## 1. Project Overview

A hands-on AWS Cloud Security Monitoring and Incident Investigation project built to simulate real-world cloud security monitoring using Splunk Enterprise.

The project focuses on collecting AWS security logs, creating detection searches, configuring scheduled alerts, investigating suspicious activities, enriching suspicious IP addresses with threat intelligence, and performing security containment.

**The project includes:**
- AWS CloudTrail monitoring for IAM, authentication, account activity and security configuration changes.
- VPC Flow Logs monitoring for network traffic and port scanning activity.
- Splunk SPL detection searches and scheduled alerts.
- Threat intelligence investigation using VirusTotal and AbuseIPDB.
- AWS Network ACL-based IP blocking.
- Security incident documentation using Jira.
- CloudTrail tampering notification architecture using EventBridge and SNS.

## 2. Architecture

```text
                         AWS ENVIRONMENT
                                |
          +---------------------+---------------------+
          |                     |                     |
         IAM                   EC2                    S3
          |                     |                     |
          +---------------------+---------------------+
                                |
                         AWS CLOUDTRAIL
                                |
                         CLOUDWATCH LOGS
                                |
                                |
                        SPLUNK ENTERPRISE
                        EC2 - AWS Region
                                |
                        Index: aws_security
                                |
                    SPLUNK SPL DETECTION SEARCHES
                                |
                       SCHEDULED ALERTS
                                |
               +----------------+----------------+
               |                |                |
          INVESTIGATION    THREAT INTEL       JIRA
               |           VirusTotal          |
               |           AbuseIPDB           |
               +----------------+----------------+
                                |
                         SECURITY RESPONSE
                                |
                         AWS NETWORK ACL


       NETWORK MONITORING PIPELINE

                  AWS VPC NETWORK
                         |
                    VPC FLOW LOGS
                         |
                   CLOUDWATCH LOGS
                         |
                   SPLUNK ENTERPRISE
                         |
                NETWORK TRAFFIC ANALYSIS
                         |
                PORT SCANNING DETECTION
                         |
                 NACL IP CONTAINMENT


       CLOUDTRAIL TAMPERING NOTIFICATION PATH

                 CLOUDTRAIL EVENTS
                         |
                     EVENTBRIDGE
                         |
                        SNS
                         |
                  EMAIL NOTIFICATION
```

### AWS Environment

| Component | Configuration |
|---|---|
| AWS Region | `us-east-1` |
| VPC | `project-vpc` |
| SIEM | Splunk Enterprise on EC2 |
| Splunk Index | `aws_security` |
| CloudTrail Trail | `SOC-CloudTrail` |
| CloudTrail Log Group | `SOC-CloudTrail-Logs` |
| VPC Flow Logs Group | `SOC-VPC-FlowLogs` |
| CloudTrail IAM Role | `SOC-Splunk-AWS-Role` |
| VPC Flow Logs IAM Role | `SOC-VPC-FlowLogs-Role` |
| SNS Topic | `SOC-CloudTrail-Tampering-Alerts` |

CloudTrail is configured for multi-region activity monitoring, with log file validation enabled.

## 3. Tools & Technologies Used

This project uses different tools for log collection, security detection, investigation, threat intelligence and incident response.

| Tool | Actual Purpose in This Project |
|---|---|
| **AWS IAM** | Created and investigated test IAM users, access keys and policy changes. Used to generate and investigate identity-related security events. |
| **Amazon EC2** | Hosted the Splunk Enterprise SIEM instance used for AWS security monitoring. |
| **Amazon VPC** | Provided the network environment for VPC Flow Logs collection and network security investigations. |
| **AWS CloudTrail** | Captured real AWS management and API events, including IAM policy changes, access key activity, authentication events and security configuration modifications. |
| **Amazon VPC Flow Logs** | Collected network traffic metadata to investigate source IPs, destination ports and ACCEPT/REJECT traffic, including port scanning activity. |
| **Amazon CloudWatch Logs** | Received and centralized CloudTrail and VPC Flow Logs before they were ingested into Splunk. |
| **Amazon S3** | Used to investigate S3 Block Public Access configuration changes and storage security controls. |
| **EC2 Security Groups** | Used to test and investigate permissive inbound network rules, including SSH access from `0.0.0.0/0`. |
| **AWS Network ACLs** | Used to block the suspicious source IP identified during the network scanning investigation. |
| **Amazon EventBridge** | Used in the CloudTrail tampering notification architecture to match important CloudTrail management events. |
| **Amazon SNS** | Used as the notification service for the CloudTrail tampering email alert path. |
| **AWS CLI** | Used to generate real AWS API activity, verify IAM identities and inspect AWS resources and configurations. |
| **Splunk Enterprise** | Main SIEM platform used to ingest AWS logs, write SPL detection searches, investigate activity and configure scheduled alerts. |
| **Splunk SPL** | Used to identify suspicious activity, calculate event counts, correlate source IPs and access keys, and create detection logic. |
| **VirusTotal** | Used to investigate the reputation of the suspicious source IP identified during the port scanning investigation. |
| **AbuseIPDB** | Used to investigate reported abuse history and abuse confidence scores for suspicious source IPs. |
| **Jira** | Used to create and maintain security incident records, document investigation findings and track response work. |

### Why We Chose Splunk

Splunk is the central SIEM in this project. AWS services generate the security events, CloudWatch provides centralized log collection, and Splunk provides the investigation and detection layer.

Using SPL, we created searches for suspicious authentication, IAM changes, access key activity, security configuration changes and network scanning.

Scheduled searches turn these detection queries into alerts, allowing security events to be identified without manually running every search.

### Why We Used Both CloudTrail and VPC Flow Logs

**CloudTrail:** Monitors AWS account and API activity. It helps investigate actions performed by users, roles and other AWS identities.

**VPC Flow Logs:** Monitors network traffic metadata. It helps identify connection attempts, source IPs, destination ports and accepted or rejected traffic.

Using both provides visibility into AWS account activity and network-level activity.

---

# 4. Six Major Security Detections

These six detections form the main portfolio scope of the project.

## 1. AWS Console Brute Force & Root Login Detection

**Detection focus:** Repeated failed console login attempts and AWS root account login activity.

### Implementation

- Created the Splunk detection `AWS_IAM_Console_Brute_Force_Detection`.
- Used AWS CloudTrail console authentication events as the detection source.
- Applied a detection threshold of **5 failed attempts within 5 minutes**.
- Generated and investigated real AWS console failed-login activity.
- Analyzed 10 real failed-login records.
- Checked the investigation results for successful authentication.
- Confirmed that zero successful logins were found in the investigated activity.
- Configured and tested the scheduled Splunk alert.
- Created Jira incident **SOC-128** for the brute-force investigation.

### Root Account Login

- Created the Splunk detection `AWS_Root_Login_Detection`.
- Generated and investigated a root account login event.
- Verified that the detection alert appeared in Splunk.
- Investigated the source IP, login result and MFA-related event details.
- Identified the login as the user's own test activity.

### Key Evidence

| Evidence | Result |
|---|---|
| Failed login records | 10 real AWS events |
| Detection threshold | 5 failures within 5 minutes |
| Successful logins found | 0 |
| Scheduled alert | Triggered |
| Jira incident | SOC-128 |
| Root login detection | Triggered |

### Screenshots

**1. Splunk brute-force detection query**

![Brute-force SPL detection](screenshots/01-console-brute-force-spl.png)

**2. Real CloudTrail failed-login events**

![CloudTrail failed-login events](screenshots/01-console-brute-force-cloudtrail.png)

**3. Splunk scheduled alert result**

![Brute-force scheduled alert](screenshots/01-console-brute-force-alert.png)

**4. Root login detection result**

![Root login detection](screenshots/01-root-login-alert.png)

**5. Jira investigation**

![Brute-force Jira incident](screenshots/01-brute-force-jira.png)

---

## 2. Suspicious IAM Changes & Administrator Policy Attachment Detection

**Detection focus:** Unauthorized or unexpected IAM permission changes, especially administrator-level policy attachment.

### Implementation

- Generated an IAM administrator policy attachment event using the test IAM user `soc-test-user`.
- Attached the AWS managed policy `AdministratorAccess`.
- Captured the corresponding CloudTrail `AttachUserPolicy` event.
- Detected the administrator policy attachment using Splunk.
- Created the detection `AWS_Admin_Policy_Attachment`.
- Investigated the identity responsible for the change.
- Confirmed that the action was performed by Root with MFA authentication.
- Analyzed the corresponding `DetachUserPolicy` event after removing the administrator policy.
- Confirmed that the temporary administrator policy was attached for approximately **14 seconds**.
- Verified that the remaining policy was `AmazonS3ReadOnlyAccess`.
- Created Jira incident **SOC-118** and documented the investigation.

### Key Evidence

| Evidence | Result |
|---|---|
| Test IAM user | `soc-test-user` |
| Administrator policy | `AdministratorAccess` |
| Attachment event | `AttachUserPolicy` |
| Removal event | `DetachUserPolicy` |
| Actor | Root |
| MFA | Authenticated |
| Temporary elevated access | Approximately 14 seconds |
| Jira incident | SOC-118 |

### Screenshots

**1. IAM policy attachment in AWS**

![Administrator policy attachment](screenshots/02-iam-admin-policy-attachment.png)

**2. CloudTrail AttachUserPolicy and DetachUserPolicy**

![IAM policy CloudTrail events](screenshots/02-iam-cloudtrail-events.png)

**3. Splunk detection query and results**

![IAM administrator policy detection](screenshots/02-iam-admin-spl.png)

**4. Jira incident documentation**

![IAM policy Jira incident](screenshots/02-iam-jira.png)

---

## 3. Suspicious Access Key Usage & Unauthorized API Calls Detection

**Detection focus:** Detecting the same AWS access key being used from multiple public IP addresses and investigating unexpected API activity.

### Implementation

- Created the temporary IAM test user `soc-test-user`.
- Assigned `AmazonS3ReadOnlyAccess` to the test user.
- Created a temporary access key.
- Configured an AWS CLI profile for the test identity.
- Verified the AWS identity using `aws sts get-caller-identity`.
- Generated real AWS API activity using the same access key from two different public IP addresses.
- Used a Wi-Fi connection and a mobile hotspot to generate activity from separate public IPs.
- Verified the generated events in AWS CloudTrail.
- Created the Splunk detection `AWS_Suspicious_Access_Key_Detection`.
- Used SPL to identify the access key associated with multiple unique IP addresses.
- Detected `unique_ips=2`.
- Configured and tested the scheduled Splunk alert.
- Investigated the reported IAM user, source IPs and API activities.
- Deactivated and deleted the temporary access key after testing.

### Key Evidence

| Evidence | Result |
|---|---|
| IAM test user | `soc-test-user` |
| Access key permissions | `AmazonS3ReadOnlyAccess` |
| Activity source | Two different public IPs |
| Detection result | `unique_ips=2` |
| Detection name | `AWS_Suspicious_Access_Key_Detection` |
| Scheduled alert | Triggered |
| Test access key | Deactivated and deleted |

### Screenshots

**1. IAM test user and access key**

![IAM test user and access key](screenshots/03-iam-test-user-access-key.png)

**2. AWS CLI identity verification**

![AWS STS identity verification](screenshots/03-aws-cli-identity.png)

**3. CloudTrail API events from both IPs**

![Access key CloudTrail events](screenshots/03-access-key-cloudtrail.png)

**4. Splunk multiple-IP detection result**

![Multiple IP access key detection](screenshots/03-access-key-spl.png)

**5. Scheduled Splunk alert result**

![Access key scheduled alert](screenshots/03-access-key-alert.png)

**6. Access key deactivation and deletion**

![Access key cleanup](screenshots/03-access-key-cleanup.png)

---

## 4. Open Security Group & Public S3 Access Detection

**Detection focus:** Identifying permissive network security rules and modifications to S3 public access protection.

### Part A: Open SSH Security Group

- Created the test security group `SOC-Test-SG` inside `project-vpc`.
- Configured an inbound SSH rule allowing TCP port `22` from `0.0.0.0/0`.
- Kept the test security group unattached to an EC2 instance.
- Created the Splunk detection `AWS_Open_SSH_Security_Group`.
- Detected the open SSH configuration through AWS CloudTrail activity.
- Verified that the Splunk alert triggered with High severity.
- Deleted the test security group.
- Verified the `DeleteSecurityGroup` event through CloudTrail.

### Part B: S3 Block Public Access Configuration

- Used the test bucket `soc-public-bucket-test`.
- Generated a `PutBucketPublicAccessBlock` CloudTrail event.
- Modified the four S3 Block Public Access protection settings to `false` during the test:
  - `BlockPublicAcls`
  - `IgnorePublicAcls`
  - `BlockPublicPolicy`
  - `RestrictPublicBuckets`
- Created the Splunk detection `AWS_S3_Public_Access_Detection`.
- Detected the configuration modification.
- Verified that the Splunk alert triggered with High severity.
- Restored the S3 public access protection settings.

### Important Investigation Note

Disabling the four Block Public Access settings is a risky configuration change. It does not, by itself, prove that the bucket or its objects became publicly accessible. This project detected the protection-setting modification and restored the settings.

### Screenshots

**1. Open SSH inbound rule**

![Open SSH security group rule](screenshots/04-open-ssh-security-group.png)

**2. Splunk open SSH detection**

![Open SSH Splunk detection](screenshots/04-open-ssh-spl.png)

**3. CloudTrail security group deletion event**

![Security group deletion event](screenshots/04-security-group-deletion.png)

**4. S3 Block Public Access configuration**

![S3 Block Public Access configuration](screenshots/04-s3-public-access-settings.png)

**5. CloudTrail PutBucketPublicAccessBlock event**

![S3 public access CloudTrail event](screenshots/04-s3-cloudtrail-event.png)

**6. Splunk S3 detection alert**

![S3 public access Splunk alert](screenshots/04-s3-splunk-alert.png)

**7. Restored S3 protection settings**

![Restored S3 public access settings](screenshots/04-s3-restored-settings.png)

---

## 5. CloudTrail Logging Tampering Detection

**Detection focus:** Identifying changes that could stop or modify AWS CloudTrail logging and affect security visibility.

### Implementation

- Configured the CloudTrail trail `SOC-CloudTrail`.
- Enabled multi-region trail logging.
- Connected CloudTrail to the CloudWatch log group `SOC-CloudTrail-Logs`.
- Enabled log file validation.
- Created Splunk searches to investigate CloudTrail configuration events.
- Covered the following important event names:
  - `StopLogging`
  - `DeleteTrail`
  - `UpdateTrail`
- Investigated CloudTrail logging activity in Splunk.
- Created the SNS topic `SOC-CloudTrail-Tampering-Alerts`.
- Established the independent notification workflow architecture using EventBridge and SNS.

### Independent Notification Architecture

A key concern with CloudTrail tampering is that an attacker who stops the same trail used for normal log collection could reduce the events available to the SIEM.

The project therefore includes an additional notification path:

```text
CloudTrail Management Events
            |
        EventBridge
            |
            SNS Topic
            |
      Email Notification
```

This provides a separate notification mechanism for selected CloudTrail management events instead of relying only on the normal CloudTrail-to-Splunk log pipeline.

### Screenshots

**1. CloudTrail trail configuration**

![SOC CloudTrail configuration](screenshots/05-cloudtrail-trail-configuration.png)

**2. CloudTrail CloudWatch integration**

![CloudTrail CloudWatch integration](screenshots/05-cloudtrail-cloudwatch-integration.png)

**3. Splunk logging tampering search**

![CloudTrail tampering SPL search](screenshots/05-cloudtrail-tampering-spl.png)

**4. SNS topic configuration**

![CloudTrail tampering SNS topic](screenshots/05-cloudtrail-sns-topic.png)

**5. EventBridge notification architecture**

![CloudTrail EventBridge rule](screenshots/05-cloudtrail-eventbridge.png)

---

## 6. Port Scanning Detection Using VPC Flow Logs

**Detection focus:** Identifying repeated connection attempts across multiple destination ports using AWS VPC Flow Logs.

### Implementation

- Created and configured VPC Flow Logs for `project-vpc`.
- Sent the VPC Flow Logs to the CloudWatch log group `SOC-VPC-FlowLogs`.
- Configured the required IAM role `SOC-VPC-FlowLogs-Role`.
- Ingested the network logs into Splunk.
- Used the `aws_security` index for network traffic analysis.
- Analyzed source IPs, destination IPs, destination ports and ACCEPT/REJECT records.
- Created the Splunk detection `AWS_Port_Scanning_Detection`.
- Identified repeated rejected connections across multiple destination ports.
- Generated scheduled detection alerts.
- Investigated the suspicious IP with VirusTotal and AbuseIPDB.
- Created a Jira investigation and applied network containment using an AWS Network ACL.

### Network Investigation Results

| Investigation Detail | Result |
|---|---|
| VPC | `project-vpc` |
| Splunk index | `aws_security` |
| Events analyzed | 4,519 |
| ACCEPT records | 700 |
| REJECT records | 3,818 |
| Suspicious source IP | `79.124.40.142` |
| Target EC2 private IP | `10.0.13.135` |
| Rejected flow records | 38 |
| Unique destination ports | 38 |
| Detection | `AWS_Port_Scanning_Detection` |
| Alert executions observed | 6 |
| Jira incident | SOC-117 |

### Threat Intelligence Investigation

The suspicious source IP `79.124.40.142` was investigated using two threat intelligence services.

| Service | Investigation Result |
|---|---|
| AbuseIPDB | Abuse confidence score: 100/100 |
| AbuseIPDB | 5,455 reports in the preceding 90 days |
| VirusTotal | 12 malicious detections |
| VirusTotal | 3 suspicious detections |

### Network Containment

After investigating the suspicious source IP:

- Created an inbound deny rule in the AWS Network ACL.
- Used rule number `90`.
- Set the action to `Deny`.
- Blocked `79.124.40.142/32`.
- Verified the `CreateNetworkAclEntry` event using CloudTrail.
- Confirmed that the NACL rule was associated with the relevant four subnets.
- Retained the existing allow rule and default deny rule.
- Checked subsequent Splunk network traffic for further matching activity.

The post-containment investigation showed zero further matching traffic during the subsequent search window.

### Jira Documentation

The investigation was recorded in Jira as **SOC-117**, including the suspicious IP, network findings, threat intelligence results and containment activity.

### Screenshots

**1. VPC Flow Logs configuration**

![VPC Flow Logs configuration](screenshots/06-vpc-flow-logs-configuration.png)

**2. CloudWatch VPC Flow Logs**

![CloudWatch VPC Flow Logs](screenshots/06-cloudwatch-vpc-flow-logs.png)

**3. Splunk network traffic analysis**

![Splunk VPC Flow Logs analysis](screenshots/06-splunk-flow-log-analysis.png)

**4. Splunk port scanning detection**

![Port scanning detection SPL](screenshots/06-port-scanning-spl.png)

**5. Suspicious IP detection results**

![Port scanning detection results](screenshots/06-port-scanning-results.png)

**6. AbuseIPDB investigation**

![AbuseIPDB IP reputation](screenshots/06-abuseipdb-investigation.png)

**7. VirusTotal investigation**

![VirusTotal IP reputation](screenshots/06-virustotal-investigation.png)

**8. AWS Network ACL deny rule**

![NACL deny rule](screenshots/06-nacl-containment.png)

**9. CloudTrail NACL change verification**

![CloudTrail NACL event](screenshots/06-nacl-cloudtrail-verification.png)

**10. Jira incident SOC-117**

![SOC-117 Jira incident](screenshots/06-jira-soc-117.png)

---

# 5. Additional Detections & Investigations

The following work provides additional security monitoring and investigation coverage beyond the six major detections.

| # | Detection / Investigation | Actual Work Performed |
|---|---|---|
| 1 | AWS IAM User Creation Detection | Investigated the `CreateUser` CloudTrail event for `soc-test-user` and identified the Root identity responsible for creating the user. |
| 2 | IAM Permission Change Investigation | Investigated `AttachUserPolicy` and `DetachUserPolicy` events, including `AmazonS3ReadOnlyAccess`. |
| 3 | IAM AccessDenied Detection | Investigated an AccessDenied event for an unauthorized `iam:ListUsers` API request. |
| 4 | AWS TCP Port Scanning Investigation | Analyzed rejected network connections across destination ports using VPC Flow Logs. |
| 5 | Suspicious Source IP Threat Intelligence Investigation | Enriched the suspicious source IP using VirusTotal and AbuseIPDB. |
| 6 | AWS Network Traffic ACCEPT/REJECT Analysis | Analyzed accepted and rejected network records to understand traffic patterns. |
| 7 | AWS NACL IP Blocking and Containment | Added a deny rule for the suspicious source IP and verified the configuration through CloudTrail. |
| 8 | Splunk Forwarder Security Group Configuration Investigation | Investigated the security group configuration used for Splunk log forwarding. |
| 9 | AWS IAM Console Brute-Force Investigation | Analyzed real failed console login activity, detection results and successful login findings. |

### Additional Evidence

**IAM user creation and CloudTrail event**

![IAM user creation evidence](screenshots/additional-iam-user-creation.png)

**IAM AccessDenied investigation**

![IAM AccessDenied event](screenshots/additional-iam-access-denied.png)

**IAM permission change investigation**

![IAM permission change evidence](screenshots/additional-iam-permission-change.png)

**ACCEPT and REJECT traffic analysis**

![Network ACCEPT REJECT analysis](screenshots/additional-network-accept-reject.png)

**Splunk forwarder security group**

![Splunk forwarder security group](screenshots/additional-splunk-forwarder-security-group.png)

---

# 6. Splunk Detection Inventory

| Detection Name | Description |
|---|---|
| `AWS_Root_Login_Detection` | Detects AWS root account login activity. |
| `AWS_IAM_Console_Brute_Force_Detection` | Detects repeated AWS console failed-login activity. |
| `AWS_Admin_Policy_Attachment` | Detects IAM administrator policy attachment. |
| `AWS_Suspicious_Access_Key_Detection` | Identifies access key activity from multiple IP addresses. |
| `AWS_Open_SSH_Security_Group` | Detects an open SSH security group configuration. |
| `AWS_S3_Public_Access_Detection` | Detects modifications to S3 Block Public Access settings. |
| `AWS_Port_Scanning_Detection` | Identifies suspicious network scanning patterns from VPC Flow Logs. |

---

# 7. Incident Investigation & Documentation

Jira was used to maintain security incident records and document investigation findings.

| Incident ID | Investigation |
|---|---|
| SOC-117 | AWS port scanning and suspicious source IP investigation |
| SOC-118 | IAM administrator policy attachment investigation |
| SOC-128 | AWS IAM console brute-force investigation |

Incident documentation included relevant security events, investigation results, affected resources, supporting evidence and response activities.

---

# 8. Skills Demonstrated

**AWS Security:** IAM, CloudTrail, EC2 Security Groups, S3 security configurations, VPC Flow Logs and Network ACLs.

**SIEM & Detection Engineering:** Splunk Enterprise, SPL, log ingestion, detection searches, scheduled alerts and security monitoring.

**Threat Intelligence:** VirusTotal and AbuseIPDB IP reputation investigation.

**Incident Response:** Authentication investigation, access key investigation, privilege change analysis, network traffic investigation and IP containment.

**Incident Management:** Jira incident creation, evidence collection and investigation documentation.

---

# 9. Repository Structure

Organize the repository so recruiters can quickly find the implementation and its proof.

```text
AWS-Cloud-Security-Monitoring/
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

# 10. Project Outcome

Successfully built a practical AWS security monitoring environment using CloudTrail, VPC Flow Logs, CloudWatch and Splunk Enterprise.

The project demonstrates hands-on experience in:

- Monitoring AWS account activity and network traffic.
- Building Splunk detection searches and scheduled alerts.
- Investigating authentication and IAM permission changes.
- Identifying suspicious access key usage across multiple IP addresses.
- Detecting risky security group and S3 access configuration changes.
- Investigating CloudTrail logging configuration changes.
- Detecting network scanning activity using VPC Flow Logs.
- Enriching suspicious IP addresses with threat intelligence.
- Performing network containment through AWS Network ACLs.
- Documenting security investigations using Jira.

**This project demonstrates practical SOC Analyst L1 skills in AWS cloud security monitoring, alert investigation, evidence collection, threat intelligence and incident response.**
