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
- Modified the four S
