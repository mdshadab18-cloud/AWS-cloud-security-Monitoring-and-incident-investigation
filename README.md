# AWS Cloud Security Monitoring & Incident Investigation

## 1. Project Overview

This project focuses on building a practical **AWS Cloud Security Monitoring and Incident Investigation environment** using AWS services and Splunk Enterprise.

The objective is to monitor AWS account activity, detect suspicious IAM changes, investigate unusual login behaviour, identify potentially exposed resources, analyze network traffic, and respond to security incidents.

The project follows a practical **SOC Analyst L1 workflow**:

**Monitor → Detect → Investigate → Enrich → Document → Respond**

It covers both AWS control-plane activity through CloudTrail and network-level activity through VPC Flow Logs.

## 2. Project Architecture

```text
                       AWS ENVIRONMENT
                              |
          +-------------------+-------------------+
          |                   |                   |
         IAM                  S3                 EC2
          |                   |                   |
          +-------------------+-------------------+
                              |
                         AWS CloudTrail
                              |
                       CloudWatch Logs
                              |
                              |
VPC Network              Splunk Enterprise
     |                    (EC2 Instance)
VPC Flow Logs                  |
     |                         |
CloudWatch Logs          Splunk Index
     |                    aws_security
     +-------------------------+
                              |
                    Detection Searches (SPL)
                              |
                     Scheduled Alerts
                              |
              +---------------+---------------+
              |               |               |
          Investigation  Threat Intelligence  Jira
              |           VirusTotal /        |
              |           AbuseIPDB           |
              +---------------+---------------+
                              |
                       Security Response
                              |
                       AWS Network ACLs


       INDEPENDENT CLOUDTRAIL TAMPERING ALERT PATH

                  CloudTrail Management Events
                              |
                         EventBridge
                              |
                             SNS
                              |
                       Email Notification
```

### Log Collection Pipeline

**CloudTrail pipeline**

AWS account activity → CloudTrail → CloudWatch Logs → Splunk → Security detection searches and alerts.

**Network monitoring pipeline**

VPC network traffic → VPC Flow Logs → CloudWatch Logs → Splunk → Network traffic analysis and port scanning detection.

**CloudTrail tampering notification pipeline**

CloudTrail management events → EventBridge → SNS → Email notification.

## 3. AWS Lab Environment

| Component | Configuration |
|---|---|
| AWS Region | `us-east-1` |
| VPC | `project-vpc` |
| SIEM Platform | Splunk Enterprise on AWS EC2 |
| Splunk Index | `aws_security` |
| CloudTrail Trail | `SOC-CloudTrail` |
| CloudTrail Log Group | `SOC-CloudTrail-Logs` |
| VPC Flow Logs Group | `SOC-VPC-FlowLogs` |
| SNS Topic | `SOC-CloudTrail-Tampering-Alerts` |
| Splunk IAM Role | `SOC-Splunk-AWS-Role` |
| VPC Flow Logs IAM Role | `SOC-VPC-FlowLogs-Role` |

CloudTrail is configured for multi-region activity monitoring with log file validation enabled.

## 4. Tools & Technologies — Why We Used Them

This section explains the purpose of each tool and why it is important in an AWS security monitoring environment.

### AWS Services

| Tool / Service | Why We Used It |
|---|---|
| **AWS IAM** | To manage identities, users, access keys, permissions and policies. It provides the activity needed to investigate suspicious authentication and privilege changes. |
| **Amazon EC2** | To host the Splunk Enterprise SIEM instance and provide compute resources for the monitoring environment. |
| **Amazon VPC** | To create the isolated AWS network environment in which network traffic and security configurations can be monitored. |
| **Amazon S3** | To investigate storage security settings and detect modifications to S3 Block Public Access protections. |
| **Security Groups** | To control instance-level network access and identify risky inbound configurations, such as SSH access from `0.0.0.0/0`. |
| **AWS CloudTrail** | To record AWS account activity and API events. It helps investigate who performed an action, what action was performed, when it occurred and which resource was affected. |
| **Amazon VPC Flow Logs** | To collect network traffic metadata, including source IP, destination IP, ports, protocol and ACCEPT/REJECT traffic status. This is essential for network investigations and port scanning detection. |
| **Amazon CloudWatch Logs** | To collect and centralize CloudTrail and VPC Flow Logs so they can be forwarded to and analyzed in Splunk. |
| **AWS Network ACLs (NACLs)** | To control traffic at the subnet level. We used a NACL deny rule to block a suspicious source IP during the port scanning investigation. |
| **Amazon EventBridge** | To detect selected CloudTrail management events and trigger an independent notification workflow when important logging configuration changes occur. |
| **Amazon SNS** | To deliver EventBridge security notifications through email, providing an additional notification path for important CloudTrail events. |
| **AWS CLI** | To interact with AWS programmatically, generate and verify test activity, check AWS identities and validate configurations during investigations. |

### Security Monitoring & Investigation Tools

| Tool | Why We Used It |
|---|---|
| **Splunk Enterprise** | Our main SIEM platform. It collects and analyzes AWS security logs, identifies suspicious activity, supports investigations and generates security alerts. |
| **Splunk Search Processing Language (SPL)** | To write detection queries, filter CloudTrail and VPC Flow Logs, count events, identify patterns and build scheduled detection alerts. |
| **VirusTotal** | To investigate suspicious IP addresses using threat intelligence from multiple security engines and sources. |
| **AbuseIPDB** | To check the reputation of suspicious IP addresses and understand their reported abuse history. |
| **Jira** | To document security incidents, record investigation findings, maintain evidence and track incident response activities. |

### Why These Tools Work Together

- **CloudTrail** tells us what happened inside the AWS account.
- **VPC Flow Logs** tell us what network traffic was observed.
- **CloudWatch Logs** collects the logs for centralized monitoring.
- **Splunk** analyzes the logs and identifies suspicious activity.
- **VirusTotal and AbuseIPDB** help investigate suspicious IP addresses.
- **Jira** keeps the investigation and incident documentation organized.
- **NACLs** provide a way to block suspicious network traffic.
- **EventBridge and SNS** provide an additional notification path for critical CloudTrail events.

Together, these tools create a practical cloud security monitoring and incident investigation workflow.

---

## 5. Six Major Security Detections

These are the six primary detections selected for this project.

### 1. Console Brute Force and Root Login Detection

**Objective:** Identify suspicious AWS console authentication activity and root account access.

**What the L1 Analyst investigates:**
- Check the source IP address and approximate location.
- Identify whether the login was successful or failed.
- Review MFA authentication details.
- Investigate repeated failed console login attempts.
- Identify root account login activity.
- Check whether the activity was expected or suspicious.

**Tools Used:** AWS CloudTrail, Splunk Enterprise, SPL.

**Project Implementation:** Analyzed real AWS console failed-login events and investigated root login activity through CloudTrail and Splunk. The brute-force investigation included 10 real failed-login records and checks for successful logins.

### 2. Suspicious IAM Changes

**Objective:** Identify unauthorized or suspicious IAM user and permission changes.

**What the L1 Analyst investigates:**
- Identify who performed the IAM change.
- Check which IAM user or resource was affected.
- Investigate administrator policy attachment.
- Review attached and detached IAM policies.
- Identify whether the permission change was approved.
- Document potentially unauthorized privilege changes.

**Tools Used:** AWS IAM, AWS CloudTrail, Splunk Enterprise, SPL, Jira.

**Project Implementation:** Generated and investigated IAM administrator policy attachment and removal events involving `AdministratorAccess`. Analyzed the related CloudTrail events and verified that the temporary administrator policy was removed.

### 3. Suspicious Access Key Usage and Unauthorized API Calls

**Objective:** Detect suspicious AWS access key usage and investigate potentially unauthorized API activity.

**What the L1 Analyst investigates:**
- Identify the IAM user associated with the access key.
- Check the source IP addresses using the same access key.
- Review the API activities performed.
- Investigate unexpected or denied API calls.
- Determine whether the access pattern is expected.
- Escalate suspected credential misuse for appropriate containment.

**Tools Used:** AWS IAM, AWS CloudTrail, Splunk Enterprise, SPL, AWS CLI, Jira.

**Project Implementation:** Created a temporary IAM test user and access key, generated real AWS API activity from two different public IP addresses, and detected the same access key being used from multiple IPs. A scheduled Splunk alert identified the matching activity. The temporary access key was deactivated and deleted after testing.

### 4. Open Security Group and Public S3 Bucket Detection

**Objective:** Identify potentially exposed AWS network and storage configurations.

**What the L1 Analyst investigates:**
- Identify security group rules allowing SSH access from `0.0.0.0/0`.
- Check the affected security group and exposed service.
- Investigate changes to S3 Block Public Access settings.
- Identify who modified the security configuration.
- Check whether the bucket or its contents are actually publicly accessible.
- Document the findings and restore secure configurations where required.

**Tools Used:** Amazon EC2 Security Groups, Amazon S3, AWS CloudTrail, Splunk Enterprise, SPL.

**Project Implementation:** Detected an overly permissive SSH security group rule and changes to S3 Block Public Access settings. Investigated the related CloudTrail events and restored the relevant security configurations.

### 5. CloudTrail Logging Tampering Detection

**Objective:** Detect suspicious activity that could interrupt AWS audit logging and reduce security visibility.

**What the L1 Analyst investigates:**
- Identify attempts to stop CloudTrail logging.
- Detect `StopLogging`, `DeleteTrail` and `UpdateTrail` events.
- Check who performed the action.
- Identify the affected CloudTrail trail.
- Treat suspicious logging changes as high-priority security events.
- Escalate the incident for immediate investigation.

**Tools Used:** AWS CloudTrail, Amazon EventBridge, Amazon SNS, Amazon CloudWatch Logs, Splunk Enterprise.

**Project Implementation:** Built the CloudTrail monitoring and notification workflow using EventBridge and SNS. The notification path provides an additional email alert mechanism for selected CloudTrail management events.

### 6. Port Scanning Detection Using VPC Flow Logs

**Objective:** Identify suspicious network scanning activity targeting AWS resources.

**What the L1 Analyst investigates:**
- Identify suspicious source IP addresses.
- Review targeted destination IP addresses and ports.
- Analyze accepted and rejected network connections.
- Identify repeated connection attempts across multiple ports.
- Investigate suspicious IP reputation.
- Determine whether traffic reached the target or was rejected.
- Escalate and apply appropriate network containment.

**Tools Used:** Amazon VPC, VPC Flow Logs, Amazon CloudWatch Logs, Splunk Enterprise, SPL, VirusTotal, AbuseIPDB, AWS Network ACLs, Jira.

**Project Implementation:** Collected VPC Flow Logs through CloudWatch and analyzed them in Splunk. Identified suspicious scanning activity, investigated source IP reputation through VirusTotal and AbuseIPDB, and used an AWS Network ACL deny rule to block the suspicious IP.

---

## 6. Additional Security Detections & Investigations

The following completed investigations provide additional coverage beyond the six major detections.

1. **AWS IAM User Creation Detection** — Investigated IAM user creation events and identified the account responsible for creating the user.

2. **Unauthorized IAM Permission Change Detection** — Investigated IAM policy attachment and removal events involving AWS permissions.

3. **IAM AccessDenied Detection** — Investigated denied IAM API requests, including an unauthorized `ListUsers` request.

4. **AWS TCP Port Scanning Investigation** — Analyzed repeated rejected network connection attempts across destination ports.

5. **Suspicious Source IP Threat Intelligence Investigation** — Investigated suspicious IP addresses using AbuseIPDB and VirusTotal.

6. **AWS Network Traffic ACCEPT/REJECT Analysis** — Analyzed VPC Flow Logs to understand accepted and rejected network traffic.

7. **AWS NACL IP Blocking and Containment** — Created a NACL deny rule for a suspicious source IP and verified the configuration through CloudTrail.

8. **Splunk Forwarder Security Group Configuration Investigation** — Investigated the security group configuration used for Splunk log forwarding.

9. **AWS IAM Console Brute-Force Investigation** — Investigated repeated AWS console authentication failures, analyzed login activity and checked for successful logins.

---

## 7. Practical Investigation Highlights

### Network Port Scanning Investigation

- Analyzed 4,519 VPC Flow Log events.
- Reviewed accepted and rejected traffic.
- Identified suspicious source IP `79.124.40.142`.
- Identified 38 rejected flow records across 38 unique destination ports.
- Checked the source IP using AbuseIPDB and VirusTotal.
- AbuseIPDB reported an abuse confidence score of 100/100.
- VirusTotal reported 12 malicious and 3 suspicious detections.
- Applied an AWS Network ACL deny rule for `79.124.40.142/32`.
- Verified the NACL configuration through CloudTrail.
- Reviewed subsequent network traffic after containment.

### Suspicious Access Key Investigation

- Created a temporary IAM test user and access key.
- Generated real AWS API activity from two different public IP addresses.
- Analyzed the corresponding CloudTrail records in Splunk.
- Detected the same access key being used from multiple IP addresses.
- Created and tested a scheduled Splunk detection alert.
- Deactivated and deleted the temporary access key after testing.

### IAM Privilege Change Investigation

- Generated administrator policy attachment and removal events.
- Detected `AdministratorAccess` attachment.
- Investigated the IAM user and the associated CloudTrail events.
- Confirmed removal of the temporary administrator policy.

### AWS Console Brute-Force Investigation

- Analyzed real AWS console failed-login records.
- Used Splunk to identify repeated failed attempts.
- Investigated source IP addresses and authentication results.
- Checked for successful logins within the investigated activity.

---

## 8. SOC Analyst L1 Investigation Workflow

The project demonstrates the following practical investigation process:

| Step | Activity | Purpose |
|---|---|---|
| 1. Detection | Monitor Splunk alerts and scheduled searches. | Identify suspicious AWS activity. |
| 2. Initial Triage | Review alert severity, time, source IP and affected resource. | Understand the alert and its potential impact. |
| 3. Investigation | Analyze CloudTrail events, VPC Flow Logs, IAM activity and API calls. | Find out what happened and who performed the action. |
| 4. Threat Intelligence | Check suspicious IPs with VirusTotal and AbuseIPDB. | Understand the reputation of external IP addresses. |
| 5. Documentation | Record evidence and investigation findings in Jira. | Maintain an incident record. |
| 6. Response | Apply appropriate containment or configuration remediation. | Reduce the risk from suspicious activity. |
| 7. Verification | Review AWS logs and configurations after the response. | Check the results of the investigation and response. |

---

## 9. Skills Demonstrated

### AWS Cloud Security
- AWS IAM user, policy and access key investigation.
- CloudTrail management event analysis.
- S3 Block Public Access security monitoring.
- Security group configuration investigation.
- VPC Flow Logs monitoring.
- AWS Network ACL configuration and containment.
- CloudTrail logging protection and event notifications.

### SIEM & Security Monitoring
- Splunk Enterprise administration and log analysis.
- Splunk SPL searches.
- Scheduled security alert creation.
- AWS CloudTrail and VPC Flow Logs investigation.
- Authentication and access activity monitoring.
- Network traffic analysis.

### Incident Investigation & Response
- Initial alert triage.
- Source IP investigation.
- Threat intelligence enrichment.
- Privilege change investigation.
- Suspicious access key investigation.
- Network containment.
- Incident documentation using Jira.

---

## 10. Project Outcome

This project demonstrates an end-to-end practical AWS security monitoring and investigation environment.

It combines AWS account monitoring, network traffic analysis, SIEM-based detection, threat intelligence investigation, incident documentation and basic security response.

The project provides practical experience in identifying and investigating common cloud security alerts and demonstrates the responsibilities of a **SOC Analyst L1**, while building a foundation for future **Cloud Security and Cloud SOC roles**.

**Key takeaway:** The project is not limited to creating alerts. It demonstrates how to investigate the underlying AWS activity, understand the security impact, collect evidence, document incidents and perform appropriate response actions.
