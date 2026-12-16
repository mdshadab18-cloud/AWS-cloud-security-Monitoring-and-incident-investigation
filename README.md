# 🛡️ AWS Cloud Security Monitoring & Incident Investigation

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Cloud-AWS-orange?logo=amazonaws&logoColor=white](https://img.shields.io/badge/Cloud-AWS-orange?logo=amazonaws\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/SIEM-Splunk-black?logo=splunk&logoColor=white](https://img.shields.io/badge/SIEM-Splunk-black?logo=splunk\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/SOAR-Incident%20Response-blue](https://img.shields.io/badge/SOAR-Incident%20Response-blue)" />
&#x20; \<img src="[https://img.shields.io/badge/Focus-SOC%20Analyst%20L1-success](https://img.shields.io/badge/Focus-SOC%20Analyst%20L1-success)" />
&#x20; \<img src="[https://img.shields.io/badge/Status-Hands--On%20Project-brightgreen](https://img.shields.io/badge/Status-Hands--On%20Project-brightgreen)" />
\</p>

## 📌 Project Overview

This project demonstrates hands-on AWS cloud security monitoring, threat detection, security investigation, and incident response using **AWS CloudTrail, VPC Flow Logs, Amazon CloudWatch, and Splunk Enterprise**.

The objective was to build a practical cloud security monitoring environment, collect AWS activity and network telemetry, develop SIEM detection rules, investigate suspicious behavior, enrich findings using threat intelligence, perform controlled containment actions, and document incidents in Jira.

The project includes six core detection scenarios and additional security investigations covering AWS IAM, network traffic, S3 security, cloud logging, and authentication activity.

**Project Focus:** SOC Analyst L1 | Cloud Security Monitoring | Incident Investigation

---

## 🏗️ Architecture

The following architecture represents the main security monitoring and investigation workflow.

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

    B --> O["EventBridge"]
    O --> P["SNS"]
    P --> Q["Email Notification"]
```

### Monitoring Components

| Component            | Purpose                                           |
| -------------------- | ------------------------------------------------- |
| AWS CloudTrail       | Records AWS account activity and API events       |
| Amazon VPC Flow Logs | Captures network traffic metadata                 |
| Amazon CloudWatch    | Collects and stores AWS log data                  |
| Splunk Enterprise    | SIEM searches, correlation, detection and alerts  |
| EventBridge          | Detects selected CloudTrail management events     |
| Amazon SNS           | Sends security notifications through email        |
| Jira                 | Incident tracking and investigation documentation |
| AbuseIPDB            | External IP reputation investigation              |
| VirusTotal           | IP and indicator reputation analysis              |
| AWS Network ACL      | Network-level containment                         |

---

## 🔍 Core Security Detection Scenarios

Six main detection scenarios were selected for the project's primary portfolio presentation.

### 1. AWS Root Account Login Detection

**Objective:** Identify AWS root account login activity.

- Log Source: AWS CloudTrail
- Event: `ConsoleLogin`
- Splunk Alert: `AWS_Root_Login_Detection`
- Detection: Identify root account authentication activity.
- Investigation: Reviewed source IP, authentication result, MFA and event details.
- Validation: Scheduled alert successfully triggered.

**Result:** A successful root login was detected and investigated. The user confirmed the activity was their own authorized login.

**SOC Skill:** Cloud account monitoring and authentication investigation.

### 2. Suspicious AWS Access Key Usage

**Objective:** Detect the same IAM access key being used from multiple public IP addresses.

- Log Source: AWS CloudTrail
- Event: AWS API activity
- Splunk Alert: `AWS_Suspicious_Access_Key_Detection`
- Detection: Identify access keys associated with multiple unique source IPs.
- Validation: Generated real AWS API activity from two different networks using a temporary IAM access key.
- Result: Splunk identified two unique source IP addresses and the scheduled alert triggered.

The temporary access key was deactivated and deleted after testing.

**Important:** Multiple IP addresses do not automatically prove credential theft. Legitimate network changes can produce the same behavior.

**SOC Skill:** IAM monitoring, access-key investigation and suspicious authentication analysis.

### 3. Unauthorized Administrator Policy Attachment

**Objective:** Detect unexpected privilege changes in AWS IAM.

- Log Source: AWS CloudTrail
- Event: `AttachUserPolicy`
- Target Policy: `AdministratorAccess`
- Splunk Alert: `AWS_Admin_Policy_Attachment`
- Detection: Identify attachment of powerful administrative permissions.
- Investigation: Reviewed the IAM user, actor, policy ARN and event details.
- Validation: AdministratorAccess was temporarily attached to the test IAM user and subsequently removed.

The elevated policy was attached for approximately 14 seconds. The remaining test-user permission was `AmazonS3ReadOnlyAccess`.

**Validation Note:** The detection search and policy removal were verified. Independent scheduled-alert trigger evidence remains to be confirmed.

**SOC Skill:** IAM privilege monitoring and least-privilege investigation.

### 4. Open Security Group Detection

**Objective:** Identify potentially dangerous inbound security group configurations.

- Log Source: AWS CloudTrail
- Event: `AuthorizeSecurityGroupIngress`
- Test Configuration: Inbound SSH (TCP/22) from `0.0.0.0/0`
- Splunk Alert: `AWS_Open_SSH_Security_Group`
- Severity: High
- Validation: Scheduled alert successfully triggered.

A dedicated test security group was used. It was not attached to an EC2 instance.

The test security group was deleted after validation, and the deletion was checked in CloudTrail.

**SOC Skill:** AWS network security, firewall configuration monitoring and exposure investigation.

### 5. S3 Public Access Protection Modification

**Objective:** Detect changes that weaken S3 public access protections.

- Log Source: AWS CloudTrail
- Event: `PutBucketPublicAccessBlock`
- Splunk Alert: `AWS_S3_Public_Access_Detection`
- Detection: Identify when S3 Block Public Access settings are disabled.
- Validation: The detection query identified the modification and the scheduled alert triggered.
- Remediation: All four Block Public Access settings were restored.

**Important:** The test demonstrated weakened security configuration, not confirmed public access to bucket objects. No data exposure was established.

**SOC Skill:** S3 security monitoring and cloud storage configuration investigation.

### 6. CloudTrail Logging Stopped Detection

**Objective:** Detect attempts to stop or modify AWS CloudTrail logging.

- Main Trail: `SOC-CloudTrail`
- EventBridge Rule: `Detect-CloudTrail-Logging-Tampering`
- SNS Topic: `SOC-CloudTrail-Tampering-Alerts`
- Events Monitored:
  - `StopLogging`
  - `DeleteTrail`
  - `UpdateTrail`

**Detection Workflow:**

1. CloudTrail records management events.
2. EventBridge evaluates matching events.
3. SNS receives matching notifications.
4. Email notifications alert the analyst.

**Validation:**

- The `StopLogging` action was tested.
- The SNS email notification was received.
- CloudTrail logging was restarted.
- The `StartLogging` event was verified.
- Trail status was confirmed as Logging.

`DeleteTrail` and `UpdateTrail` were included in the configured event pattern but were not individually tested.

**Jira Incident:** SOC-127

**SOC Skill:** Cloud audit monitoring, logging protection and security notification configuration.

---

## 🌐 Additional Security Investigations

Beyond the six core scenarios, the project includes additional practical investigations.

### AWS Network Security Monitoring

| Investigation                      | Findings                                                        |
| ---------------------------------- | --------------------------------------------------------------- |
| VPC Flow Logs Analysis             | 4,519 network records investigated                              |
| TCP Port Scanning                  | 38 rejected records across 38 destination ports                 |
| Suspicious Source IP Investigation | External reputation checks performed                            |
| Network Traffic Analysis           | Accepted and rejected traffic investigated                      |
| NACL Containment                   | Deny rule 90 applied                                            |
| Post-Containment Monitoring        | No further matching traffic observed in the later search window |

### AWS IAM and CloudTrail Investigations

| Investigation               | Activity                                            |
| --------------------------- | --------------------------------------------------- |
| IAM User Creation           | Investigated `CreateUser`                           |
| IAM Permission Assignment   | Investigated `AttachUserPolicy`                     |
| Unauthorized API Request    | Investigated `ListUsers` AccessDenied               |
| Root Login Investigation    | Reviewed successful root authentication             |
| Failed Authentication       | Investigated failed and subsequent successful login |
| Security Group Modification | Investigated authorized TCP/9997 forwarding rule    |

These investigations helped practice distinguishing authorized administrative activity from potentially suspicious behavior.

---

## 🚨 Additional Detection: AWS IAM Console Brute Force

**Splunk Alert:** `AWS_IAM_Console_Brute_Force_Detection`

An additional detection was developed to identify repeated failed AWS Console authentication attempts.

**Detection Condition:**

- Five or more failed login attempts.
- Same IAM username and source IP.
- Within a five-minute time window.

**Test Details:**

| Field                 | Result                        |
| --------------------- | ----------------------------- |
| Test IAM User         | `soc-test-user`               |
| Failed Login Attempts | 10                            |
| Successful Logins     | 0                             |
| Detection Threshold   | 5 attempts / 5 minutes        |
| Authentication Event  | `ConsoleLogin`                |
| Result                | Detection condition satisfied |
| Scheduled Alert       | Triggered                     |
| Jira Ticket           | SOC-128                       |

The ten failed login events were generated through manually entered incorrect passwords in the AWS Console and recorded in CloudTrail.

A separate Kali Linux Playwright exercise generated eight local simulator records. Those local records were not AWS CloudTrail events and were not used as evidence for the Splunk detection.

**MITRE ATT&CK:** T1110.001 – Password Guessing.

**SOC Skill:** Authentication monitoring, brute-force detection and alert investigation.

---

## 📊 Splunk Detection Inventory

| Detection                       | Splunk Alert                            | Recorded Result                                                     |
| ------------------------------- | --------------------------------------- | ------------------------------------------------------------------- |
| Root Account Login              | `AWS_Root_Login_Detection`              | Triggered                                                           |
| Administrator Policy Attachment | `AWS_Admin_Policy_Attachment`           | Search verified; scheduled trigger pending independent confirmation |
| Open SSH Security Group         | `AWS_Open_SSH_Security_Group`           | Triggered                                                           |
| S3 Public Access Modification   | `AWS_S3_Public_Access_Detection`        | Triggered                                                           |
| Suspicious Access Key Usage     | `AWS_Suspicious_Access_Key_Detection`   | Triggered                                                           |
| Port Scanning                   | `AWS_Port_Scanning_Detection`           | Triggered                                                           |
| IAM Console Brute Force         | `AWS_IAM_Console_Brute_Force_Detection` | Triggered                                                           |

**Splunk Index:** `aws_security`

Detection searches use SPL to filter events, extract relevant fields, aggregate activity and identify suspicious patterns.

---

## 🕵️ Threat Intelligence Investigation

External threat intelligence services were used during network investigations.

### AbuseIPDB

Used to investigate suspicious source IP addresses and review reported abuse confidence.

### VirusTotal

Used to review IP reputation and available security vendor detections.

### Investigation Process

1. Identify suspicious source IPs from VPC Flow Logs.
2. Review accepted and rejected traffic.
3. Investigate IP reputation using external intelligence.
4. Correlate findings with AWS network activity.
5. Determine whether further investigation or containment is appropriate.
6. Document findings in Jira.

Threat intelligence scores were treated as investigation context, not proof of malicious activity.

---

## 🛡️ Incident Response and Containment

A network security investigation included a controlled containment exercise.

**Containment Action:** AWS Network ACL deny rule 90.

The investigation included:

- Reviewing suspicious network traffic.
- Checking source IP reputation.
- Reviewing VPC Flow Logs.
- Applying a network ACL deny rule.
- Verifying the configuration through AWS audit events.
- Reviewing subsequent network activity.
- Documenting the investigation in Jira.

No further matching traffic was observed in the later search window. This was not treated as independent proof that a new connection attempt had been blocked.

**Jira Incident:** SOC-117

**Status:** Done.

---

## 🎫 Jira Incident Management

Jira was used to document security investigations, record findings, assign severity and maintain incident status.

| Jira Ticket | Incident                            | Priority | Recorded Status         |
| ----------- | ----------------------------------- | -------- | ----------------------- |
| SOC-117     | Network Port Scanning Investigation | High     | Done                    |
| SOC-118     | Administrator Policy Attachment     | High     | Final status unverified |
| SOC-127     | CloudTrail Logging Stopped          | High     | To Do                   |
| SOC-128     | IAM Console Brute Force             | High     | To Do                   |

The tickets demonstrate practical incident documentation, including affected resources, evidence, detection results, investigation notes and recommended remediation.

---

## 🎯 MITRE ATT&CK Mapping

The following techniques provide behavioral context for selected detections.

| Technique ID | Technique                                            | Related Investigation                 |
| ------------ | ---------------------------------------------------- | ------------------------------------- |
| T1078.004    | Valid Accounts: Cloud Accounts                       | AWS account and access-key monitoring |
| T1098.003    | Account Manipulation: Additional Cloud Roles         | IAM privilege changes                 |
| T1686.001    | Disable or Modify System Firewall: Cloud Firewall    | Security group modification           |
| T1685.002    | Disable or Modify Tools: Disable or Modify Cloud Log | CloudTrail logging stopped            |
| T1110.001    | Brute Force: Password Guessing                       | IAM Console failed logins             |
| T1046        | Network Service Discovery                            | Port scanning                         |
| T1087.004    | Account Discovery: Cloud Account                     | IAM user enumeration investigation    |

These mappings describe relevant adversary behaviors. They do not imply that an actual attacker compromised the AWS environment.

Official reference: [MITRE ATT&CK](https://attack.mitre.org/)

---

## 🧰 Tools and Technologies

| Category                       | Tools                          |
| ------------------------------ | ------------------------------ |
| Cloud Platform                 | Amazon Web Services            |
| Identity and Access Management | AWS IAM                        |
| Cloud Audit                    | AWS CloudTrail                 |
| Network Monitoring             | VPC Flow Logs                  |
| Log Management                 | Amazon CloudWatch              |
| SIEM                           | Splunk Enterprise              |
| Detection Language             | SPL                            |
| Security Notifications         | Amazon EventBridge, Amazon SNS |
| Threat Intelligence            | AbuseIPDB, VirusTotal          |
| Incident Management            | Jira                           |
| Testing Environment            | Kali Linux                     |
| Browser Automation             | Python, Playwright             |
| Documentation                  | GitHub, Markdown               |

---

## 📸 Project Evidence

Screenshots and investigation evidence will be added here as the repository is organized.

Suggested evidence structure:

```text
screenshots/
├── architecture/
├── cloudtrail/
├── vpc-flow-logs/
├── splunk/
│   ├── detections/
│   ├── alerts/
│   └── dashboards/
├── threat-intelligence/
├── incident-response/
└── jira/
```

Screenshots should demonstrate:

- AWS CloudTrail events.
- VPC Flow Logs analysis.
- Splunk detection search results.
- Triggered alert evidence.
- Threat intelligence findings.
- NACL containment.
- Jira incident records.

Sensitive AWS account information, credentials, access-key IDs and personal IP addresses must be redacted before publication.

---

## 📈 Skills Demonstrated

Through this project, I practiced:

- AWS security monitoring and auditing.
- CloudTrail event investigation.
- VPC network traffic analysis.
- IAM authentication and permission monitoring.
- Splunk SPL detection development.
- Scheduled SIEM alert configuration.
- Brute-force and suspicious access detection.
- Security group and S3 configuration monitoring.
- Threat intelligence investigation.
- Network containment using AWS NACLs.
- Cloud logging protection and notifications.
- Incident documentation and investigation using Jira.
- MITRE ATT&CK behavioral mapping.

---

## ⚠️ Project Scope and Limitations

This is an authorized hands-on security lab using controlled test activity and real AWS telemetry.

- No confirmed real-world account compromise was established.
- The root login and failed authentication activities were user-authorized tests.
- Multiple IP addresses do not independently establish stolen credentials.
- Disabling S3 Block Public Access did not establish public object exposure.
- GuardDuty was not enabled in this environment.
- The CloudTrail tampering test involved temporarily stopping the primary project trail and subsequently restarting it.
- The EventBridge/SNS notification path was tested for `StopLogging`; the other configured events were not individually tested.
- Some scheduled alert configurations still require independent validation.
- The network containment verification did not independently prove that a new connection was blocked.

The project focuses on practical detection, investigation, controlled testing and evidence-based incident response rather than claiming successful attacks or compromises.

---

## 🚀 Conclusion

This project provided practical experience building an AWS security monitoring environment and using Splunk Enterprise as a SIEM to identify and investigate suspicious cloud and network activity.

By working with real AWS CloudTrail events, VPC Flow Logs, scheduled detections, threat intelligence, controlled security changes, network containment and Jira incident records, I developed a better understanding of the day-to-day investigation workflow followed by a SOC analyst.

**The main objective was to understand how security events are collected, detected, investigated, validated and documented in a cloud environment.**

---

\<p align="center">   \*\*AWS Cloud Security Monitoring & Incident Investigation\*\*

*Hands-on learning | SIEM Detection | Cloud Security | SOC Operations*

\</p>
