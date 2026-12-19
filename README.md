<h1 align="center">AWS Cloud Security Monitoring & Incident Investigation</h1>

<p align="center">
  <strong>Cloud Security · SIEM · Threat Detection · Incident Response</strong><br/>
  <sub>CloudTrail + VPC Flow Logs → CloudWatch → Splunk → Threat Intel → Jira → Containment</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Cloud-AWS-orange?logo=amazonaws" />
  <img src="https://img.shields.io/badge/SIEM-Splunk-black?logo=splunk" />
  <img src="https://img.shields.io/badge/Logs-CloudTrail%20%7C%20VPC%20Flow%20Logs-blue" />
  <img src="https://img.shields.io/badge/Tickets-Jira-0052CC?logo=jira" />
  <img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red" />
  <img src="https://img.shields.io/badge/Focus-SOC%20L1-red" />
</p>

---

## 📌 TL;DR

I built a SIEM pipeline on AWS, then generated **real attack-style activity against my own test account** to check whether my detections would catch it. Each detection was tested, investigated, enriched with threat intelligence, documented in Jira and, where it made sense, contained.

| | |
|---|---|
| **Detections built in Splunk** | (brute force, root/IAM user login, admin policy attachment, access key misuse, port scan, open SSH, S3 Block Public Access change, CloudTrail logging tampering) |
| **Network records analyzed** | 700 ACCEPT · 3,818 REJECT (VPC Flow Logs) |
| **Real incident contained** | Port scanner `79.124.40.142` blocked with a Network ACL, then verified in the logs |
| **Threat intel used** | VirusTotal · AbuseIPDB |
| **Incidents documented** | Jira `SOC-117`, `SOC-118`, `SOC-128` |
| **Framework** | Every detection mapped to MITRE ATT&CK |

> **Skip to:** [Architecture](#-architecture) · [Detections](#-detections) · [Alert runbook](#-alert-runbook-how-an-l1-analyst-would-handle-these) · [Limitations & tuning](#-limitations--tuning) · [Reproduce it](#-how-to-reproduce)

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph AWS["1 · AWS ENVIRONMENT"]
        IAM["IAM<br/>users, policies, access keys"]
        EC2["EC2 + Security Groups"]
        S3["S3<br/>Block Public Access"]
        CT["CloudTrail<br/>management + API events"]
        VPC["VPC → VPC Flow Logs"]
    end

    subgraph COL["2 · LOG COLLECTION"]
        CW1["CloudWatch Logs<br/>SOC-CloudTrail-Logs"]
        CW2["CloudWatch Logs<br/>SOC-VPC-FlowLogs"]
    end

    subgraph SIEM["3 · SIEM & DETECTION"]
        SPL["Splunk Enterprise (EC2)<br/>index: aws_security"]
        DET["SPL detections + scheduled alerts"]
    end

    subgraph INV["4 · INVESTIGATION"]
        TI["VirusTotal · AbuseIPDB"]
        JIRA["Jira incident tickets"]
    end

    subgraph RESP["5 · RESPONSE"]
        NACL["Network ACL deny rule"]
        VER["Log verification in Splunk"]
    end

    IAM --> CT
    EC2 --> CT
    S3 --> CT
    CT --> CW1
    VPC --> CW2
    CW1 --> SPL
    CW2 --> SPL
    SPL --> DET
    DET --> TI
    DET --> JIRA
    TI --> JIRA
    JIRA --> NACL
    NACL --> VER
    VER --> SPL
```

**One-line summary:** CloudTrail shows *who did what in AWS*, VPC Flow Logs show *who talked to what on the network*, Splunk finds the suspicious patterns, threat intel adds context, Jira keeps the record, and a Network ACL stops the attacker.

---

## 🧰 Tools & Technologies

| Layer | Tools | Used for |
|---|---|---|
| **Cloud** | IAM, EC2, VPC, S3, Security Groups, Network ACLs | Test identities and resources, network containment |
| **Telemetry** | CloudTrail, VPC Flow Logs, CloudWatch Logs | AWS API activity and network traffic |
| **SIEM** | Splunk Enterprise, SPL | Ingestion, detection searches, scheduled alerts |
| **Threat intel** | VirusTotal, AbuseIPDB | IP reputation enrichment |
| **Incident mgmt** | Jira | Evidence, timeline and response record |
| **Tooling** | AWS CLI | Generating real API activity, verifying identities |

---

## 🎯 Detections

Detections 1 to 6 were tested with **real activity in my own AWS test account**, not sample data. Detection 7 (CloudTrail tampering) is covered in its own section, including its current status.

| # | Detection | Data source | MITRE ATT&CK | Severity | Jira |
|---|---|---|---|---|---|
| 1 | Console brute force | CloudTrail | T1110 Brute Force | Medium | soc-128 |
| 2 | Root account login | CloudTrail | T1078.004 Valid Accounts: Cloud | High | soc-118 |
| 3 | Administrator policy attached | CloudTrail | T1098.003 Additional Cloud Roles | High | soc-119 |
| 4 | Access key used from multiple IPs | CloudTrail | T1078.004 Valid Accounts: Cloud | High | soc-123 |
| 5 | Port scanning | VPC Flow Logs | T1046 Network Service Discovery | Medium | soc-116 |
| 6a | Security group open to the internet (SSH) | CloudTrail | T1562.007 Disable or Modify Cloud Firewall | High | soc-120 |
| 6b | S3 Block Public Access disabled | CloudTrail | T1530 Data from Cloud Storage (exposure risk) | High | soc-121 |
| 7 | CloudTrail logging tampering (`StopLogging`, `DeleteTrail`, `UpdateTrail`) | CloudTrail | T1562.008 Disable or Modify Cloud Logs | Critical | soc-127 |

---

### 🟢 Detection 1 & 2: Console Brute Force and Root Login

**Detection names:** `AWS_IAM_Console_Brute_Force_Detection` · `AWS_Root_Login_Detection`

**Goal:** Catch password guessing against the AWS console, and any use of the root account.

**Logic (plain words)**
- *Brute force:* alert when one source has **5 or more failed console logins within 5 minutes**.
- *Root login:* alert on **any** console login by the root user, since root should almost never be used.

**Splunk search**
```spl
index=aws_security eventName=ConsoleLogin errorMessage="Failed authentication" earliest=-24h latest=now
| bin _time span=5m
| stats count as failed_attempts by _time sourceIPAddress userIdentity.userName
| where failed_attempts >= 5
| sort - failed_attempts
```
```spl
index=aws_security eventName=ConsoleLogin userIdentity.type=Root
| search responseElements.ConsoleLogin="Success"
| stats count by userIdentity.arn sourceIPAddress awsRegion
| sort - count
```

**What I tested and found**

| Item | Result |
|---|---|
| Real failed-login events generated | 10 |
| Threshold | 5 failures / 5 minutes |
| Successful logins after the failures | **0** (checked, so no compromise) |
| Scheduled alert | Triggered |
| Root login detection | Triggered, source IP, result and MFA details reviewed |
| Jira ticket | `SOC-128` |

**Why 0 successful logins matters:** failed logins alone are noise. The real question is *"did the attacker get in?"*, so the investigation always checks for a success after the failures.

#### 📸 Evidence
> **Screenshot 1.1:** Brute force SPL search and results
>
>[Brute force SPL search and results.png)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Brute%20force%20SPL%20search%20and%20results.png)
>
> **Screenshot 1.2:** Raw CloudTrail failed-login events
>
> [Raw CloudTrail Failed Login Events](https://raw.githubusercontent.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/main/screenshots/Raw%20CloudTrail%20failed-login%20events.png)
> 
> **Screenshot 1.3:** Scheduled alert triggered
>
> [Scheduled alert triggered.png)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Scheduled%20alert%20triggered.png)
>
> **Screenshot 1.4:** Root login alert in Splunk
>
> [Root login alert in Splunk.png)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Root%20login%20alert%20in%20Splunk.png)
>
> **Screenshot 1.5:** Jira ticket `SOC-128`
>
> [Jira ticket SOC-128.png)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20SOC-128.png)
---

### 🟢 Detection 3: Administrator Policy Attached to a User

**Detection name:** `AWS_Admin_Policy_Attachment`

**Goal:** Catch privilege escalation, where someone gives a user full admin rights.

**Logic (plain words):** alert when CloudTrail records `AttachUserPolicy` with the policy `AdministratorAccess`.

**Splunk search**
```spl
index=aws_security eventName="AttachUserPolicy"
| table _time userIdentity.arn requestParameters.userName requestParameters.policyArn sourceIPAddress
```

**What I tested and found**

| Item | Result |
|---|---|
| Test user | `soc-test-user` |
| Events | `AttachUserPolicy` → `DetachUserPolicy` |
| Who did it | Root, with MFA |
| How long the admin access lasted | About 10 minutes |
| Other permissions | `AmazonS3ReadOnlyAccess` stayed attached |
| Jira ticket | `SOC-118` |

**Lesson learned:** I made this change as root, which is itself bad practice and exactly what Detection 2 flags. In production I would use a named admin role with MFA and keep root locked away.

#### 📸 Evidence
> **Screenshot 3.1:** IAM user with `AdministratorAccess` attached
>
> [IAM user with `AdministratorAccess` attached](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/IAM%20user%20with%20AdministratorAccess%20attached.png)
>
> **Screenshot 3.2:** CloudTrail `AttachUserPolicy` and `DetachUserPolicy` events
>
> [CloudTrail `AttachUserPolicy` and `DetachUserPolicy` events)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20AttachUserPolicy%20and%20DetachUserPolicy%20events.png)
>
> **Screenshot 3.3:** Splunk detection result
>
> [Splunk detection result)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20detection%20result.png)
>
> **Screenshot 3.4:** Jira ticket `SOC-119`
>
> [Jira ticket `SOC-119`)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20SOC-119.png)

---

### 🟢 Detection 4: Access Key Used from Multiple IP Addresses

**Detection name:** `AWS_Suspicious_Access_Key_Detection`

**Goal:** Catch a stolen or leaked access key being used from somewhere it shouldn't be.

**Logic (plain words):** alert when **one access key makes API calls from 2 or more different public IPs** in the search window.

**Splunk search**
```spl
index=aws_security "accessKeyId"
| spath
| search userIdentity.type="IAMUser"
| eval username=mvindex('userIdentity.userName',0)
| eval access_key=mvindex('userIdentity.accessKeyId',0)
| eval src_ip=mvindex(sourceIPAddress,0)
| where isnotnull(access_key) AND isnotnull(src_ip)
| stats dc(src_ip) as unique_ips values(src_ip) as source_ips values(eventName) as activities by username access_key
| where unique_ips > 1
```

**How I tested it**
1. Created `soc-test-user` with `AmazonS3ReadOnlyAccess` and a temporary access key.
2. Verified the identity with `aws sts get-caller-identity`.
3. Used the same key from **two networks** (home Wi-Fi and a mobile hotspot).
4. Confirmed both sets of calls in CloudTrail, and Splunk returned `unique_ips=2`.
5. **Deactivated and deleted the key** afterwards.

**Result:** alert triggered.

#### 📸 Evidence

> **Screenshot 4.1:** IAM test user and access key
>
> [IAM test user and access key)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/IAM%20test%20user%20and%20access%20key.png)
>
> **Screenshot 4.2:** `sts get-caller-identity` in the AWS CLI
>
> [sts get-caller-identity`in the AWS CLI)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/sts%20get-caller-identity%20in%20the%20AWS%20CLI.png)
>
> **Screenshot 4.3:** CloudTrail events from both IPs
>
> [CloudTrail events from both IPs)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20events%20from%20both%20IPs.png)     [CloudTrail event second IP)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20events%20from%20both%20IPss.png)
>
> **Screenshot 4.4:** Splunk result showing `unique_ips=2`
>
> [Splunk result showing `unique_ips=2`)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20result%20showing%20unique_ips%3D2.png)
>
> **Screenshot 4.5:** Scheduled alert triggered
>
> [Scheduled alert triggered)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Scheduled%20alert%20triggeredd.png)
>
> **Screenshot 4.6:** Access key cleanup (deactivated and deleted)
>
> [Access key cleanup deactivated)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/%20Access%20key%20cleanup%20and%20deactivated.png)     [Access key cleanup and deleted)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Access%20key%20cleanup%20and%20deleted.png)
>
> **Screenshot 4.7:** Jira ticket `SOC-123`
> 
> [Jira ticket `SOC-119`)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20%60SOC-123%60.png)
---

### 🟢 Detection 5: Port Scanning (VPC Flow Logs) with Full Incident Response

**Detection name:** `AWS_Port_Scanning_Detection`

**Goal:** Spot someone probing many ports on my instance, then stop them.

**Logic (plain words):** Alert when **one source IP sends REJECT traffic to 10 or more different destination ports on the same EC2 instance within 15 minutes**. Threshold used: `10+ unique destination ports within 15 minutes`.

**Splunk search**
```spl
index=aws_security
| rex "\s(?<action>ACCEPT|REJECT)\s"
| stats count by action
```

**Investigation**

| Item | Result |
|---|---|
| ACCEPT records | 700 |
| REJECT records | 3,818 |
| Suspicious source IP | `79.124.40.142` |
| Target | EC2 private IP `00.0.00.000` |
| Rejected flows from this IP | 38 |
| Unique destination ports probed | 38 |
| Alert executions observed | 6 |

*Rejected on every port* means the scan found nothing open, and my security group was doing its job.

**Threat intelligence**

| Source | Result |
|---|---|
| AbuseIPDB | Confidence score **100/100**, 5,455 reports in 90 days |
| VirusTotal | 12 malicious, 3 suspicious detections |

**Containment and proof it worked**
1. Added **inbound NACL rule #90: Deny** for `79.124.40.142/32`.
2. Confirmed the change in CloudTrail (`CreateNetworkAclEntry`).
3. Confirmed the NACL covers four subnets.
4. Re-searched Splunk afterwards: **zero further traffic** from that IP in the search window.
5. Documented everything in Jira `SOC-117`.

> **Honest note:** blocking one IP is a short-term fix. Scanners rotate IPs, and NACLs are stateless with a limited rule count. The lasting fix is not exposing unneeded ports at all.

#### 📸 Evidence
> **Screenshot 5.1:** VPC Flow Logs configuration
> 
> [VPC Flow Logs configuration](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/VPC%20Flow%20Logs%20configuration.png)
>
> **Screenshot 5.2:** Flow logs in CloudWatch
>
> [Flow logs in CloudWatch ACCEPT](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Flow%20logs%20in%20CloudWatch.ACCEPT.png)    [Flow logs in CloudWatch REJECT](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Flow%20logs%20in%20CloudWatch%20REJECT.png)
>
> **Screenshot 5.3:** Splunk ACCEPT / REJECT analysis
>
> [Splunk ACCEPT / REJECT analysis](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20ACCEPT%20%3A%20REJECT%20analysis.png)
>
> **Screenshot 5.4:** Port scan SPL and results
>
> [Port scan SPL and results](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Port%20scan%20SPL%20and%20results.png)
>
> **Screenshot 5.5:** AbuseIPDB result
>
> [AbuseIPDB result](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/AbuseIPDB%20result.png)
>
> **Screenshot 5.6:** VirusTotal result
>
> [VirusTotal result](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/VirusTotal%20result.png)
>
> **Screenshot 5.7:** NACL deny rule
>
> [NACL deny rule](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/NACL%20deny%20rule.png)
>
> **Screenshot 5.8:** CloudTrail `CreateNetworkAclEntry` verification
>
> [CloudTrail `CreateNetworkAclEntry` verification](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20%60CreateNetworkAclEntry%60%20verification.png)
>
> **Screenshot 5.9:** Splunk showing no traffic after the block
>
> [Splunk showing no traffic after the block](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20showing%20no%20traffic%20after%20the%20block.png)
>
> **Screenshot 5.10:** Jira ticket `SOC-117`
>
> [Jira ticket `SOC-117](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20SOC-117.png)

---

### 🟢 Detection 6: Open Security Group & Public S3 Access

This detection combines network access configuration monitoring and S3 public access protection monitoring.

**Detection names:** `AWS_Open_SSH_Security_Group` · `AWS_S3_Public_Access_Detection`

#### Part A: Security Group Open to the Internet (SSH)

**Goal:** Catch risky firewall rules the moment they are created.

**Logic (plain words):** alert when a security group rule allows **TCP 22 from `0.0.0.0/0`**.

**Splunk search**
```spl
index=aws_security "AuthorizeSecurityGroupIngress"
| spath
| search eventName="AuthorizeSecurityGroupIngress"
| spath path=responseElements.securityGroupRuleSet.items{} output=rule
| mvexpand rule
| spath input=rule
| search cidrIpv4="0.0.0.0/0" ipProtocol="tcp" fromPort=22 toPort=22
| eval eventID=mvindex(eventID,0)
| dedup eventID
| table _time userIdentity.type groupId fromPort toPort cidrIpv4 sourceIPAddress eventID
```

**How I tested it:** created `SOC-Test-SG` in `project-vpc` with SSH open to the world (not attached to any instance), detected it as a **High** alert, then deleted it and confirmed `DeleteSecurityGroup` in CloudTrail.

#### Part Ⓑ: S3 Block Public Access Disabled

**Goal:** Catch someone removing the safety switches that keep a bucket private.

**Logic (plain words):** alert on CloudTrail `PutBucketPublicAccessBlock` where protections are turned off.

**Splunk search**
```spl
index=aws_security "PutBucketPublicAccessBlock"
| spath
| search requestParameters.PublicAccessBlockConfiguration.BlockPublicAcls=false
    OR requestParameters.PublicAccessBlockConfiguration.IgnorePublicAcls=false
    OR requestParameters.PublicAccessBlockConfiguration.BlockPublicPolicy=false
    OR requestParameters.PublicAccessBlockConfiguration.RestrictPublicBuckets=false
| table _time userIdentity.arn sourceIPAddress requestParameters.bucketName requestParameters.PublicAccessBlockConfiguration
```

**How I tested it:** on test bucket `soc-public-bucket-test`, set all four settings to `false` (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`), detected the change as a **High** alert, then restored all settings.

> **Important:** this proves a *change to protection settings*. It does **not** prove the bucket or its objects became publicly readable. That would need a public policy or ACL as well.

#### 📸 Evidence
> **Part A: Open security group**
>
> **Screenshot 6.1:** Test security group with SSH open to `0.0.0.0/0`
>
> [Test security group with SSH open to `0.0.0.0/0`](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Test%20security%20group%20with%20SSH%20open%20to%200.0.0.0%3A0.png)
>
> **Screenshot 6.2:** Splunk detection and High alert
>
> [Splunk detection and High alert](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/%20Splunk%20detection%20and%20High%20alert.png)
>
> **Screenshot 6.3:** `DeleteSecurityGroup` event (cleanup)
>
> [`DeleteSecurityGroup` event (cleanup)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/DeleteSecurityGroup%20event%20(cleanup).png)
>
> **Part B: S3 public access**
>
> **Screenshot 6.4:** S3 Block Public Access settings (turned off)
>
> [S3 Block Public Access settings (turned off)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/S3%20Block%20Public%20Access%20settings%20(turned%20off).png)
>
> **Screenshot 6.5:** CloudTrail `PutBucketPublicAccessBlock` event
>
> [CloudTrail `PutBucketPublicAccessBlock` event](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20PutBucketPublicAccessBlock%20event.png)
>
> **Screenshot 6.6:** Splunk alert
>
> [Splunk alert](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/S3%20Splunk%20alert.png)
>
> **Screenshot 6.7:** Settings restored
>
> [Settings restored](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Settings%20restored.png)

---

### 🟢 Detection 7: CloudTrail Logging Tampering

**Detection focus:** Monitoring important CloudTrail logging configuration changes.
**Events watched:** `StopLogging` · `DeleteTrail` · `UpdateTrail`

**Goal:** Catch an attacker (or a mistake) switching off the logs that every other detection depends on.

**Logic (plain words):** alert on any of the three events above, because changes to the logging configuration should be rare and always explained.

**Splunk search**
```spl
index=aws_security (eventName=StopLogging OR eventName=StartLogging OR eventName=DeleteTrail)
| table _time eventName userIdentity.type userIdentity.arn sourceIPAddress requestParameters.name errorCode
| sort - _time
```

**Implementation**
- Configured the CloudTrail trail `SOC-CloudTrail` with multi-region logging.
- Connected the trail to `SOC-CloudTrail-Logs` in CloudWatch.
- Enabled CloudTrail log file validation.
- Built Splunk searches for the logging configuration events above.
- Created the SNS topic `SOC-CloudTrail-Tampering-Alerts`.
- Set up a separate EventBridge-to-SNS email notification path.

**Why a separate notification path matters**

If the same CloudTrail pipeline that feeds Splunk is interrupted, the SIEM can go blind to everything that happens afterwards. A second alert route that does not depend on Splunk covers that gap.

```mermaid
flowchart LR
    A["CloudTrail<br/>Management Events"] --> B["Amazon EventBridge"] --> C["Amazon SNS"] --> D["Email Notification"]
```

**Test status:** StopLogging and StartLogging events were generated and verified in Splunk. The EventBridge rule detected CloudTrail logging-tampering events and successfully sent an SNS email notification. CloudTrail logging was re-enabled after testing.

#### 📸 Evidence
> **Screenshot 7.1:** CloudTrail trail configuration
>
> [CloudTrail trail configuration](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20trail%20configuration.png)
>
> **Screenshot 7.2:** CloudWatch integration
>
> [CloudWatch integration](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudWatch%20integration.png)
>
> **Screenshot 7.3:** Splunk tampering search
>
> [Splunk tampering search](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20tampering%20search.png)
>
> **Screenshot 7.4:** SNS topic
>
> [SNS topic](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/SNS%20topic.png)
>
> **Screenshot 7.5:** EventBridge notification path
>
> [EventBridge notification path](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/EventBridge%20notification%20path.png)
>
> **Screenshot 7.6:** SNS email notification received
> 
> [SNS email notification received](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/SNS%20email%20notification%20received.png)
---

### 🔴 Additional Detections & Investigations
 
The following completed work provides additional coverage beyond the major detections.
 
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
 
#### 📸 Evidence
> **Additional 1:** IAM user creation
>
> ![IAM user creation](screenshots/additional-iam-user-creation.png)
>
> **Additional 2:** IAM permission changes
>
> ![IAM permission changes](screenshots/additional-iam-permission-change.png)
>
> **Additional 3:** IAM AccessDenied
>
> ![IAM AccessDenied](screenshots/additional-iam-access-denied.png)
>
> **Additional 4:** ACCEPT/REJECT traffic analysis
>
> ![ACCEPT REJECT traffic analysis](screenshots/additional-network-accept-reject.png)
>
> **Additional 5:** Splunk forwarder security group
>
> ![Splunk forwarder security group](screenshots/additional-splunk-forwarder-security-group.png)
> 

## 🧭 Alert Runbook: How an L1 Analyst Would Handle These

| Alert | First checks | Escalate to L2 if |
|---|---|---|
| Console brute force | Source IP reputation, targeted usernames, any success after the failures | A success follows the failures, or the account is privileged |
| Root login | Was it expected, source IP, MFA used, actions taken | Not expected, or no MFA |
| Admin policy attached | Who did it, matching change ticket, out of hours | No ticket, or the actor is unusual |
| Access key, multiple IPs | Key owner, both IPs, APIs called | Calls are unusual, or one IP is malicious (disable the key) |
| Port scan | Internal scanner or external, IP reputation, any ACCEPT records from that IP | Any accepted connection from the scanner |
| Open SSH security group | Is it attached to an instance, who created it, is there a business reason | It is attached to a live instance |
| S3 public access off | Which bucket, what data it holds, any public policy or ACL | Sensitive data, or the bucket is actually public |
| CloudTrail logging tampering | Who made the change and why, re-enable logging immediately | Always escalate, since logging was off or changed |

---

## ⚖️ Limitations & Tuning

**False positives to expect**
- *Multiple-IP key alert:* real users on VPNs, mobile networks or CI systems will trigger it. In production I would allow-list known ranges.
- *Brute force:* a user mistyping a password a few times looks similar at low thresholds.
- *Port scan:* internal vulnerability scanners will fire it, so they need to be allow-listed.

**Known gaps**
- This is a **small lab with one account**, so thresholds are tuned for test traffic, not production volume.
- Detections run on **scheduled searches**, so there is a delay between the event and the alert.
- NACL blocking is a **temporary** containment, not a permanent fix.
- There is no automated response yet. Containment was done by hand.

---

## 🗺️ Roadmap

- 🔲 GuardDuty findings integrated into Splunk
- 🔲 Automated response (for example disabling a key) using SOAR
- 🔲 Detections for IAM user and access key creation

---

## 📁 Repository Structure

```
.
├── README.md
├── detections/        # SPL searches as text files
│   ├── 01-console-brute-force.spl
│   ├── 02-root-login.spl
│   ├── 03-admin-policy-attachment.spl
│   ├── 04-access-key-multiple-ips.spl
│   ├── 05-port-scanning.spl
│   ├── 06-open-ssh-security-group.spl
│   ├── 07-s3-public-access.spl
│   └── 08-cloudtrail-tampering.spl
└── screenshots/       # Evidence, with account IDs, keys and IPs blurred
```

---

## 💡 Skills Demonstrated

AWS IAM · CloudTrail analysis · VPC Flow Log analysis · Splunk SPL · scheduled alerting · threat intelligence enrichment · incident documentation · network containment · MITRE ATT&CK mapping · alert triage · detection tuning

---


## ⚠️ Disclaimer

Built for learning in a controlled personal AWS account. All users, keys, buckets and security groups were temporary test resources and were deleted after testing. The scanner IP in Detection 5 was real internet traffic that reached the test instance. No credentials, account IDs or private infrastructure details are published in this repository.

---

<p align="center"><sub>Built by <a href="https://github.com/mdshadab18-cloud">MD Shadab</a> · <a href="https://www.linkedin.com/in/md-shadab-2098153b1">LinkedIn</a></sub></p>
