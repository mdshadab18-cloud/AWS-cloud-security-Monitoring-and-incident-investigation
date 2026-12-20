<h1 align="center">AWS Cloud Security Monitoring & Incident Investigation</h1>

<p align="center">
  <strong>Cloud Security · SIEM · Threat Detection · Incident Response</strong><br/>
  <sub>CloudTrail + VPC Flow Logs → CloudWatch → Splunk → Investigation → Jira → Manual Response</sub>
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

I built a cloud security monitoring and investigation environment using AWS and Splunk. I generated real attack-style and security-configuration activity in my own AWS test account to validate detections, investigated the resulting events, documented incidents in Jira, and performed manual containment where appropriate.

| | |
|---|---|
| **Detections built in Splunk** | Console brute force, root login, administrator policy attachment, access key use from multiple IPs, port scanning, open SSH security group, S3 Block Public Access changes, CloudTrail logging tampering |
| **Network records analyzed** | 700 ACCEPT · 3,818 REJECT (VPC Flow Logs) |
| **Network incident contained** | Suspicious scanner IP `79.124.40.142` blocked with a Network ACL and checked against subsequent logs |
| **Threat intelligence used** | VirusTotal · AbuseIPDB |
| **Incidents documented** | Jira `SOC-117`, `SOC-118`, `SOC-119`, `SOC-120`, `SOC-121`, `SOC-123`, `SOC-127`, `SOC-128` |
| **Framework** | MITRE ATT&CK mappings used where applicable |

> **Scope note:** Splunk scheduled searches and the separate EventBridge → SNS notification path provide alerting. Investigation, Jira documentation, and the NACL containment action were analyst-performed. The project does not implement automated containment.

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

    subgraph INV["4 · ANALYST INVESTIGATION"]
        TI["VirusTotal · AbuseIPDB<br/>where relevant"]
        JIRA["Jira incident tickets"]
    end

    subgraph RESP["5 · MANUAL RESPONSE"]
        NACL["Analyst adds Network ACL deny rule"]
        VER["Analyst verifies logs in Splunk"]
    end

    subgraph NOTIFY["SEPARATE LOGGING-TAMPERING NOTIFICATION"]
        EB["Amazon EventBridge"]
        SNS["Amazon SNS"]
        EMAIL["Email notification"]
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
    JIRA -. "Analyst-performed response" .-> NACL
    NACL --> VER
    VER --> SPL
    CT --> EB
    EB --> SNS
    SNS --> EMAIL
```

**One-line summary:** CloudTrail records AWS API activity, VPC Flow Logs record network traffic, CloudWatch collects the logs, Splunk detects suspicious patterns, threat intelligence adds context where relevant, Jira documents incidents, and the analyst performs investigation and response.

The EventBridge → SNS email notification is a separate alerting path for CloudTrail logging-tampering events. It is not an automated Splunk response workflow.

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
| **Notification** | Amazon EventBridge, Amazon SNS | Separate CloudTrail logging-tampering email notification path |

---

## 🎯 Detections

Detections 1 to 6 were tested with real activity in my own AWS test account. Detection 7 covers CloudTrail logging-tampering monitoring and its separate EventBridge → SNS notification path.

| # | Detection | Data source | MITRE ATT&CK | Severity | Jira |
|---|---|---|---|---|---|
| 1 | Console brute force | CloudTrail | T1110 – Brute Force | Medium | SOC-128 |
| 2 | Root account login | CloudTrail | T1078.001 – Default Accounts | High | SOC-118 |
| 3 | Administrator policy attached | CloudTrail | T1098.003 – Additional Cloud Roles | High | SOC-119 |
| 4 | Access key used from multiple IPs | CloudTrail | T1078.004 – Cloud Accounts | High | SOC-123 |
| 5 | Port scanning | VPC Flow Logs | T1046 – Network Service Discovery | Medium | SOC-117 |
| 6a | Security group open to the internet (SSH) | CloudTrail | T1686.001 – Cloud Firewall | High | SOC-120 |
| 6b | S3 Block Public Access disabled | CloudTrail | Configuration-change monitoring; no ATT&CK technique assigned | High | SOC-121 |
| 7 | CloudTrail logging tampering (`StopLogging`, `DeleteTrail`, `UpdateTrail`) | CloudTrail | T1685.002 – Disable or Modify Cloud Log | Critical | SOC-127 |

**MITRE mapping note:** ATT&CK describes adversary behaviours, not simply AWS API events. A configuration change or login event by itself does not prove malicious intent. The mappings above describe the behaviour the detection is intended to identify. The S3 test demonstrated that protection settings were changed; it did not demonstrate data access or exfiltration.

---

### 🟢 Detection 1 & 2: Console Brute Force and Root Login

**Detection names:** `AWS_IAM_Console_Brute_Force_Detection` · `AWS_Root_Login_Detection`

**Goal:** Detect repeated failed AWS console logins and monitor use of the root account.

**Logic (plain words)**
- *Brute force:* alert when one source has **5 or more failed console logins within 5 minutes**.
- *Root login:* alert on a successful console login by the root user.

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
| Successful logins found after the failures | **0 in the CloudTrail data searched** |
| Scheduled alert | Triggered |
| Root login detection | Triggered; source IP, result and MFA details reviewed |
| Brute-force Jira ticket | `SOC-128` |
| Root-login Jira ticket | `SOC-118` |

**Why checking for successful logins matters:** failed logins alone do not establish that an account was compromised. The investigation also checks the available CloudTrail data for a successful login after the failures. No successful login was found in the data searched during this investigation; this does not prove that compromise was impossible through another route or outside the searched period.

#### 📸 Evidence

> **Screenshot 1.1:** Brute force SPL search and results
>
> [Brute force SPL search and results](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Brute%20force%20SPL%20search%20and%20results.png)
>
> **Screenshot 1.2:** Raw CloudTrail failed-login events
>
> [Raw CloudTrail failed-login events](https://raw.githubusercontent.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/main/screenshots/Raw%20CloudTrail%20failed-login%20events.png)
>
> **Screenshot 1.3:** Scheduled alert triggered
>
> [Scheduled alert triggered](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Scheduled%20alert%20triggered.png)
>
> **Screenshot 1.4:** Root login alert in Splunk
>
> [Root login alert in Splunk](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Root%20login%20alert%20in%20Splunk.png)
>
> **Screenshot 1.5:** Jira ticket for IAM user brute force `SOC-128`
>
> [Jira ticket for IAM user brute force SOC-128](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20SOC-128.png)

---

### 🟢 Detection 3: Administrator Policy Attached to a User

**Detection name:** `AWS_Admin_Policy_Attachment`

**Goal:** Detect privilege escalation through the attachment of full administrator permissions to an IAM user.

**Logic (plain words):** alert when CloudTrail records `AttachUserPolicy` with the policy `AdministratorAccess`.

**Splunk search**
```spl
index=aws_security eventName="AttachUserPolicy" requestParameters.policyArn="*AdministratorAccess"
| table _time userIdentity.arn requestParameters.userName requestParameters.policyArn sourceIPAddress
```

**What I tested and found**

| Item | Result |
|---|---|
| Test user | `soc-test-user` |
| Events | `AttachUserPolicy` → `DetachUserPolicy` |
| Who performed the change | Root, with MFA |
| How long the admin access lasted | About 10 minutes |
| Other permissions | `AmazonS3ReadOnlyAccess` stayed attached |
| Jira ticket | `SOC-119` |

**Lesson learned:** I made this change as root, which is itself poor security practice and an activity monitored by Detection 2. In production, I would use a named administrative role with MFA and restrict root account use.

#### 📸 Evidence

> **Screenshot 3.1:** IAM user with `AdministratorAccess` attached
>
> [IAM user with AdministratorAccess attached](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/IAM%20user%20with%20AdministratorAccess%20attached.png)
>
> **Screenshot 3.2:** CloudTrail `AttachUserPolicy` and `DetachUserPolicy` events
>
> [CloudTrail AttachUserPolicy and DetachUserPolicy events](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20AttachUserPolicy%20and%20DetachUserPolicy%20events.png)
>
> **Screenshot 3.3:** Splunk detection result
>
> [Splunk detection result](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20detection%20result.png)
>
> **Screenshot 3.4:** Jira ticket `SOC-119`
>
> [Jira ticket SOC-119](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20SOC-119.png)

---

### 🟢 Detection 4: Access Key Used from Multiple IP Addresses

**Detection name:** `AWS_Suspicious_Access_Key_Detection`

**Goal:** Identify an access key being used from multiple public IP addresses, which can be a sign of credential misuse.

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

**Result:** the scheduled alert triggered. The two-network test demonstrated the detection logic; multiple IPs alone do not prove that a key was stolen.

#### 📸 Evidence

> **Screenshot 4.1:** IAM test user and access key
>
> [IAM test user and access key](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/IAM%20test%20user%20and%20access%20key.png)
>
> **Screenshot 4.2:** `sts get-caller-identity` in the AWS CLI
>
> [sts get-caller-identity in the AWS CLI](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/sts%20get-caller-identity%20in%20the%20AWS%20CLI.png)
>
> **Screenshot 4.3:** CloudTrail events from both IPs
>
> [CloudTrail events from both IPs](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20events%20from%20both%20IPs.png) · [Second IP evidence](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20events%20from%20both%20IPss.png)
>
> **Screenshot 4.4:** Splunk result showing `unique_ips=2`
>
> [Splunk result showing unique_ips=2](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20result%20showing%20unique_ips%3D2.png)
>
> **Screenshot 4.5:** Scheduled alert triggered
>
> [Scheduled alert triggered](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Scheduled%20alert%20triggeredd.png)
>
> **Screenshot 4.6:** Access key cleanup (deactivated and deleted)
>
> [Access key deactivated](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/%20Access%20key%20cleanup%20and%20deactivated.png) · [Access key deleted](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Access%20key%20cleanup%20and%20deleted.png)
>
> **Screenshot 4.7:** Jira ticket `SOC-123`
>
> [Jira ticket SOC-123](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20%60SOC-123%60.png)

---

### 🟢 Detection 5: Port Scanning (VPC Flow Logs) with Incident Response

**Detection name:** `AWS_Port_Scanning_Detection`

**Goal:** Identify a source probing multiple ports on an EC2 instance and investigate the activity.

**Logic (plain words):** alert when **one source IP sends REJECT traffic to 10 or more different destination ports on the same EC2 instance within 15 minutes**.

**Splunk search**
```spl
index=aws_security
| rex "(?<srcaddr>\d+\.\d+\.\d+\.\d+)\s+(?<dstaddr>\d+\.\d+\.\d+\.\d+)\s+(?<srcport>\d+)\s+(?<dstport>\d+)\s+(?<protocol>\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+(?<action>ACCEPT|REJECT)"
| where action="REJECT"
| bin _time span=15m
| stats dc(dstport) as unique_ports count as rejected_flows by _time srcaddr dstaddr
| where unique_ports >= 10
| sort - unique_ports
```

**Investigation**

| Item | Result |
|---|---|
| ACCEPT records | 700 |
| REJECT records | 3,818 |
| Suspicious source IP | `79.124.40.142` |
| Target | EC2 private IP (redacted) |
| Rejected flows from this IP | 38 |
| Unique destination ports probed | 38 |
| Alert executions observed | 6 |

The 38 rejected flows indicate that the recorded connection attempts were rejected by the network controls. They do not establish that every possible port or service was inaccessible through every other path.

**Threat intelligence**

| Source | Result |
|---|---|
| AbuseIPDB | Confidence score **100/100**, 5,455 reports in 90 days |
| VirusTotal | 12 malicious, 3 suspicious detections |

**Containment and verification**
1. Added **inbound NACL rule #90: Deny** for `79.124.40.142/32`.
2. Confirmed the change in CloudTrail (`CreateNetworkAclEntry`).
3. Confirmed the NACL was associated with four subnets.
4. Re-searched Splunk afterwards: **zero further traffic** from that IP in the search window.
5. Documented the investigation and response in Jira `SOC-117`.

> **Honest note:** blocking one IP is a short-term containment measure. Scanners can rotate IP addresses, and NACLs are stateless and have a limited rule count. The lasting security measure is to avoid exposing unnecessary ports and services.

#### 📸 Evidence

> **Screenshot 5.1:** VPC Flow Logs configuration
>
> [VPC Flow Logs configuration](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/VPC%20Flow%20Logs%20configuration.png)
>
> **Screenshot 5.2:** Flow logs in CloudWatch
>
> [Flow logs in CloudWatch ACCEPT](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Flow%20logs%20in%20CloudWatch.ACCEPT.png) · [Flow logs in CloudWatch REJECT](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Flow%20logs%20in%20CloudWatch%20REJECT.png)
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
> [CloudTrail CreateNetworkAclEntry verification](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20%60CreateNetworkAclEntry%60%20verification.png)
>
> **Screenshot 5.9:** Splunk showing no traffic after the block
>
> [Splunk showing no traffic after the block](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Splunk%20showing%20no%20traffic%20after%20the%20block.png)
>
> **Screenshot 5.10:** Jira ticket `SOC-117`
>
> [Jira ticket SOC-117](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Jira%20ticket%20SOC-117.png)

---

### 🟢 Detection 6: Open Security Group & S3 Block Public Access Change

This detection combines network access configuration monitoring and S3 public access protection monitoring.

**Detection names:** `AWS_Open_SSH_Security_Group` · `AWS_S3_Public_Access_Detection`

#### Part A: Security Group Open to the Internet (SSH)

**Goal:** Detect risky security group rules when they are created.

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

**How I tested it:** created `SOC-Test-SG` in `project-vpc` with SSH open to the world. It was not attached to any instance. Splunk detected it as a **High** alert. I then deleted the security group and confirmed the `DeleteSecurityGroup` event in CloudTrail.

#### Part B: S3 Block Public Access Settings Changed

**Goal:** Detect changes that remove the protection settings intended to help prevent public S3 access.

**Logic (plain words):** alert on CloudTrail `PutBucketPublicAccessBlock` when one or more protection settings are set to `false`.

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

**How I tested it:** on test bucket `soc-public-bucket-test`, set all four settings to `false` (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`). Splunk detected the change as a **High** alert, and I restored all settings afterwards.

> **Important:** this test proves that S3 public-access protection settings were changed. It does **not** prove that the bucket or its objects became publicly readable. Actual public exposure would need to be assessed separately by examining the bucket policy, ACLs, account-level settings, and effective access.

#### 📸 Evidence

> **Part A: Open security group**
>
> **Screenshot 6.1:** Test security group with SSH open to `0.0.0.0/0`
>
> [Test security group with SSH open to 0.0.0.0/0](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/Test%20security%20group%20with%20SSH%20open%20to%200.0.0.0%3A0.png)
>
> **Screenshot 6.2:** Splunk detection and High alert
>
> [Splunk detection and High alert](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/%20Splunk%20detection%20and%20High%20alert.png)
>
> **Screenshot 6.3:** `DeleteSecurityGroup` event (cleanup)
>
> [DeleteSecurityGroup event (cleanup)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/DeleteSecurityGroup%20event%20(cleanup).png)
>
> **Part B: S3 public access**
>
> **Screenshot 6.4:** S3 Block Public Access settings (turned off)
>
> [S3 Block Public Access settings (turned off)](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/S3%20Block%20Public%20Access%20settings%20(turned%20off).png)
>
> **Screenshot 6.5:** CloudTrail `PutBucketPublicAccessBlock` event
>
> [CloudTrail PutBucketPublicAccessBlock event](https://github.com/mdshadab18-cloud/AWS-cloud-security-Monitoring-and-incident-investigation/blob/main/screenshots/CloudTrail%20PutBucketPublicAccessBlock%20event.png)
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

**Detection focus:** Monitor important CloudTrail logging configuration changes.

**Events monitored:** `StopLogging` · `DeleteTrail` · `UpdateTrail`

**Goal:** Detect changes that could interrupt or weaken the logging used by security monitoring.

**Logic (plain words):** alert on logging-related events such as stopping a trail, deleting a trail, or modifying its configuration. These changes should be investigated.

**Splunk search**
```spl
index=aws_security (eventName=StopLogging OR eventName=StartLogging OR eventName=DeleteTrail OR eventName=UpdateTrail)
| table _time eventName userIdentity.type userIdentity.arn sourceIPAddress requestParameters.name errorCode
| sort - _time
```

**Implementation**
- Configured the CloudTrail trail `SOC-CloudTrail` with multi-region logging.
- Connected the trail to `SOC-CloudTrail-Logs` in CloudWatch.
- Enabled CloudTrail log file validation.
- Built Splunk searches for logging configuration events.
- Created the SNS topic `SOC-CloudTrail-Tampering-Alerts`.
- Set up a separate EventBridge-to-SNS email notification path.

**Why a separate notification path matters**

If the logging pipeline feeding Splunk is interrupted, Splunk may lose visibility into subsequent activity. A separate EventBridge → SNS notification path provides another way to receive an alert about selected CloudTrail logging-related events.

```mermaid
flowchart LR
    A["CloudTrail<br/>Management Events"] --> B["Amazon EventBridge"] --> C["Amazon SNS"] --> D["Email Notification"]
```

**Test status:** StopLogging and StartLogging events were generated and verified in Splunk. The EventBridge rule detected the tested CloudTrail logging-tampering activity and successfully sent an SNS email notification. CloudTrail logging was re-enabled after testing.

**Response scope:** The notification path sends an email; it does not automatically restore CloudTrail settings or perform containment.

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

The following completed investigations provide additional coverage beyond the main detections. Some are supporting investigations related to the major detections, rather than separate detection rules.

| # | Investigation | Work Performed |
|---|---|---|
| 1 | AWS IAM User Creation | Investigated the `CreateUser` event for `soc-test-user` and identified the Root identity responsible. |
| 2 | IAM Permission Changes | Investigated policy attachment and removal events, including `AmazonS3ReadOnlyAccess`. |
| 3 | IAM AccessDenied | Investigated a denied `iam:ListUsers` API request. |
| 4 | ACCEPT/REJECT Traffic Analysis | Analyzed VPC Flow Logs to understand accepted and rejected traffic. |
| 5 | Suspicious IP Investigation | Enriched the suspicious scanner IP using VirusTotal and AbuseIPDB. |
| 6 | NACL IP Blocking | Blocked a suspicious IP and verified the configuration through CloudTrail. |
| 7 | Splunk Forwarder Security Group | Investigated the security group configuration used for Splunk log forwarding. |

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

---

## 🧭 Alert Runbook: How an L1 Analyst Would Handle These

| Alert | First checks | Escalate to L2 if |
|---|---|---|
| Console brute force | Source IP reputation, targeted usernames, any successful login after the failures | A successful login follows the failures, or the account is privileged |
| Root login | Was it expected, source IP, MFA used, actions taken | Not expected, or MFA was not used |
| Admin policy attached | Who did it, matching change ticket, time of change | No ticket, or the actor is unusual |
| Access key, multiple IPs | Key owner, both IPs, APIs called | Calls are unusual or one IP has suspicious reputation |
| Port scan | Internal scanner or external, IP reputation, any ACCEPT records from that IP | Any accepted connection from the scanner or evidence of follow-on activity |
| Open SSH security group | Is it attached to an instance, who created it, is there a business reason | It is attached to a live instance or permits unexpected access |
| S3 public access settings changed | Which bucket, what data it holds, bucket policy and ACL, effective public access | Sensitive data or confirmed public exposure |
| CloudTrail logging tampering | Who made the change and why; verify and restore logging | Always escalate because logging visibility may have been impaired |

---

## ⚖️ Limitations & Tuning

**False positives to expect**
- *Multiple-IP key alert:* legitimate users on VPNs, mobile networks or CI systems can trigger it. In production, I would allow-list approved ranges and investigate unusual API activity.
- *Brute force:* a user mistyping a password several times can look similar at low thresholds.
- *Port scan:* internal vulnerability scanners can trigger the detection and should be identified and allow-listed where appropriate.

**Known gaps**
- This is a **small lab with one AWS account**, so thresholds are tuned for test traffic, not production volume.
- Detections run on **scheduled searches**, so there is a delay between the event and the alert.
- NACL blocking is a **manual, temporary containment measure**, not a permanent fix.
- There is no automated response or SOAR integration in this project.
- GuardDuty findings are not integrated because GuardDuty was not enabled in this lab.
- A detection firing does not automatically prove malicious intent; alerts require analyst validation and context.

---

## 🗺️ Roadmap

- 🔲 Integrate GuardDuty findings into Splunk when available.
- 🔲 Implement an automated response workflow, such as disabling a confirmed compromised access key, with suitable approval and safeguards.
- 🔲 Build and validate additional detections for IAM user and access key creation.

---

## 📁 Repository Structure

```text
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
└── screenshots/       # Evidence, with account IDs, keys and sensitive details redacted
```

---

## 💡 Skills Demonstrated

AWS IAM · CloudTrail analysis · VPC Flow Log analysis · Splunk SPL · scheduled alerting · threat intelligence enrichment · incident documentation · network containment · MITRE ATT&CK mapping · alert triage · detection tuning · CloudTrail tampering monitoring · EventBridge and SNS notifications

---

## ⚠️ Disclaimer

Built for learning in a controlled personal AWS account. Test users, keys, buckets and security groups were temporary resources and were cleaned up after testing. The scanner IP in Detection 5 was real internet traffic observed in the test environment. No credentials, account IDs or private infrastructure details are intentionally published in this repository.

---

<p align="center"><sub>Built by <a href="https://github.com/mdshadab18-cloud">MD Shadab</a> · <a href="https://www.linkedin.com/in/md-shadab-2098153b1">LinkedIn</a></sub></p>
