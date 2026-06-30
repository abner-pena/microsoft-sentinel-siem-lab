# Microsoft Sentinel SIEM Lab

End-to-end Microsoft Sentinel deployment in Azure — log ingestion, KQL threat detection queries, and analytic rules for identity-based attacks. Built to demonstrate real SOC/security operations skills for IAM and Cloud Security roles.

---

## What's Built

| Component | Details |
|---|---|
| Microsoft Sentinel workspace | Connected to Entra ID, Azure Activity, and Security Events |
| Data connectors | Entra ID Sign-In Logs, Audit Logs, Azure Activity |
| KQL detection queries | 4 production-ready queries for identity threats |
| Analytic rules | Scheduled alerts wired to the KQL queries |
| Incident workflow | Triage, assign, investigate, close |

---

## KQL Detection Queries

| File | Detects |
|---|---|
| `failed-signin-detection.kql` | Brute force / credential stuffing — >10 failures in 1 hour per account |
| `impossible-travel-detection.kql` | Sign-ins from 2+ countries within 1 hour — stolen credentials indicator |
| `privileged-account-activity.kql` | All actions taken by admin accounts — privilege abuse monitoring |
| `new-admin-role-assignment.kql` | Any new Global/Security/Privileged Admin role granted — immediate alert |

---

## Lab Setup

### Prerequisites
- Azure subscription (free tier works for the workspace — Sentinel is pay-per-GB)
- Entra ID tenant with at least 2 test users
- Contributor access on the subscription

---

### Step 1: Deploy Log Analytics Workspace

```bash
# Via Azure CLI
az group create --name rg-sentinel-lab --location eastus

az monitor log-analytics workspace create \
  --resource-group rg-sentinel-lab \
  --workspace-name law-sentinel-lab \
  --location eastus
```

Or via Portal: **Azure Monitor → Log Analytics workspaces → Create**

---

### Step 2: Enable Microsoft Sentinel

1. Search for **Microsoft Sentinel** in the portal
2. Click **+ Create** → select the workspace created above
3. Click **Add Microsoft Sentinel**

---

### Step 3: Connect Data Sources

Go to **Sentinel → Data connectors** and enable:

**Entra ID (Azure Active Directory)**
1. Search "Microsoft Entra ID" → Open connector page → Connect
2. Enable: ✅ Sign-in Logs ✅ Audit Logs ✅ Non-Interactive Sign-in Logs

**Azure Activity**
1. Search "Azure Activity" → Open connector
2. Connect your subscription

**Security Events via AMA** (optional, for Windows VM logs)
1. Search "Windows Security Events via AMA"
2. Follow the data collection rule wizard

Wait 15-20 minutes for logs to start flowing. Verify in **Logs** with:
```kql
SigninLogs | take 10
AuditLogs  | take 10
```

---

### Step 4: Run Detection Queries

Navigate to **Sentinel → Logs** and paste each query from `kql/`:

```kql
// Test: failed sign-in detection
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"
| summarize FailedAttempts = count() by UserPrincipalName
| where FailedAttempts > 5
| order by FailedAttempts desc
```

To simulate a detection:
1. Intentionally fail logins 10+ times on a test account
2. Run `failed-signin-detection.kql` — your test account should appear

---

### Step 5: Create Analytic Rules (Scheduled Alerts)

Turn queries into active alerts:

1. **Sentinel → Analytics → + Create → Scheduled query rule**
2. Configure each rule:

| Rule | Query | Run every | Lookup | Alert threshold |
|---|---|---|---|---|
| Failed Sign-In Brute Force | `failed-signin-detection.kql` | 1 hour | 1 hour | > 0 results |
| Impossible Travel | `impossible-travel-detection.kql` | 1 hour | 1 hour | > 0 results |
| New Admin Role Assigned | `new-admin-role-assignment.kql` | 5 minutes | 5 minutes | > 0 results |

3. Set **Alert enrichment** → Entity mapping:
   - Account: `UserPrincipalName`
   - IP: `IPAddress`

4. Set **Incident settings** → Enable incident creation

---

### Step 6: Investigate an Incident

When a rule fires:
1. Go to **Sentinel → Incidents**
2. Click the incident → **Investigate**
3. Use the investigation graph to trace the account, IPs, and related activity
4. Add comments, assign severity, set status
5. Close with classification: True Positive / False Positive / Benign

---

## Architecture

```
Entra ID Sign-In Logs ─┐
Entra ID Audit Logs   ─┼──→ Log Analytics Workspace ──→ Microsoft Sentinel
Azure Activity Logs   ─┘          (law-sentinel-lab)         │
                                                              ├── KQL Analytic Rules
                                                              ├── Incidents
                                                              └── Investigation Graph
```

---

## Key Concepts Demonstrated

- **SIEM deployment** from scratch in Azure
- **Log ingestion** from identity (Entra ID) and cloud (Azure Activity) sources
- **KQL (Kusto Query Language)** for threat detection
- **Identity-based attack patterns**: brute force, impossible travel, privilege escalation
- **Incident triage workflow**: detection → investigation → classification → closure
- **Alert tuning**: threshold-based rules to reduce false positives

---

## Technologies

- Microsoft Sentinel
- Log Analytics Workspace
- Microsoft Entra ID (Azure AD)
- KQL (Kusto Query Language)
- Azure Monitor
- Azure Resource Manager (ARM)
