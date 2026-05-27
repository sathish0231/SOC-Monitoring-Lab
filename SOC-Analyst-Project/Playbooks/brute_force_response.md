# 🛡️ Incident Response Playbook: Brute Force Attack
**MITRE ATT&CK:** T1110 – Brute Force  
**Severity:** High  
**Author:** Cipherkrish69x  

---

## 📋 Overview
A brute force attack involves repeated login attempts to guess credentials for SSH, RDP, web apps, or VPNs. This playbook guides the SOC analyst through detection, containment, and recovery.

---

## 🔍 Phase 1: Detection & Triage (0–15 mins)

### Confirm the Alert
- [ ] Open Kibana → check the `brute_force.yml` Sigma rule alert
- [ ] Verify: Is the source IP external or internal?
- [ ] Check: How many failed attempts? Over what time period?
- [ ] Check: Was any login **successful** after the failures? → **Critical escalation**

### Collect Key IOCs
```
Source IP:       ___________________
Target Host:     ___________________
Targeted User:   ___________________
Time Window:     ___________________
Total Attempts:  ___________________
Successful?      YES / NO
```

### Quick Threat Intel
```bash
# Check IP reputation
curl https://api.abuseipdb.com/api/v2/check?ipAddress=<SRC_IP> \
  -H "Key: YOUR_ABUSEIPDB_KEY"

# Whois lookup
whois <SRC_IP>
```

---

## 🔒 Phase 2: Containment (15–30 mins)

### Block the Attacker IP
```bash
# Linux (iptables)
sudo iptables -A INPUT -s <SRC_IP> -j DROP
sudo iptables-save > /etc/iptables/rules.v4

# Or use the project's automation script:
bash block_ip.sh <SRC_IP>
```

### Lock Targeted Account (if compromised)
```bash
# Linux: lock user account
sudo passwd -l <USERNAME>

# Windows (PowerShell)
Disable-ADAccount -Identity <USERNAME>
```

### Isolate Host (if successful breach)
- [ ] Remove host from network segment
- [ ] Take memory snapshot if possible
- [ ] Preserve logs before any remediation

---

## 🔎 Phase 3: Investigation (30–60 mins)

### Check for Successful Logins
```bash
# Linux - check auth.log
grep "Accepted" /var/log/auth.log | grep <SRC_IP>

# Elasticsearch query in Kibana Dev Tools:
GET filebeat-*/_search
{
  "query": {
    "bool": {
      "must": [
        {"match": {"source.ip": "<SRC_IP>"}},
        {"match": {"event.outcome": "success"}}
      ]
    }
  }
}
```

### Check for Persistence (if breached)
- [ ] New user accounts created?
- [ ] SSH authorized_keys modified?
- [ ] Cron jobs added?
- [ ] New services installed?

```bash
# Check recently added users
awk -F: '$3 >= 1000' /etc/passwd

# Check authorized keys
cat ~/.ssh/authorized_keys

# Check cron
crontab -l; ls /etc/cron*
```

---

## 🧹 Phase 4: Eradication & Recovery

- [ ] Remove attacker's access (delete keys, disable accounts)
- [ ] Patch/update the targeted service
- [ ] Enable MFA on the targeted service
- [ ] Implement account lockout policy (e.g., 5 attempts → 15min lockout)
- [ ] Rotate credentials for the targeted account
- [ ] Re-enable host after confirming clean state

---

## 📊 Phase 5: Post-Incident

- [ ] Document timeline in TheHive case
- [ ] Submit attacker IP to AbuseIPDB
- [ ] Update Sigma rule if new detection gap found
- [ ] Brief stakeholders if data was accessed
- [ ] Run lessons-learned meeting within 48h

---

## ⏱️ SLA Targets
| Severity | Containment | Eradication | Recovery |
|----------|-------------|-------------|----------|
| Critical | 15 min      | 2 hrs       | 4 hrs    |
| High     | 30 min      | 4 hrs       | 8 hrs    |
| Medium   | 2 hrs       | 24 hrs      | 48 hrs   |
