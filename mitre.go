package main

import (
	"fmt"
	"sort"
)

// ---------------------------------------------------------------------------
//  MITRE reference table (subset relevant to Batch-3 offensive tooling)
// ---------------------------------------------------------------------------

var mitreTable = map[string]string{
	"T1027":     "Obfuscated Files or Information",
	"T1027.009": "Embedded Payloads",
	"T1027.010": "Command Obfuscation",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.001": "PowerShell",
	"T1059.003": "Windows Command Shell",
	"T1059.004": "Unix Shell",
	"T1059.005": "Visual Basic",
	"T1059.006": "Python",
	"T1059.007": "JavaScript",
	"T1105":     "Ingress Tool Transfer",
	"T1090":     "Proxy",
	"T1087":     "Account Discovery",
	"T1087.002": "Domain Account Discovery",
	"T1110":     "Brute Force",
	"T1110.003": "Password Spraying",
	"T1134":     "Access Token Manipulation",
	"T1134.001": "Token Impersonation/Theft",
	"T1134.002": "Create Process with Token",
	"T1134.005": "SID-History Injection",
	"T1135":     "Network Share Discovery",
	"T1548":     "Abuse Elevation Control Mechanism",
	"T1548.002": "Bypass User Account Control",
	"T1548.003": "Sudo and Sudo Caching",
	"T1558":     "Steal or Forge Kerberos Tickets",
	"T1558.001": "Golden Ticket",
	"T1558.002": "Silver Ticket",
	"T1558.003": "Kerberoasting",
	"T1558.004": "AS-REP Roasting",
	"T1550":     "Use Alternate Authentication Material",
	"T1550.003": "Pass the Ticket",
	"T1187":     "Forced Authentication",
	"T1557":     "Adversary-in-the-Middle",
	"T1557.001": "LLMNR/NBT-NS Poisoning and SMB Relay",
	"T1207":     "Rogue Domain Controller",
	"T1484":     "Domain or Tenant Policy Modification",
	"T1484.001": "Group Policy Modification",
	"T1098":     "Account Manipulation",
	"T1078.002": "Domain Accounts",
	"T1611":     "Escape to Host",
	"T1210":     "Exploitation of Remote Services",
	"T1021":     "Remote Services",
	"T1021.002": "SMB/Windows Admin Shares",
	"T1069":     "Permission Groups Discovery",
	"T1482":     "Domain Trust Discovery",
	"T1078":     "Valid Accounts",
	"T1003":     "OS Credential Dumping",
	"TA0001":    "Initial Access",
	"TA0002":    "Execution",
	"TA0003":    "Persistence",
	"TA0004":    "Privilege Escalation",
	"TA0005":    "Defense Evasion",
	"TA0006":    "Credential Access",
	"TA0007":    "Discovery",
	"TA0008":    "Lateral Movement",
	"TA0010":    "Exfiltration",
	"TA0011":    "Command and Control",
}

func mitreName(id string) string {
	if n, ok := mitreTable[id]; ok {
		return n
	}
	return "technique"
}

// mitreKerberosNotes expands ATT&CK IDs that matter for offline Kerberos
// roast / ticket / delegation analysis planning (authorized assessments).
var mitreKerberosNotes = map[string][]string{
	"T1558": {
		"Parent technique: steal or forge Kerberos tickets (TGT/TGS).",
		"OKerberang focuses on offline hash classification under this family.",
		"Correlate findings with ticket lifetime, etype policy, and account UAC.",
	},
	"T1558.001": {
		"Golden Ticket: forged TGT using krbtgt hash (offline forging labs).",
		"Not roasted here — flag only when planning post-compromise ticket abuse.",
		"Detection: anomalous TGT lifetime, SIDHistory, missing PAC validation.",
	},
	"T1558.002": {
		"Silver Ticket: forged TGS using a service account hash.",
		"Often follows successful Kerberoast of a high-value SPN.",
		"Detection: TGS without prior TGT, mismatched PAC / service keys.",
	},
	"T1558.003": {
		"Kerberoasting: request TGS for SPN-bearing accounts, crack offline.",
		"Hash formats: $krb5tgs$23$ (RC4), $krb5tgs$17$/$18$ (AES).",
		"Prioritize user-owned SPNs over machine accounts; prefer RC4 etype.",
		"Remediation: gMSA, long random passwords, disable RC4, monitor 4769.",
	},
	"T1558.004": {
		"AS-REP Roasting: accounts with DONT_REQ_PREAUTH (UAC 0x400000).",
		"Hash format: $krb5asrep$23$ / $krb5asrep$18$ — crack offline.",
		"Detection: 4768 with Preauth Type = 0; remediate by enabling preauth.",
	},
	"T1550.003": {
		"Pass-the-Ticket: reuse stolen/forged TGT or TGS in the lab scope.",
		"Planning note only — OKerberang does not inject tickets into LSASS.",
		"Detection: 4769 from unusual hosts; ticket encryption mismatches.",
	},
	"T1187": {
		"Forced Authentication: coerce a host to authenticate (e.g. PrinterBug,",
		"PetitPotam-class planning) then capture material for offline analysis.",
		"Often chained with relay or Kerberos coercion paths into roastable SPNs.",
	},
	"T1557.001": {
		"LLMNR/NBT-NS poisoning can yield Net-NTLM; sometimes chained to",
		"Kerberos abuse planning when relay/unconstrained delegation is present.",
	},
	"TA0006": {
		"Credential Access tactic — parent for roast and ticket-theft techniques.",
	},
	"TA0008": {
		"Lateral Movement — Pass-the-Ticket and service-ticket reuse land here.",
	},
}

func mitreKerberosBlurb(id string) []string {
	if notes, ok := mitreKerberosNotes[id]; ok {
		return notes
	}
	if n, ok := mitreTable[id]; ok {
		return []string{id + " — " + n}
	}
	return []string{id + " — (no local notes)"}
}

func mitreKerberosCatalogSection() Section {
	ids := []string{
		"T1558", "T1558.001", "T1558.002", "T1558.003", "T1558.004",
		"T1550.003", "T1187", "T1557.001",
	}
	var lines []string
	for _, id := range ids {
		name := mitreName(id)
		lines = append(lines, fmt.Sprintf("%s  %s", id, name))
		for _, note := range mitreKerberosNotes[id] {
			lines = append(lines, "  · "+note)
		}
	}
	return Section{Title: "MITRE ATT&CK — KERBEROS FAMILY", Lines: lines}
}

// mitreTally counts technique IDs across findings.
func mitreTally(fs []Finding) map[string]int {
	t := map[string]int{}
	for _, f := range fs {
		for _, m := range f.Mitre {
			t[m]++
		}
	}
	return t
}

func topMitre(fs []Finding, n int) []string {
	t := mitreTally(fs)
	type kv struct {
		k string
		v int
	}
	var arr []kv
	for k, v := range t {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	var out []string
	for i, e := range arr {
		if i >= n {
			break
		}
		out = append(out, fmt.Sprintf("%s x%d (%s)", e.k, e.v, mitreName(e.k)))
	}
	return out
}

// ============================================================================
//  DOMAIN ENGINE — OKerberang : Kerberos AS-REP / Kerberoast Analyzer
//  Parses offline Kerberos tickets/hashes, extracts AS-REP roast and
//  Kerberoast material, exports hashcat formats, analyzes SPNs. MITRE T1558
// ============================================================================

var MITRE_PRIMARY = "T1558"

var MITRE_TAGS = []string{"T1558", "T1558.001", "T1558.002", "T1558.003", "T1558.004", "T1550.003", "T1187", "TA0006", "TA0008"}
