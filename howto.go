package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
//  HOW TO USE screen  (MANDATORY — menu item + --howto flag)
// ---------------------------------------------------------------------------

func howtoSections() []Section {
	var secs []Section
	secs = append(secs, Section{
		Title: "LEGAL & ETHICAL WARNING",
		Lines: []string{
			APPNAME + " is an offensive-security tool for AUTHORIZED testing only.",
			"Use it solely on systems and data you own or have EXPLICIT, WRITTEN",
			"permission to assess. Unauthorized access, interception, or attack is",
			"illegal in most jurisdictions (e.g. CFAA, Computer Misuse Act, GDPR).",
			"This build performs OFFLINE analysis, parsing, planning and lab",
			"generation only; it does not attack third parties. You are solely",
			"responsible for staying within the scope of your engagement and law.",
			"Keep all artifacts, hashes and credentials in your authorized vault.",
		},
	})
	steps := domainHowtoSteps()
	secs = append(secs, Section{Title: "HOW TO USE", Lines: numbered(steps)})
	secs = append(secs, Section{
		Title: "NAVIGATION",
		Lines: []string{
			"Launch with no arguments for the interactive cyan TUI.",
			"At each menu type the [NN] number of an option and press Enter.",
			"[00] exits the current menu or the program.",
			"HOW TO USE is always available from the main menu and via --howto.",
			"Every result view can be exported (txt/md/json/csv/sarif).",
			"Use --input FILE for non-interactive (CLI) analysis and export.",
		},
	})
	secs = append(secs, Section{Title: "REQUIREMENTS", Lines: domainRequirements()})
	secs = append(secs, domainHowtoNotes()...)
	secs = append(secs, Section{
		Title: "EXPORT & REPORTING",
		Lines: []string{
			"Formats: txt (console report), md (Markdown), json (machine),",
			"csv (spreadsheet), sarif (SARIF 2.1.0 for CI/code-scanning).",
			"Findings carry MITRE ATT&CK technique IDs and an A+..F grade.",
			"Example: --input data --format sarif --output report.sarif",
		},
	})
	return secs
}

func printHowto() {
	clear()
	banner()
	fmt.Println("  " + col("⬡ HOW TO USE — "+APPNAME, CY+B))
	fmt.Println()
	renderSections(howtoSections())
}

func domainDemoResult() AnalysisResult {
	demo := strings.Join([]string{
		"$krb5asrep$23$svc_backup@CORP.LOCAL:AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
		"$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01.corp.local:1433*$0123456789abcdef0123456789abcdef$0123456789abcdef0123456789abcdef0123456789abcdef",
		"$krb5tgs$18$app_web$CORP.LOCAL$*HTTP/web.corp.local*$0123456789abcdef0123456789abcdef$0123456789abcdef",
		"dn: CN=svc_backup,OU=Service,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: svc_backup",
		"userAccountControl: 4194304",
		"",
		"dn: CN=svc_sql,OU=Service,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: svc_sql",
		"servicePrincipalName: MSSQLSvc/sql01.corp.local:1433",
		"userAccountControl: 512",
	}, "\n")
	res := analyzeKerberos(demo, "demo-kerberos")
	res.Notes = append(res.Notes, "Demo mixes synthetic hashcat lines with LDIF roast flags; no KDC was contacted.")
	res.Notes = append(res.Notes, "hashcat: mode 18200 (AS-REP RC4), 13100 (TGS RC4), 19700 (TGS AES256).")
	return res
}

func domainHowtoSteps() []string {
	return []string{
		"Collect hashes: Rubeus asreproast/kerberoast, Impacket GetNPUsers/GetUserSPNs, or a raw hash file.",
		"Optionally include an LDIF/CSV of users with uAC + SPN attributes (DONT_REQ_PREAUTH, servicePrincipalName).",
		"Run OKerberang --input FILE to classify hashes and roastable accounts (offline; no KDC contact).",
		"Review AS-REP (T1558.004) and TGS (T1558.003) findings; prioritize RC4 (etype 23) and user-owned SPNs.",
		"Use the catalog / etype explainer to map each hash to hashcat mode and crack-difficulty notes.",
		"Export hashcat-ready material (raw lines already in hashcat format) and crack offline in the lab.",
		"Plan delegation follow-ups: unconstrained / constrained / resource-based (S4U2Self + S4U2Proxy) paths.",
		"If Pass-the-Ticket (T1550.003) is in scope, document ticket reuse separately — this tool only classifies.",
		"Remediate: enable preauth, gMSA for services, disable RC4, long random passwords, tighten delegation.",
		"Hand findings to blue team with Windows event IDs (4768/4769/4771) and MITRE IDs from the report.",
	}
}

func domainRequirements() []string {
	return []string{
		"Offline hash dump and/or LDIF/CSV — no live KDC access required by this tool.",
		"Authorization to assess the AD domain's Kerberos posture.",
		"Optional: hashcat/john in the lab for offline cracking of exported hashes.",
	}
}

func domainHowtoNotes() []Section {
	return []Section{
		{Title: "HASHCAT MODES", Lines: []string{
			"18200  $krb5asrep$23$   AS-REP roast (RC4)",
			"19800  $krb5asrep$18$   AS-REP roast (AES256)",
			"13100  $krb5tgs$23$     Kerberoast TGS (RC4)",
			"19600  $krb5tgs$17$     Kerberoast TGS (AES128)",
			"19700  $krb5tgs$18$     Kerberoast TGS (AES256)",
			"7500   $krb5pa$23$      Preauth timestamp (RC4)",
			"19900  $krb5pa$18$      Preauth timestamp (AES256)",
		}},
		{Title: "UAC / ACCOUNT FLAGS", Lines: []string{
			"DONT_REQ_PREAUTH = 0x00400000 (4194304) — AS-REP roastable when set.",
			"TRUSTED_FOR_DELEGATION = 0x00080000 — unconstrained delegation (high risk).",
			"TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000 — constrained (S4U2Proxy) enabled.",
			"NOT_DELEGATED = 0x00100000 — account is sensitive and cannot be delegated.",
			"Use LDIF userAccountControl + msDS-AllowedToDelegateTo for path planning.",
		}},
		{Title: "DELEGATION PATH NOTES (S4U2Self / S4U2Proxy)", Lines: []string{
			"S4U2Self: a trusted service obtains a TGS to itself on behalf of a user.",
			"S4U2Proxy: that service then requests a TGS to a front-end SPN (constrained).",
			"Resource-Based Constrained Delegation (RBCD): msDS-AllowedToActOnBehalfOfOtherIdentity.",
			"Unconstrained delegation stores forwardable TGTs — combine with coercion (T1187) planning.",
			"OKerberang does not live-abuse S4U; use catalog notes to prioritize offline review.",
			"Correlate roastable service hashes with BloodHound edges (AllowedToDelegate, etc.).",
		}},
		{Title: "DETECTION GUIDANCE", Lines: detectionGuidanceLines()},
		mitreKerberosCatalogSection(),
	}
}

func detectionGuidanceLines() []string {
	return []string{
		"4768 (TGT requested) with Preauth Type = 0 → likely AS-REP roast attempt (T1558.004).",
		"4768 spikes for many users from one host → AS-REP enumeration / spraying adjacent activity.",
		"4769 (TGS requested) volume spikes, especially RC4 etype=0x17 → Kerberoast (T1558.003).",
		"4769 for unusual SPNs (MSSQLSvc/HTTP/Exchange) from non-app hosts → prioritize triage.",
		"4771 (Kerberos pre-auth failed) bursts → password spray / brute against preauth accounts.",
		"Ticket encryption type anomalies (RC4 when AES is mandated) → weak etype policy or attack.",
		"Pass-the-Ticket (T1550.003): 4769 without matching interactive logon; odd workstation names.",
		"Forced auth / coercion (T1187): sudden machine auth to attacker-controlled listener.",
		"Baseline per-user TGS request volume; alert on deviation + RC4 combination.",
		"Monitor krbtgt password age; dual-reset after suspected Golden Ticket (T1558.001).",
		"Alert on TGS without prior TGT for Silver Ticket (T1558.002) hunting hypotheses.",
		"Export SIEM queries with account, SPN, Ticket Encryption Type, and Client Address fields.",
	}
}

func domainCatalogSections() []Section {
	modes := []string{
		"18200 AS-REP RC4          ($krb5asrep$23$)",
		"19800 AS-REP AES256       ($krb5asrep$18$)",
		"13100 TGS RC4             ($krb5tgs$23$)",
		"19600 TGS AES128          ($krb5tgs$17$)",
		"19700 TGS AES256          ($krb5tgs$18$)",
		"7500  PA RC4              ($krb5pa$23$)",
		"19900 PA AES256           ($krb5pa$18$)",
	}
	return []Section{
		krbNotesSection(),
		mitreKerberosCatalogSection(),
		{Title: "KERBEROS ETYPES (roastability)", Lines: etypeCatalogLines()},
		{Title: "HASHCAT MODES", Lines: modes},
		{Title: "HIGH-VALUE SPN PREFIXES", Lines: []string{
			"MSSQLSvc / HTTP / HTTPS / exchange* / TERMSRV / WSMAN / LDAP (user-owned)",
			"Prefer user accounts with SPNs over MACHINE$ accounts for roast priority.",
			"gMSA-backed SPNs are usually impractical to crack (120-char random).",
		}},
		{Title: "DETECTION QUICK REF", Lines: detectionGuidanceLines()},
	}
}

func domainMenuItems() []MenuItem {
	return []MenuItem{
		{Label: "Classify a single hash line", Action: actionKrbClassify},
		{Label: "Explain an etype", Action: actionEtype},
		{Label: "SPN risk classifier", Action: actionSPN},
	}
}
