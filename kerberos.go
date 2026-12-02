package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type krbHash struct {
	Kind   string // asrep | tgs | pa
	Etype  int
	User   string
	Realm  string
	SPN    string
	Raw    string
	HCMode string
	LineNo int
}

var etypeName = map[int]string{
	1:  "des-cbc-crc",
	2:  "des-cbc-md4",
	3:  "des-cbc-md5",
	5:  "des3-cbc-md5",
	7:  "des3-cbc-sha1",
	16: "des3-cbc-sha1-kd",
	17: "aes128-cts-hmac-sha1-96",
	18: "aes256-cts-hmac-sha1-96",
	19: "aes128-cts-hmac-sha256-128",
	20: "aes256-cts-hmac-sha384-192",
	23: "rc4-hmac",
	24: "rc4-hmac-exp",
	25: "camellia128-cts-cmac",
	26: "camellia256-cts-cmac",
}

// etypeDetail holds roastability / crack-difficulty notes for operators.
type etypeDetail struct {
	Name       string
	Family     string // des | 3des | aes | rc4 | camellia | other
	Roastable  string // yes | limited | n/a
	CrackDiff  string // trivial | easy | moderate | hard | very-hard
	HashcatTip string
	PolicyNote string
}

var etypeDetails = map[int]etypeDetail{
	1: {
		Name: "des-cbc-crc", Family: "des", Roastable: "yes", CrackDiff: "trivial",
		HashcatTip: "Legacy DES — treat any occurrence as critical misconfiguration.",
		PolicyNote: "Disable DES entirely (msDS-SupportedEncryptionTypes / KDC policy).",
	},
	3: {
		Name: "des-cbc-md5", Family: "des", Roastable: "yes", CrackDiff: "trivial",
		HashcatTip: "DES-CBC-MD5 tickets crack instantly on modern GPUs.",
		PolicyNote: "Remove DES from domain-supported etypes; audit legacy apps.",
	},
	17: {
		Name: "aes128-cts-hmac-sha1-96", Family: "aes", Roastable: "yes", CrackDiff: "hard",
		HashcatTip: "hashcat 19600 (TGS AES128); still viable if password is weak/short.",
		PolicyNote: "Acceptable when paired with long random / gMSA passwords.",
	},
	18: {
		Name: "aes256-cts-hmac-sha1-96", Family: "aes", Roastable: "yes", CrackDiff: "very-hard",
		HashcatTip: "hashcat 19700 (TGS) / 19800 (AS-REP); prioritize wordlists + rules.",
		PolicyNote: "Preferred etype domain-wide; enforce AES256 where possible.",
	},
	19: {
		Name: "aes128-cts-hmac-sha256-128", Family: "aes", Roastable: "limited", CrackDiff: "very-hard",
		HashcatTip: "Newer AES-SHA2 profile; tooling support varies — note for inventory.",
		PolicyNote: "Track alongside classic AES128/256 in SupportedEncryptionTypes.",
	},
	20: {
		Name: "aes256-cts-hmac-sha384-192", Family: "aes", Roastable: "limited", CrackDiff: "very-hard",
		HashcatTip: "Newer AES-SHA2 profile; treat like AES256 for planning.",
		PolicyNote: "Modern clients/KDCs; still require strong service passwords.",
	},
	23: {
		Name: "rc4-hmac", Family: "rc4", Roastable: "yes", CrackDiff: "easy",
		HashcatTip: "hashcat 13100 (TGS) / 18200 (AS-REP) / 7500 (PA) — GPU-friendly.",
		PolicyNote: "Disable RC4_HMAC in domain policy; force AES for all principals.",
	},
	24: {
		Name: "rc4-hmac-exp", Family: "rc4", Roastable: "yes", CrackDiff: "easy",
		HashcatTip: "Export-grade RC4 — weaker than 23; escalate severity if seen.",
		PolicyNote: "Never allow export RC4; remove from SupportedEncryptionTypes.",
	},
	25: {
		Name: "camellia128-cts-cmac", Family: "camellia", Roastable: "limited", CrackDiff: "hard",
		HashcatTip: "Rare in AD; inventory only unless lab tooling supports it.",
		PolicyNote: "Unusual on Windows KDCs — verify interoperability needs.",
	},
	26: {
		Name: "camellia256-cts-cmac", Family: "camellia", Roastable: "limited", CrackDiff: "very-hard",
		HashcatTip: "Rare in AD; note presence for crypto-inventory reports.",
		PolicyNote: "Prefer AES256 on Windows domains unless Camellia is required.",
	},
}

func lookupEtype(e int) (string, etypeDetail, bool) {
	name, ok := etypeName[e]
	if !ok {
		return "", etypeDetail{}, false
	}
	if d, ok2 := etypeDetails[e]; ok2 {
		return name, d, true
	}
	return name, etypeDetail{Name: name, Family: "other", Roastable: "n/a", CrackDiff: "unknown",
		HashcatTip: "No local crack notes for this etype.",
		PolicyNote: "Document and research before recommending policy changes.",
	}, true
}

func etypeRoastHint(e int) string {
	_, d, ok := lookupEtype(e)
	if !ok {
		return "unknown etype"
	}
	return fmt.Sprintf("family=%s roastable=%s crack=%s", d.Family, d.Roastable, d.CrackDiff)
}

func etypeCatalogLines() []string {
	keys := make([]int, 0, len(etypeName))
	for k := range etypeName {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var lines []string
	for _, k := range keys {
		name := etypeName[k]
		if d, ok := etypeDetails[k]; ok {
			lines = append(lines, fmt.Sprintf("%2d  %-32s  [%s] roast=%s crack=%s",
				k, name, d.Family, d.Roastable, d.CrackDiff))
			lines = append(lines, "    tip: "+d.HashcatTip)
		} else {
			lines = append(lines, fmt.Sprintf("%2d  %s", k, name))
		}
	}
	return lines
}

func parseKrbLine(line string, ln int) *krbHash {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}
	patterns := []struct {
		kind, mode                          string
		re                                  *regexp.Regexp
		etypeIdx, userIdx, realmIdx, spnIdx int
	}{
		{"asrep", "18200", regexp.MustCompile(`(?i)^\$krb5asrep\$23\$([^@]+)@([^:]+):(.+)$`), 23, 1, 2, -1},
		{"asrep", "18200", regexp.MustCompile(`(?i)^\$krb5asrep\$(\d+)\$([^@]+)@([^:]+):(.+)$`), -1, 2, 3, -1},
		{"tgs", "13100", regexp.MustCompile(`(?i)^\$krb5tgs\$23\$\*?([^**$]+)\$([^$*]+)\$\*([^*]+)\*\$([0-9a-fA-F]+)\$(.+)$`), 23, 1, 2, 3},
		{"tgs", "13100", regexp.MustCompile(`(?i)^\$krb5tgs\$23\$.+`), 23, -1, -1, -1},
		{"tgs", "19700", regexp.MustCompile(`(?i)^\$krb5tgs\$18\$`), 18, -1, -1, -1},
		{"tgs", "19600", regexp.MustCompile(`(?i)^\$krb5tgs\$17\$`), 17, -1, -1, -1},
		{"pa", "7500", regexp.MustCompile(`(?i)^\$krb5pa\$23\$`), 23, -1, -1, -1},
		{"pa", "19900", regexp.MustCompile(`(?i)^\$krb5pa\$18\$`), 18, -1, -1, -1},
	}
	for _, p := range patterns {
		if !p.re.MatchString(line) {
			continue
		}
		h := &krbHash{Kind: p.kind, HCMode: p.mode, Raw: line, LineNo: ln, Etype: p.etypeIdx}
		m := p.re.FindStringSubmatch(line)
		if p.etypeIdx < 0 && len(m) > 1 {
			h.Etype = atoiOr(m[1], 0)
		}
		if p.userIdx > 0 && p.userIdx < len(m) {
			h.User = m[p.userIdx]
		}
		if p.realmIdx > 0 && p.realmIdx < len(m) {
			h.Realm = m[p.realmIdx]
		}
		if p.spnIdx > 0 && p.spnIdx < len(m) {
			h.SPN = m[p.spnIdx]
		}
		// fallback loose parse
		if h.User == "" {
			if mm := regexp.MustCompile(`(?i)\$krb5(?:asrep|tgs|pa)\$\d+\$\*?([^$*@]+)@?([^$*]*)`).FindStringSubmatch(line); len(mm) > 1 {
				h.User = mm[1]
				if len(mm) > 2 {
					h.Realm = strings.Trim(mm[2], "$")
				}
			}
		}
		if h.SPN == "" && p.kind == "tgs" {
			if mm := regexp.MustCompile(`\*([^*]+)\*`).FindStringSubmatch(line); len(mm) > 1 {
				h.SPN = mm[1]
			}
		}
		return h
	}
	return nil
}

type spnInfo struct {
	SPN     string
	Service string
	Host    string
	Risk    string
	Note    string
}

func classifySPN(spn string) spnInfo {
	info := spnInfo{SPN: spn, Risk: SevMed, Note: "Kerberoastable service ticket hash."}
	parts := strings.SplitN(spn, "/", 2)
	if len(parts) > 0 {
		info.Service = parts[0]
	}
	if len(parts) > 1 {
		info.Host = parts[1]
	}
	switch strings.ToLower(info.Service) {
	case "http", "https":
		info.Risk = SevHigh
		info.Note = "Web SPN — often tied to a user/service account with a crackable password."
	case "mssqlsvc", "msolapsvc", "msolapdisco.3":
		info.Risk = SevHigh
		info.Note = "SQL SPN — frequently high-value; cracked hash may yield DB admin."
	case "cifs", "host", "ldap", "dns", "gc":
		info.Risk = SevMed
		info.Note = "Machine-class SPN — usually long random password; lower roast value."
	case "exchange", "exchangemdb", "exchangeservices":
		info.Risk = SevHigh
		info.Note = "Exchange SPN — high-value mailbox / domain exposure."
	case "termsrv", "wsman":
		info.Risk = SevMed
		info.Note = "Remote access SPN."
	default:
		if info.Service != "" && !strings.Contains(strings.ToLower(info.Host), "$") {
			info.Risk = SevHigh
			info.Note = "Non-machine SPN — prioritize for offline cracking."
		}
	}
	return info
}

func analyzeKerberos(text, target string) AnalysisResult {
	res := AnalysisResult{Target: target, Tool: APPNAME, Stats: map[string]string{}}
	var findings []Finding
	var hashes []*krbHash
	for i, line := range strings.Split(text, "\n") {
		if h := parseKrbLine(line, i+1); h != nil {
			hashes = append(hashes, h)
		}
	}
	// also parse LDIF for roastable flags
	if strings.Contains(text, "userAccountControl") || strings.Contains(text, "servicePrincipalName") {
		findings = append(findings, analyzeLDIFRoast(text)...)
	}
	asrep, tgs, pa := 0, 0, 0
	rc4 := 0
	for i, h := range hashes {
		switch h.Kind {
		case "asrep":
			asrep++
			sev := SevHigh
			if h.Etype == 23 {
				sev = SevCrit
				rc4++
			}
			findings = append(findings, Finding{
				ID: fmt.Sprintf("KRB-ASREP-%03d", i+1), Title: "AS-REP roastable hash: " + nz(h.User, "?"),
				Severity: sev, Category: "asrep",
				Detail:   fmt.Sprintf("etype=%d (%s) realm=%s hashcat=%s", h.Etype, etypeName[h.Etype], h.Realm, h.HCMode),
				Evidence: preview(h.Raw, 100), Remediation: "Enable Kerberos pre-authentication (unset DONT_REQ_PREAUTH); reset password; monitor 4768.",
				Mitre: []string{"T1558.004"}, Score: sevWeight(sev),
			})
		case "tgs":
			tgs++
			spn := classifySPN(h.SPN)
			sev := spn.Risk
			if h.Etype == 23 {
				rc4++
				if sevRank(sev) < sevRank(SevHigh) {
					sev = SevHigh
				}
			}
			findings = append(findings, Finding{
				ID: fmt.Sprintf("KRB-TGS-%03d", i+1), Title: "Kerberoastable TGS: " + nz(h.SPN, nz(h.User, "?")),
				Severity: sev, Category: "kerberoast",
				Detail:   fmt.Sprintf("%s etype=%d (%s) user=%s hashcat=%s", spn.Note, h.Etype, etypeName[h.Etype], h.User, h.HCMode),
				Evidence: preview(h.Raw, 100), Remediation: "Use long random passwords on service accounts; prefer gMSA; disable RC4; monitor 4769.",
				Mitre: []string{"T1558.003"}, Score: sevWeight(sev),
			})
		case "pa":
			pa++
			findings = append(findings, Finding{
				ID: fmt.Sprintf("KRB-PA-%03d", i+1), Title: "Kerberos PA-ENC-TIMESTAMP hash",
				Severity: SevMed, Category: "preauth",
				Detail:   "Offline crackable preauth timestamp (etype " + strconv.Itoa(h.Etype) + ").",
				Evidence: preview(h.Raw, 80), Remediation: "Strong user passwords; detect spray via 4771.",
				Mitre: []string{"T1558"}, Score: sevWeight(SevMed),
			})
		}
	}
	if rc4 > 0 {
		findings = append(findings, Finding{
			ID: "KRB-RC4-001", Title: "RC4 (etype 23) tickets present", Severity: SevHigh,
			Category: "etype", Detail: fmt.Sprintf("%d RC4 hashes — far cheaper to crack than AES.", rc4),
			Remediation: "Disable RC4_HMAC in domain policy; enforce AES128/AES256.",
			Mitre:       []string{"T1558.003", "T1558.004"}, Score: sevWeight(SevHigh),
		})
	}
	res.Findings = findings
	res.Stats["hashes"] = strconv.Itoa(len(hashes))
	res.Stats["asrep"] = strconv.Itoa(asrep)
	res.Stats["tgs"] = strconv.Itoa(tgs)
	res.Stats["pa"] = strconv.Itoa(pa)
	res.Stats["rc4"] = strconv.Itoa(rc4)
	res.Grade = gradeFromFindings(findings)
	return res
}

func analyzeLDIFRoast(text string) []Finding {
	var out []Finding
	entries := parseLDIF(text)
	n := 0
	for _, e := range entries {
		if !e.HasClass("user") && !e.HasClass("person") {
			continue
		}
		uac := atoiOr(e.Attr("userAccountControl"), 0)
		sam := e.Attr("sAMAccountName")
		spns := e.Attrs["servicePrincipalName"]
		// DONT_REQ_PREAUTH = 0x400000
		if uac&0x400000 != 0 {
			n++
			out = append(out, Finding{
				ID: fmt.Sprintf("KRB-LDAP-ASREP-%03d", n), Title: "DONT_REQ_PREAUTH set: " + sam,
				Severity: SevHigh, Category: "ldap-asrep",
				Detail:   "Account does not require Kerberos pre-authentication — AS-REP roastable.",
				Evidence: e.DN, Remediation: "Clear DONT_REQ_PREAUTH in account options.",
				Mitre: []string{"T1558.004"}, Score: sevWeight(SevHigh),
			})
		}
		if len(spns) > 0 && !strings.HasSuffix(sam, "$") {
			for _, spn := range spns {
				n++
				info := classifySPN(spn)
				out = append(out, Finding{
					ID: fmt.Sprintf("KRB-LDAP-SPN-%03d", n), Title: "User account with SPN: " + sam + " → " + spn,
					Severity: info.Risk, Category: "ldap-kerberoast",
					Detail: info.Note, Evidence: e.DN,
					Remediation: "Move SPN to a gMSA or computer account; enforce long password.",
					Mitre:       []string{"T1558.003"}, Score: sevWeight(info.Risk),
				})
			}
		}
	}
	return out
}

func domainAnalyze(path string) (AnalysisResult, error) {
	text, err := readFileString(path)
	if err != nil {
		return AnalysisResult{}, err
	}
	return analyzeKerberos(text, baseName(path)), nil
}

var krbOpNotes = []string{
	"Prefer AES etypes domain-wide; track msDS-SupportedEncryptionTypes.",
	"gMSA passwords are 120 chars random — not practically roastable.",
	"Monitor 4769 RC4 spikes; baseline per-user TGS request volume.",
	"AS-REP roast without preauth is often a single weak service account.",
	"Silver/Golden ticket forging is out of scope here (T1558.001 / T1558.002 labs).",
	"Pass-the-Ticket (T1550.003) planning is separate from roast hash export.",
	"S4U2Self/S4U2Proxy and RBCD edges amplify cracked service hashes — map them.",
	"Forced authentication (T1187) can feed unconstrained-delegation paths.",
	"Always crack offline; never spray cracked passwords outside of scope.",
	"Export only the hash lines you intend to crack; redact unrelated secrets.",
	"Correlate roastable SPNs with BloodHound paths to Domain Admins.",
	"RC4 (23) ≪ AES128 (17) ≪ AES256 (18) for GPU crack cost — triage accordingly.",
	"Disable DES and RC4; require AES; dual-reset krbtgt after suspected forgery.",
}

func krbNotesSection() Section { return Section{Title: "OPERATOR NOTES", Lines: krbOpNotes} }
