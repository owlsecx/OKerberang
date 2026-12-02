package main

import (
	"fmt"
	"strings"
)

// ============================================================================
//  Help & Usage  (interactive menu [H])  +  self-test
// ============================================================================

var owlHelpAbout = []string{
	"OKerberang is an OFFLINE Kerberos ticket & hash analyzer for authorized " +
		"Active Directory assessments. It never contacts a live KDC — you bring " +
		"captured material (Rubeus / Impacket / hashcat-format dumps, or an LDIF/CSV).",
	"",
	"It classifies AS-REP roastable ($krb5asrep$) and Kerberoastable ($krb5tgs$) " +
		"hashes, extracts SPNs, maps encryption types (RC4/AES128/AES256) to hashcat " +
		"modes (18200/13100/19600/19700), flags DONT_REQ_PREAUTH accounts, and grades " +
		"the domain's Kerberos exposure with MITRE ATT&CK (T1558.*) mapping.",
}

var owlHelpFlow = []string{
	"Pick [1] Run DEMO first to see a full synthetic walkthrough and grade.",
	"Then [2] Analyze an input file on your own hash dump / LDIF / CSV.",
	"Use [3] Reference catalog and the classifier helpers to understand each hash.",
	"View / export the last result, then crack exported hashes offline in the lab.",
	"Type the number and press Enter. [00] exits, [H] opens this help.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Run DEMO — synthetic hashes + LDIF, full classify & grade (no KDC)."},
	{"2", "Analyze an input file — hash dump, Rubeus/Impacket output, LDIF or CSV."},
	{"3", "Reference catalog — etypes, hashcat modes, SPN prefixes, detection ref."},
	{"4", "Classify a single hash line — paste one $krb5asrep$/$krb5tgs$ line."},
	{"5", "Explain an etype — RC4/AES family, roastability, crack difficulty."},
	{"6", "SPN risk classifier — service/host split and roast priority."},
	{"7", "View last result — re-render the most recent analysis."},
	{"8", "Export last result — write txt/md/json/csv/sarif."},
	{"9", "About / MITRE mapping — tool identity and ATT&CK technique IDs."},
	{"H", "This help & usage screen (two pages)."},
	{"00", "Exit."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Hashes are already hashcat-ready: 18200 AS-REP RC4, 13100 TGS RC4, 19700 TGS AES256."},
	{"*", "RC4 (etype 23) cracks far faster than AES — triage those service accounts first."},
	{"*", "DONT_REQ_PREAUTH (uAC 0x400000) = AS-REP roastable without any credentials."},
	{"*", "Prefer user-owned SPNs over MACHINE$; gMSA passwords are ~impractical to crack."},
	{"*", "--howto prints the full legal / workflow screen; --selftest validates the engine."},
	{"*", "Authorized testing only. This tool classifies offline material; it never abuses S4U."},
}

func owlHelpCLI() {
	// Page 2 of the in-app help mirrors the command-line reference (--help).
	bak := *flQuiet
	*flQuiet = false
	usage()
	*flQuiet = bak
}

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}
