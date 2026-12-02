package main

import (
	"fmt"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  Interactive TUI
// ---------------------------------------------------------------------------

func interactive() {
	for {
		items := []string{
			"Run DEMO (synthetic walkthrough)",
			"Analyze an input file",
			"Reference catalog",
		}
		dm := domainMenuItems()
		for _, m := range dm {
			items = append(items, m.Label)
		}
		items = append(items,
			"View last result",
			"Export last result",
			"About / MITRE mapping",
		)
		choice := menu("MAIN MENU — "+TAGLINE, items)
		switch choice {
		case "0", "00":
			clear()
			okMsg("Stay authorized. Goodbye.")
			return
		case "H", "h":
			tuiHelp()
		case "1":
			res := domainDemoResult()
			finalize(&res)
			lastResult = &res
			renderResult(&res)
			pause()
		case "2":
			actionAnalyze()
		case "3":
			clear()
			banner()
			fmt.Println("  " + col("⬡ REFERENCE CATALOG", CY+B))
			fmt.Println()
			renderSections(domainCatalogSections())
			pause()
		default:
			handleDynamicChoice(choice, dm)
		}
	}
}

// handleDynamicChoice resolves menu numbers for domain items and trailing items.
func handleDynamicChoice(choice string, dm []MenuItem) {
	n, err := strconv.Atoi(choice)
	if err != nil {
		errMsg("invalid selection")
		pause()
		return
	}
	base := 3 // first three fixed items
	if n > base && n <= base+len(dm) {
		dm[n-base-1].Action()
		return
	}
	idx := n - base - len(dm)
	switch idx {
	case 1: // view last
		if lastResult == nil {
			warnMsg("no result yet — run DEMO or analyze a file first")
			pause()
			return
		}
		renderResult(lastResult)
		pause()
	case 2: // export last
		actionExport()
	case 3: // about
		actionAbout()
	default:
		errMsg("invalid selection")
		pause()
	}
}

func actionAnalyze() {
	clear()
	banner()
	fmt.Println("  " + col("⬡ ANALYZE INPUT", CY+B))
	fmt.Println()
	p := prompt("path to input file")
	if p == "" {
		warnMsg("cancelled")
		pause()
		return
	}
	res, err := domainAnalyze(p)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	finalize(&res)
	lastResult = &res
	renderResult(&res)
	pause()
}

func actionExport() {
	if lastResult == nil {
		warnMsg("no result yet — run DEMO or analyze a file first")
		pause()
		return
	}
	clear()
	banner()
	fmt.Println("  " + col("⬡ EXPORT LAST RESULT", CY+B))
	fmt.Println()
	f := prompt("format txt|md|json|csv|sarif")
	if f == "" {
		f = "txt"
	}
	o := prompt("output file (blank = screen)")
	*flFormat = f
	*flOutput = o
	if o == "" {
		var data string
		switch strings.ToLower(f) {
		case "md":
			data = exportMD(lastResult)
		case "json":
			data = exportJSON(lastResult)
		case "csv":
			data = exportCSV(lastResult)
		case "sarif":
			data = exportSARIF(lastResult)
		default:
			data = exportTXT(lastResult)
		}
		fmt.Println()
		fmt.Println(data)
	} else {
		emitExport(lastResult)
	}
	pause()
}

func actionAbout() {
	clear()
	banner()
	fmt.Println("  " + col("⬡ ABOUT", CY+B))
	fmt.Println()
	for _, ln := range wrap(domainSummary(), 64) {
		fmt.Println("   " + col(ln, W))
	}
	fmt.Println()
	fmt.Println("  " + col("⬡ MITRE ATT&CK", CY+B))
	fmt.Println("   primary : " + col(MITRE_PRIMARY+"  "+mitreName(MITRE_PRIMARY), W))
	for _, t := range MITRE_TAGS {
		fmt.Println("   " + col(pad(t, 12), R) + col(mitreName(t), GY))
		if notes := mitreKerberosNotes[t]; len(notes) > 0 {
			fmt.Println("               " + col(notes[0], DIM))
		}
	}
	fmt.Println()
	fmt.Println("  " + col("author khaled.s.haddad  ·  owlsec.org  ·  "+VERSION, GY))
	pause()
}

func actionKrbClassify() {
	clear()
	banner()
	fmt.Println("  " + col("⬡ CLASSIFY HASH", CY+B))
	fmt.Println()
	line := prompt("hash line")
	h := parseKrbLine(line, 1)
	if h == nil {
		warnMsg("unrecognized kerberos hash")
		pause()
		return
	}
	okMsg(h.Kind + " etype=" + strconv.Itoa(h.Etype) + " (" + etypeName[h.Etype] + ")")
	info("user=" + h.User + " realm=" + h.Realm + " spn=" + h.SPN)
	info("hashcat mode " + h.HCMode)
	info(etypeRoastHint(h.Etype))
	if _, d, ok := lookupEtype(h.Etype); ok && d.HashcatTip != "" {
		info(d.HashcatTip)
	}
	pause()
}

func actionEtype() {
	clear()
	banner()
	fmt.Println("  " + col("⬡ ETYPE", CY+B))
	fmt.Println()
	e := atoiOr(prompt("etype number"), -1)
	name, d, ok := lookupEtype(e)
	if !ok {
		warnMsg("unknown etype")
		pause()
		return
	}
	okMsg(fmt.Sprintf("%d = %s", e, name))
	fmt.Println("   " + col("family     : ", GY) + col(d.Family, W))
	fmt.Println("   " + col("roastable  : ", GY) + col(d.Roastable, W))
	fmt.Println("   " + col("crack diff : ", GY) + col(d.CrackDiff, W))
	info(d.HashcatTip)
	info(d.PolicyNote)
	if e == 23 || e == 24 {
		warnMsg("RC4 family — prioritize cracking / disable in domain policy")
	}
	if e == 1 || e == 2 || e == 3 {
		warnMsg("DES family — critical legacy crypto; remediate immediately")
	}
	if e == 17 || e == 18 || e == 19 || e == 20 {
		info("AES family — stronger; still crackable when passwords are weak")
	}
	pause()
}

func actionSPN() {
	clear()
	banner()
	fmt.Println("  " + col("⬡ SPN RISK", CY+B))
	fmt.Println()
	spn := prompt("SPN (e.g. MSSQLSvc/sql01.corp.local:1433)")
	info2 := classifySPN(spn)
	okMsg(info2.SPN)
	fmt.Println("   " + col("service : ", GY) + col(info2.Service, W))
	fmt.Println("   " + col("host    : ", GY) + col(info2.Host, W))
	fmt.Println("   " + col("risk    : ", GY) + col(info2.Risk, sevColor(info2.Risk)))
	fmt.Println("   " + col("note    : ", GY) + col(info2.Note, W))
	pause()
}
