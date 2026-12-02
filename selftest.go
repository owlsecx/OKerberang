package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
//  Self-test (--selftest): exercise the engine on known vectors, no I/O.
// ---------------------------------------------------------------------------

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, ok bool) {
		if ok {
			pass++
			fmt.Println("  " + col("[✔] ", GRN+B) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R+B) + col(name, R))
		}
	}
	oldNC := noColor
	_ = oldNC

	// 1-4: AS-REP RC4 parse
	as := parseKrbLine("$krb5asrep$23$svc_backup@CORP.LOCAL:AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0011", 1)
	check("AS-REP: recognized", as != nil)
	if as != nil {
		check("AS-REP: kind=asrep", as.Kind == "asrep")
		check("AS-REP: etype 23 (RC4)", as.Etype == 23)
		check("AS-REP: hashcat mode 18200", as.HCMode == "18200")
		check("AS-REP: user=svc_backup", as.User == "svc_backup")
	}

	// 5-8: Kerberoast TGS RC4 parse
	tgs := parseKrbLine("$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01.corp.local:1433*$0123456789abcdef0123456789abcdef$0123456789abcdef0123456789abcdef", 2)
	check("TGS: recognized", tgs != nil)
	if tgs != nil {
		check("TGS: kind=tgs", tgs.Kind == "tgs")
		check("TGS: hashcat mode 13100", tgs.HCMode == "13100")
		check("TGS: SPN extracted", strings.Contains(tgs.SPN, "MSSQLSvc/sql01.corp.local"))
	}

	// 9: TGS AES256 mode
	tgsA := parseKrbLine("$krb5tgs$18$app_web$CORP.LOCAL$*HTTP/web.corp.local*$00$00", 3)
	check("TGS AES256: mode 19700", tgsA != nil && tgsA.HCMode == "19700" && tgsA.Etype == 18)

	// 10: non-kerberos line rejected
	check("non-kerberos line rejected", parseKrbLine("just some text", 4) == nil)

	// 11: etype lookup RC4 roastable
	if name, d, ok := lookupEtype(23); ok {
		check("etype 23 name/roastable", strings.Contains(strings.ToLower(name), "rc4") && d.Roastable != "")
	} else {
		check("etype 23 name/roastable", false)
	}

	// 12: SPN classifier splits service/host
	sp := classifySPN("MSSQLSvc/sql01.corp.local:1433")
	check("SPN classify service=MSSQLSvc", strings.EqualFold(sp.Service, "MSSQLSvc"))

	// 13-16: full demo analysis + grade + export round-trips
	res := domainDemoResult()
	finalize(&res)
	check("demo: findings present", len(res.Findings) > 0)
	check("demo: grade assigned", res.Grade != "")
	hasAsrep, hasTgs := false, false
	for _, f := range res.Findings {
		t := strings.ToLower(f.Title + f.Detail + f.Category)
		if strings.Contains(t, "as-rep") || strings.Contains(t, "asrep") {
			hasAsrep = true
		}
		if strings.Contains(t, "kerberoast") || strings.Contains(t, "tgs") {
			hasTgs = true
		}
	}
	check("demo: detects AS-REP roast", hasAsrep)
	check("demo: detects Kerberoast", hasTgs)

	// 17-19: exporters produce non-empty, valid-ish output
	check("export txt non-empty", len(exportTXT(&res)) > 50)
	js := exportJSON(&res)
	var jv interface{}
	check("export json valid", json.Unmarshal([]byte(js), &jv) == nil)
	check("export sarif has schema", strings.Contains(exportSARIF(&res), "sarif"))

	fmt.Println()
	line(64)
	if fail == 0 {
		fmt.Println("  " + col(fmt.Sprintf("[✔] self-test PASSED — %d/%d checks", pass, pass), GRN+B))
		return 0
	}
	fmt.Println("  " + col(fmt.Sprintf("[✘] self-test FAILED — %d passed, %d failed", pass, fail), R+B))
	return 1
}
