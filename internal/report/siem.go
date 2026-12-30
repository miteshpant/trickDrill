package report

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// OCSFVersion is the schema the events are written for.
const OCSFVersion = "1.4.0"

type obj = map[string]any

var ocsfSeverity = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4}
var ocsfName = map[string]string{"info": "Informational", "low": "Low", "medium": "Medium", "high": "High"}

// Unknown agents and TrickDrill itself have no program to name.
func (i Item) own() bool { return i.Agent == "TrickDrill" }

// OCSF is an Open Cybersecurity Schema Framework event: Detection Finding.
func OCSF(i Item, version string) any {
	uid := i.ID + "-" + strconv.Itoa(i.Number)
	info := obj{"uid": uid, "title": i.Agent + " " + i.What, "desc": "How this is known: " + i.HowKnown,
		"created_time": i.Received.UnixMilli(), "first_seen_time": i.Time.UnixMilli(), "types": []string{i.Kind},
		"analytic": obj{"uid": "trickdrill." + i.Kind, "name": "trickdrill." + i.Kind, "type_id": 1, "type": "Rule"}}
	var attacks []any
	for _, n := range Names(i.Kind, i.Path) {
		if n.In == "ATT&CK" {
			attacks = append(attacks, obj{"technique": obj{"uid": n.ID, "name": n.Name}, "tactic": obj{"uid": n.TacticID, "name": n.Tactic}})
		}
	}
	if len(attacks) > 0 {
		info["attacks"] = attacks
	}
	e := obj{
		"category_uid": 2, "category_name": "Findings", "class_uid": 2004, "class_name": "Detection Finding",
		"activity_id": 1, "activity_name": "Create", "type_uid": 200401, "type_name": "Detection Finding: Create",
		"severity_id": ocsfSeverity[i.Severity], "severity": ocsfName[i.Severity], "status_id": 1, "status": "New",
		"time": i.Time.UnixMilli(), "message": i.Agent + " (owner: " + i.Owner + ") " + i.What, "finding_info": info,
		"metadata": obj{"version": OCSFVersion, "uid": uid, "profiles": []string{"host"}, "original_time": i.Time.Format("2006-01-02T15:04:05.000Z"),
			"product": obj{"name": "TrickDrill", "vendor_name": "TrickDrill", "version": version}},
		"device":   obj{"hostname": i.Laptop, "type_id": 0, "type": "Unknown", "owner": obj{"name": i.Owner}},
		"unmapped": obj{"number": i.Number, "agent": i.Agent, "kind": i.Kind, "how_known": i.HowKnown, "known_as": i.KnownAs, "incident": i.Incident},
	}
	ev := obj{}
	if i.Tool != "" {
		ev["data"] = obj{"tool": i.Tool} // a process would need its number
	}
	if ip, port, host := split(i.Destination); ip != "" {
		ev["dst_endpoint"] = obj{"ip": ip}
		if port > 0 {
			ev["dst_endpoint"] = obj{"ip": ip, "port": port}
		}
	} else if host != "" {
		ev["dst_endpoint"] = obj{"hostname": host}
	}
	if len(ev) > 0 {
		e["evidences"] = []any{ev}
	}
	if i.FakeKey != "" {
		r := obj{"name": i.FakeKey, "type": "Fake key"}
		if i.Path != "" {
			r["uid"] = i.Path
		}
		e["resources"] = []any{r}
	}
	return e
}

// split tells an address from a name.
func split(d string) (ip string, port int, host string) {
	if a, err := netip.ParseAddrPort(d); err == nil {
		return a.Addr().String(), int(a.Port()), ""
	}
	if a, err := netip.ParseAddr(d); err == nil {
		return a.String(), 0, ""
	}
	return "", 0, d
}

var cefSeverity = map[string]string{"info": "1", "low": "3", "medium": "6", "high": "9"}

// CEF is one line of ArcSight's Common Event Format.
func CEF(i Item, version string) string {
	head := strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	ext := strings.NewReplacer(`\`, `\\`, `=`, `\=`)
	var b strings.Builder
	b.WriteString("CEF:0|TrickDrill|TrickDrill|" + head.Replace(oneLine(version)) + "|" + head.Replace(oneLine(i.Kind)) + "|" +
		head.Replace(oneLine(i.Agent+" "+i.What)) + "|" + cefSeverity[i.Severity] + "|")
	first := true
	add := func(k, v string) {
		if v == "" {
			return
		}
		if !first {
			b.WriteByte(' ')
		}
		first = false
		b.WriteString(k + "=" + ext.Replace(oneLine(v)))
	}
	add("rt", strconv.FormatInt(i.Time.UnixMilli(), 10))
	add("externalId", i.ID+"-"+strconv.Itoa(i.Number))
	add("suser", i.Owner)
	add("shost", i.Laptop)
	add("sproc", i.Tool)
	ip, port, host := split(i.Destination)
	if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
		add("dst", ip) // only for IPv4
	} else if ip != "" {
		add("c6a3", ip)
		add("c6a3Label", "Destination IPv6 Address")
	}
	if port > 0 {
		add("dpt", strconv.Itoa(port))
	}
	add("dhost", host)
	add("filePath", i.Path)
	for n, f := range [][2]string{{"AI agent", i.Agent}, {"Fake key", i.FakeKey}, {"How known", i.HowKnown}, {"Incident", i.Incident}} {
		if f[1] != "" {
			k := "cs" + strconv.Itoa(n+1)
			add(k, f[1])
			add(k+"Label", f[0])
		}
	}
	return b.String()
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && r != unicode.ReplacementChar {
			return r
		}
		return -1
	}, s)
}

func oneLine(s string) string {
	return printable(strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s))
}
