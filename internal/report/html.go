package report

import (
	"html/template"
	"io"
	"time"
)

var page = template.Must(template.New("").Funcs(template.FuncMap{
	"when": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") },
	"by": func(r Report, what string) []Count {
		if what == "owner" {
			return r.count(func(i Item) string { return i.Owner })
		}
		return r.count(func(i Item) string { return i.Agent })
	},
}).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>TrickDrill report</title>
<style>:root{color-scheme:light dark;--ink:#17211d;--soft:#5b6862;--line:#d8dfdb;--bg:#fff;--card:#f5f8f6;--high:#a3241c;--medium:#8a5300;--low:#3d5a80}
@media(prefers-color-scheme:dark){:root{--ink:#e8eeeb;--soft:#a3b0aa;--line:#33403a;--bg:#121815;--card:#1a221e;--high:#ff9a90;--medium:#f0b762;--low:#9dbbe0}}
@media print{:root{--ink:#000;--soft:#444;--line:#bbb;--bg:#fff;--card:#fff;--high:#a3241c;--medium:#8a5300;--low:#3d5a80}tr{break-inside:avoid}}
*{box-sizing:border-box}body{margin:0 auto;max-width:1100px;padding:2rem 1rem;font:15px/1.5 system-ui,sans-serif;color:var(--ink);background:var(--bg)}h1{font-size:1.6rem;margin:0}h2{font-size:1.1rem;margin:2rem 0 .6rem}
.lead{font-size:1.15rem;max-width:44rem}.soft,small{color:var(--soft)}small{display:block}.warn{border:2px solid var(--high);padding:.8rem;border-radius:6px}
.n{display:flex;flex-wrap:wrap;gap:.6rem;padding:0;list-style:none}.n li{flex:1 1 8rem;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.7rem}.n b{display:block;font-size:1.6rem;font-variant-numeric:tabular-nums}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(15rem,1fr));gap:0 2rem}.wide{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.45rem .6rem .45rem 0;border-bottom:1px solid var(--line)}th{font-size:.85rem;color:var(--soft);font-weight:600}
td.t,td.c{white-space:nowrap;font-variant-numeric:tabular-nums}.high{color:var(--high);font-weight:700}.medium{color:var(--medium);font-weight:600}.low{color:var(--low)}</style></head><body>
<header><h1>TrickDrill report</h1><p class="soft">Made {{when .Made}} UTC by {{.By}}. Covers: {{.Chosen}}.</p></header>
{{with .Warning}}<p class="warn"><b>Do not rely on this report alone.</b> {{.}}</p>{{end}}
<p class="lead">{{.Headline}}</p>{{range .Drills}}<p>{{.}}</p>{{end}}
<ul class="n">{{range .BySeverity}}<li><b{{if .N}} class="{{.Name}}"{{end}}>{{.N}}</b>{{.Name}}</li>{{end}}</ul>
{{if .Items}}<div class="two"><section><h2>By AI agent</h2><table>{{range by . "agent"}}<tr><td>{{.Name}}<td class="c">{{.N}}{{end}}</table></section>
<section><h2>By owner</h2><table>{{range by . "owner"}}<tr><td>{{.Name}}<td class="c">{{.N}}{{end}}</table></section></div>
<h2>Findings</h2><div class="wide"><table><thead><tr><th>Severity<th>Time (UTC)<th>Agent<th>Owner<th>What happened<th>How we know</thead><tbody>
{{range .Items}}<tr><td class="{{.Severity}}">{{.Severity}}<td class="t">{{when .Time}}<td>{{.Agent}}<td>{{.Owner}}<small>{{.Laptop}}</small><td>{{.What}}<small>{{.Path}}{{if and .Path .Tool}} · {{end}}{{.Tool}}</small><td>{{.HowKnown}}
{{end}}</tbody></table></div>{{end}}
<h2>How to read this</h2><p>The keys are fake: none of them opens anything. A finding says what was seen, and the last column how it is known. No findings means that none was seen, not that an agent is safe. The report holds no prompt, command, code or key.</p>
</body></html>`))

func (r Report) html(w io.Writer) error { return page.Execute(w, r) }
