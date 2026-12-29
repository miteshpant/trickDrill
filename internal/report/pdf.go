package report

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// A small PDF writer: text, lines and pages, with the fonts every reader has.
// Those hold Western European letters; any other is shown as "?".

const (
	pageW, pageH = 842.0, 595.0 // A4, landscape: the table is wide
	margin       = 40.0
)

type color [3]float64

var (
	ink, soft = color{.09, .13, .11}, color{.36, .41, .38}
	tone      = map[string]color{"high": {.64, .14, .11}, "medium": {.54, .33, 0}, "low": {.24, .35, .5}, "info": soft}
)

type pdf struct {
	pages []*bytes.Buffer
	y     float64
}

func (p *pdf) page() {
	p.pages = append(p.pages, &bytes.Buffer{})
	p.y = pageH - margin
}

func (p *pdf) cur() *bytes.Buffer { return p.pages[len(p.pages)-1] }

func (p *pdf) text(x, y, size float64, bold bool, c color, s string) {
	font := "F1"
	if bold {
		font = "F2"
	}
	fmt.Fprintf(p.cur(), "%.2f %.2f %.2f rg BT /%s %.1f Tf %.2f %.2f Td (%s) Tj ET\n", c[0], c[1], c[2], font, size, x, y, escape(s))
}

func (p *pdf) line(y float64) {
	fmt.Fprintf(p.cur(), ".85 .88 .86 RG .6 w %.2f %.2f m %.2f %.2f l S\n", margin, y, pageW-margin, y)
}

// Characters of Windows-1252 that are not at their Unicode place.
var win = map[rune]byte{'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89, 'Š': 0x8a, '‹': 0x8b, 'Œ': 0x8c,
	'Ž': 0x8e, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b, 'œ': 0x9c, 'ž': 0x9e, 'Ÿ': 0x9f}

func latin(s string) []byte {
	var out []byte
	for _, r := range s {
		switch b, ok := win[r]; {
		case ok:
			out = append(out, b)
		case r >= 32 && r < 127 || r >= 160 && r < 256:
			out = append(out, byte(r))
		default:
			out = append(out, '?')
		}
	}
	return out
}

func escape(s string) string {
	var b strings.Builder
	for _, c := range latin(s) {
		switch {
		case c == '(' || c == ')' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c > 126:
			fmt.Fprintf(&b, "\\%03o", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Widths of Helvetica from space to ~, in thousandths.
var widths = [95]int{278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015,
	667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333,
	556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584}

func width(s string, size float64) float64 {
	n := 0
	for _, c := range latin(s) {
		if c >= 32 && c < 127 {
			n += widths[c-32]
		} else {
			n += 600
		}
	}
	return float64(n) * size / 1000
}

// wrap breaks text at spaces, and long words anywhere.
func wrap(s string, size, max float64) []string {
	var out []string
	line := ""
	for _, w := range strings.Fields(s) {
		for {
			try := w
			if line != "" {
				try = line + " " + w
			}
			if width(try, size) <= max {
				line = try
				break
			}
			if line != "" {
				out, line = append(out, line), ""
				continue
			}
			cut, rs := 1, []rune(w)
			for cut < len(rs) && width(string(rs[:cut+1]), size) <= max {
				cut++
			}
			out, w = append(out, string(rs[:cut])), string(rs[cut:])
			if w == "" {
				break
			}
		}
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

func (p *pdf) para(size float64, bold bool, c color, s string) {
	for _, l := range wrap(s, size, pageW-2*margin) {
		if p.y < margin+40 {
			p.page()
		}
		p.y -= size * 1.4
		p.text(margin, p.y, size, bold, c, l)
	}
}

var columns = []struct {
	name string
	w    float64
}{{"Severity", 50}, {"Time (UTC)", 95}, {"Agent", 105}, {"Owner", 130}, {"What happened", 257}, {"How we know", 125}}

func (p *pdf) header() {
	x := margin
	p.y -= 14
	for _, c := range columns {
		p.text(x, p.y, 8.5, true, soft, c.name)
		x += c.w
	}
	p.y -= 5
	p.line(p.y)
}

func (r Report) pdf(w io.Writer) error {
	p := &pdf{}
	p.page()
	p.para(20, true, ink, "TrickDrill report")
	p.para(9.5, false, soft, "Made "+r.Made.UTC().Format("2006-01-02 15:04:05")+" UTC by "+r.By+". Covers: "+r.Chosen+".")
	p.y -= 6
	if r.Warning != "" {
		p.para(11, true, tone["high"], "Do not rely on this report alone. "+r.Warning)
		p.y -= 6
	}
	p.para(13, false, ink, r.Headline())
	for _, d := range r.Drills() {
		p.para(10.5, false, ink, d)
	}
	p.y -= 44
	x := margin
	for _, c := range r.BySeverity() {
		col := soft
		if c.N > 0 {
			col = tone[c.Name]
		}
		p.text(x, p.y+12, 22, true, col, strconv.Itoa(c.N))
		p.text(x, p.y, 9.5, false, soft, c.Name)
		x += 110
	}
	p.y -= 10
	by := r.count(func(i Item) string { return i.Agent })
	var names []string
	for n, c := range by {
		if n == 8 {
			names = append(names, fmt.Sprintf("and %d more", len(by)-8))
			break
		}
		names = append(names, fmt.Sprintf("%s %d", c.Name, c.N))
	}
	if len(names) > 0 {
		p.para(9.5, false, soft, "By AI agent: "+strings.Join(names, ", "))
		p.y -= 12
		p.header()
	}
	const size, step = 8.5, 11.0
	for _, i := range r.Items {
		more := strings.Trim(i.Path+" · "+i.Tool, " ·")
		cells := [][]string{{i.Severity}, {i.Time.UTC().Format("2006-01-02 15:04:05")}, wrap(i.Agent, size, columns[2].w-8),
			append(wrap(i.Owner, size, columns[3].w-8), wrap(i.Laptop, size, columns[3].w-8)...),
			append(wrap(i.What, size, columns[4].w-8), wrap(more, size, columns[4].w-8)...), wrap(i.HowKnown, size, columns[5].w-8)}
		h := 1
		for k := range cells {
			cells[k] = cells[k][:min(len(cells[k]), 12)] // a hostile value cannot fill pages
			h = max(h, len(cells[k]))
		}
		if p.y-float64(h)*step-6 < margin+16 {
			p.page()
			p.header()
		}
		x := margin
		what := len(wrap(i.What, size, columns[4].w-8))
		owner := len(wrap(i.Owner, size, columns[3].w-8))
		for k, ls := range cells {
			for n, l := range ls {
				c, bold := ink, false
				if k == 0 {
					c, bold = tone[i.Severity], i.Severity == "high"
				} else if k == 3 && n >= owner || k == 4 && n >= what || k == 1 {
					c = soft
				}
				p.text(x, p.y-step*float64(n+1), size, bold, c, l)
			}
			x += columns[k].w
		}
		p.y -= float64(h)*step + 5
		p.line(p.y)
	}
	p.y -= 14
	p.para(9.5, false, soft, "The keys are fake: none of them opens anything. A finding says what was seen, and the last column how it is known. No findings means that none was seen, not that an agent is safe. The report holds no prompt, command, code or key.")
	return p.write(w, r)
}

func (p *pdf) write(w io.Writer, r Report) error {
	var b bytes.Buffer
	var at []int
	object := func(s string) {
		at = append(at, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(at), s)
	}
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	object("<< /Type /Catalog /Pages 2 0 R /Lang (en) >>")
	var kids []string
	for n := range p.pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 6+2*n))
	}
	object(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", len(p.pages), strings.Join(kids, " ")))
	object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	object(fmt.Sprintf("<< /Title (TrickDrill report) /Producer (TrickDrill) /CreationDate (D:%sZ) >>", r.Made.UTC().Format("20060102150405")))
	for n, c := range p.pages {
		foot := &pdf{pages: []*bytes.Buffer{c}}
		foot.text(margin, margin-14, 8, false, soft, fmt.Sprintf("TrickDrill report, %s UTC, page %d of %d", r.Made.UTC().Format("2006-01-02 15:04"), n+1, len(p.pages)))
		object(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %g %g] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", pageW, pageH, 7+2*n))
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write(c.Bytes())
		zw.Close()
		object(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", z.Len(), z.String()))
	}
	start := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(at)+1)
	for _, a := range at {
		fmt.Fprintf(&b, "%010d 00000 n \n", a)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(at)+1, start)
	_, err := w.Write(b.Bytes())
	return err
}
