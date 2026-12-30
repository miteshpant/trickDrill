package server

import (
	"net/http"
	"net/url"
	"strconv"
)

// pager is where someone is in one table. A page can have several, each with
// its own word in the address, so that turning one leaves the others.
type pager struct {
	Name            string // that word, and the place on the page to return to
	Page, Pages     int
	From, To, Total int
	base            string
	keep            url.Values
}

// carried is all that a link takes along from the address it was made from.
var carried = []string{"severity", "closed", "laptop", "page", "net", "laptops", "need", "agents", "missing", "people", "sessions", "late", "steps", "around"}

// pageOf reads which page is asked for: the first, if that makes no sense.
func pageOf(r *http.Request, name string) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || n < 1 || n > 1<<30 {
		return 1
	}
	return n
}

// turn finds the place in a table of total lines. Past the end it is the last page.
func turn(r *http.Request, base, name string, total, each int) pager {
	p := pager{Name: name, base: base, Total: total, Pages: max(1, (total+each-1)/each), keep: url.Values{}}
	p.Page = min(pageOf(r, name), p.Pages)
	p.From, p.To = min((p.Page-1)*each+1, total), min(p.Page*each, total)
	q := r.URL.Query()
	for _, k := range carried {
		if v := q.Get(k); v != "" && k != name && len(v) <= 100 {
			p.keep.Set(k, v)
		}
	}
	return p
}

// paged cuts one page out of a list.
func paged[T any](r *http.Request, base, name string, all []T, each int) ([]T, pager) {
	p := turn(r, base, name, len(all), each)
	return all[(p.Page-1)*each : p.To], p
}

// link is the address of another page of the same table; none for this one.
func (p pager) link(n int) string {
	if n < 1 || n > p.Pages || n == p.Page {
		return ""
	}
	v := url.Values{}
	for k, x := range p.keep {
		v[k] = x
	}
	if n > 1 {
		v.Set(p.Name, strconv.Itoa(n))
	}
	out := p.base
	if len(v) > 0 {
		out += "?" + v.Encode()
	}
	return out + "#" + p.Name
}

func (p pager) First() string    { return p.link(1) }
func (p pager) Previous() string { return p.link(p.Page - 1) }
func (p pager) Next() string     { return p.link(p.Page + 1) }
func (p pager) Last() string     { return p.link(p.Pages) }

// back is where a form returns to: the page of the table it was on.
func back(r *http.Request, base, name string) string {
	if n, err := strconv.Atoi(r.PostFormValue("at")); err == nil && n > 1 && n < 1<<30 {
		return base + "?" + name + "=" + strconv.Itoa(n) + "#" + name
	}
	return base
}
