package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/trickdrill/internal/state"
	"github.com/miteshpant/trickdrill/internal/wire"
)

// TestSize runs a whole company against a real server for a while:
//
//	TRICKDRILL_SIZE=5000 go test -run TestSize -v ./internal/server
//
// Each laptop reports twice as often as a real one, for 30 seconds, and every
// third report holds a finding. TRICKDRILL_DAY=1 instead sends as many reports
// as they would in a day, as fast as the server takes them, with one finding
// from each laptop in five hours.
func TestSize(t *testing.T) {
	laptops, _ := strconv.Atoi(os.Getenv("TRICKDRILL_SIZE"))
	if laptops == 0 {
		t.Skip("set TRICKDRILL_SIZE to the number of laptops")
	}
	old, _ := strconv.Atoi(os.Getenv("TRICKDRILL_OLD")) // findings from before
	r := newRig(t)
	rnd := rand.New(rand.NewSource(1))
	t0 := time.Now()
	toks := make([]string, laptops)
	for i := range toks { // joining one by one is not what is measured
		id, tok := secret(10), secret(32)
		toks[i] = tok
		r.st.m.Laptops[id] = &Laptop{ID: id, Owner: fmt.Sprintf("p%d@example.com", i), Machine: "m", Token: hash(tok), Joined: r.now, Seen: r.now}
	}
	r.st.save()
	r.restart()
	var ids []string
	for id := range r.st.m.Laptops {
		ids = append(ids, id)
	}
	for n := 0; n < old; n += 5000 {
		var recs []any
		for i := range min(5000, old-n) {
			f := finding(1<<40 + n + i)
			f.Severity = "info"
			f.Kind = "connect"
			if i%20 == 0 {
				f.Kind, f.Severity = "read", "medium"
			}
			f.Owner = "p1@example.com"
			at := r.now.Add(-time.Duration(old-n-i) * 90 * 24 * time.Hour / time.Duration(old))
			f.Time = at
			rec := Record{Laptop: ids[rnd.Intn(len(ids))], Received: at, Finding: f}
			if f.Kind == "read" {
				rec.Incident = secretID()
			}
			recs = append(recs, rec)
		}
		if err := r.st.findings.add(recs...); err != nil {
			t.Fatal(err)
		}
	}
	r.st.m.Head = r.st.findings.head
	t.Log("prepared in", time.Since(t0))
	t0 = time.Now()
	r.restart()
	t.Log("started with", old, "findings in", time.Since(t0))
	day, every, total := os.Getenv("TRICKDRILL_DAY") == "1", 3, laptops
	if day {
		every, total = 300, laptops*24*60
	}
	tr := &http.Transport{MaxIdleConnsPerHost: 200}
	c := &http.Client{Transport: tr}
	var mu sync.Mutex
	var took []time.Duration
	sent, failed := map[string]bool{}, 0
	jobs := make(chan int, 1)
	var wg sync.WaitGroup
	marks := make([]string, laptops)
	for range 64 {
		wg.Go(func() {
			for n := range jobs {
				i := n % laptops
				rep := wire.Report{FakeKeys: 5, After: marks[i], Mark: secret(10), Agents: []wire.Agent{{Name: "Claude Code", Asks: "asks before acting"}, {Name: "Codex", Asks: "default"}}}
				if n%every == 0 {
					rep.Findings = []state.Finding{finding(n)}
				}
				b, _ := json.Marshal(rep)
				s := time.Now()
				code := r.send(c, toks[i], b)
				d := time.Since(s)
				mu.Lock()
				took = append(took, d)
				if code != 200 {
					failed++
				} else if n%every == 0 {
					sent[finding(n).ID] = true
				}
				marks[i] = rep.Mark
				mu.Unlock()
			}
		})
	}
	stop := make(chan bool)
	var pages []time.Duration
	go func() { // someone looks at the pages meanwhile
		boss := r.signIn()
		for i := 0; ; i++ {
			select {
			case <-stop:
				stop <- true
				return
			default:
			}
			p := []string{"/", "/drills", "/reach", "/people", "/reports", "/incidents"}[i%6]
			s := time.Now()
			if code, _ := r.do(boss, p, nil); code != 200 {
				t.Error(p, code)
			}
			pages = append(pages, time.Since(s))
			r.st.Flush()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	rate := time.Second * 30 / time.Duration(laptops) // each laptop every 30 seconds
	t0 = time.Now()
	for n := range total {
		for !day && time.Duration(n)*rate > time.Since(t0) {
			time.Sleep(time.Millisecond)
		}
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	t.Log("reports taken in", time.Since(t0))
	stop <- true
	<-stop
	show := func(what string, ds []time.Duration) {
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		t.Logf("%s: %d, half within %v, 99%% within %v, slowest %v", what, len(ds), ds[len(ds)/2], ds[len(ds)*99/100], ds[len(ds)-1])
	}
	show("reports", took)
	show("pages", pages)
	if pages[len(pages)-1] > time.Second {
		t.Error("a page took more than a second")
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	fi, _ := os.Stat(filepath.Join(r.dir, "findings.jsonl"))
	t.Logf("memory in use %d MB, taken %d MB; findings.jsonl %d MB; %d reports refused", m.HeapAlloc>>20, m.Sys>>20, fi.Size()>>20, failed)
	_, rs := r.st.Snapshot()
	for _, x := range rs {
		delete(sent, x.ID)
	}
	if len(sent) > 0 || failed > 0 {
		t.Errorf("%d findings were lost, %d reports refused", len(sent), failed)
	}
}

func (r *rig) send(c *http.Client, token string, b []byte) int {
	req, _ := http.NewRequest("POST", r.web.URL+"/api/report", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := c.Do(req)
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}
