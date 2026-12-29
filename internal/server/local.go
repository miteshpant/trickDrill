package server

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"
)

// onlyHere answers only a browser that was told this very address. Another site
// can give its own name the address 127.0.0.1, and would then be let in here.
func (s *Server) onlyHere(h http.Handler) http.Handler {
	u, err := url.Parse(s.URL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err != nil || r.Host != u.Host && r.Host != "localhost:"+u.Port() {
			http.Error(w, "this page is only at "+s.URL, http.StatusMisdirectedRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Local serves the page of one laptop, for that laptop only, until ctx ends. l
// must listen on this machine only. There is no administrator token: enter says
// whether a one-time ticket, handed to the browser by "trickdrill up", is good.
func Local(ctx context.Context, dir, address, version string, l net.Listener, enter func(ticket string) bool) error {
	st, _, err := Open(dir, time.Now)
	if err != nil {
		l.Close()
		return err
	}
	defer st.Close()
	if err := st.SetAdminToken(""); err != nil {
		l.Close()
		return err
	}
	s := New(st, address)
	s.Version, s.enter = version, enter
	h := &http.Server{Handler: s.onlyHere(s.Handler()), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 14}
	go s.Alerts(ctx)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			if err := st.Flush(); err != nil {
				log.Print("save: ", err)
			}
			if keep := st.Keep(); keep > 0 {
				if err := st.Forget(keep); err != nil {
					log.Print("delete old findings: ", err)
				}
			}
			select {
			case <-t.C:
			case <-ctx.Done():
				c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				h.Shutdown(c)
				return
			}
		}
	}()
	err = h.Serve(l)
	if ctx.Err() != nil {
		<-ended
		return nil
	}
	return err
}

// come takes a ticket and signs its holder in.
func (s *Server) come(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Trickdrill", s.Version)
	if t := r.URL.Query().Get("ticket"); t == "" || !s.enter(t) {
		s.loginPage(w, http.StatusForbidden, "")
		return
	}
	const who = "you, on this laptop"
	if !s.act(w, who, "signed in") {
		return
	}
	s.start(w, who, admin)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
