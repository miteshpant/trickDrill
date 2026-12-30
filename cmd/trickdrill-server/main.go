// Command trickdrill-server collects findings from laptops.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miteshpant/trickdrill/internal/server"
	"github.com/miteshpant/trickdrill/internal/uplink"
)

var version = "dev" // set when a release is built

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "trickdrill-server:", err)
		os.Exit(1)
	}
}

func run() error {
	data := flag.String("data", dataFolder, "folder for the server's data")
	listen := flag.String("listen", "127.0.0.1:8088", "address to listen on")
	url := flag.String("url", "", "how laptops reach it, for example https://trickdrill.example.com")
	cert := flag.String("tls-cert", "", "certificate file")
	key := flag.String("tls-key", "", "certificate key file")
	proxy := flag.Bool("behind-proxy", false, "a proxy in front of it provides https")
	keep := flag.Int("keep-days", -1, "delete findings after this many days; 0 keeps them (if not given: 180 for a data folder made by this version, else 0)")
	ssoFile := flag.String("sso", "", "single sign-on settings file")
	canary := flag.String("canary-url", "", "another address of this server, whose name does not give it away, for the fake key that calls here")
	check := flag.Bool("check-history", false, "check that findings and actions were not changed, and stop")
	point := flag.String("checkpoint", "", "with --check-history: a checkpoint file kept elsewhere")
	accept := flag.Bool("accept-history", false, "after the history was found changed: go on with what is there, and stop")
	imp := flag.String("import", "", "take in an evidence file (tdz) from elsewhere, and stop")
	backup := flag.String("backup", "", "write the data folder to this file, also while the server runs, and stop")
	restore := flag.String("restore", "", "unpack a backup into the --data folder, which must be new, and stop")
	send := flag.String("send", "", "file that says where findings and reports go by themselves")
	reset := flag.Bool("new-admin-token", false, "make a new administrator token, print it and stop")
	demo := flag.Bool("demo", false, "show the page of a made-up company, without a sign-in; nothing can be changed and nothing is kept")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flag.Arg(0))
	}
	if *demo { // it must not touch a real server's data, nor look as if it kept something
		var wrong string
		flag.Visit(func(f *flag.Flag) {
			if !strings.Contains(" demo data listen url tls-cert tls-key behind-proxy ", " "+f.Name+" ") {
				wrong = f.Name
			}
		})
		if wrong != "" {
			return fmt.Errorf("--%s does not go with --demo", wrong)
		}
	}
	if (*cert == "") != (*key == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	if *keep < -1 {
		return errors.New("--keep-days cannot be negative")
	}
	if *backup != "" || *restore != "" {
		do, say := server.Backup, "Written to "+*backup+". Keep it as safe as the data folder: it holds the key that signs evidence.\n"
		from, to := *data, *backup
		if *restore != "" {
			do, say, from, to = server.Restore, "Restored into "+*data+".\n", *restore, *data
		}
		out, err := do(from, to)
		if err != nil {
			return err
		}
		fmt.Print(out, say)
		return nil
	}
	if *check {
		var c *server.Checkpoint
		if *point != "" {
			b, err := os.ReadFile(*point)
			if err != nil {
				return err
			}
			c = &server.Checkpoint{}
			if err := json.Unmarshal(b, c); err != nil {
				return err
			}
		}
		out, err := server.CheckHistory(*data, c)
		fmt.Print(out)
		return err
	}
	if *imp != "" {
		by, err := server.Import(*data, *imp)
		if err != nil {
			return fmt.Errorf("not imported: %w", err)
		}
		fmt.Println("Imported evidence from", by+". It is on the page under Reports.")
		return nil
	}
	noToken, own := os.Getenv("TRICKDRILL_DISABLE_ADMIN_TOKEN") == "1", os.Getenv("TRICKDRILL_ADMIN_TOKEN")
	var sso *server.SSO
	if *ssoFile != "" {
		var err error
		if sso, err = server.LoadSSO(*ssoFile, os.Getenv("TRICKDRILL_OIDC_CLIENT_SECRET")); err != nil {
			return err
		}
	} else if noToken {
		return errors.New("without the administrator token nobody could sign in; set up single sign-on first, with --sso")
	}
	var sending *server.Sending
	if *send != "" {
		var err error
		if sending, err = server.LoadSending(*send, version); err != nil {
			return err
		}
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	local := host == "localhost" || ip != nil && ip.IsLoopback()
	if !local && *cert == "" && !*proxy {
		return errors.New("other machines could reach it without https; give --tls-cert and --tls-key, or --behind-proxy")
	}
	if *url == "" {
		if !local {
			return errors.New("say how laptops reach it, with --url https://...")
		}
		*url = "http://" + *listen
		if *cert != "" {
			*url = "https://" + *listen
		}
	}
	if *url, err = uplink.CheckURL(*url); err != nil {
		return err
	}
	if *canary != "" {
		if *canary, err = uplink.CheckURL(*canary); err != nil {
			return err
		}
	}
	var ln net.Listener
	if !*accept && !*reset { // before the data: a token must not be made and shown, and then not start
		if ln, err = listenOn(*listen, *data); err != nil {
			return err
		}
		defer ln.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	web := &http.Server{Addr: *listen, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 14}
	serve := func() error {
		err := error(nil)
		if *cert != "" {
			err = web.ServeTLS(ln, *cert, *key)
		} else {
			err = web.Serve(ln)
		}
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		return err
	}
	if *demo {
		d, err := server.NewDemo(*url, version, *data)
		if err != nil {
			return err
		}
		web.Handler = d
		go d.Run(ctx)
		go func() {
			<-ctx.Done()
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			web.Shutdown(c)
		}()
		fmt.Printf("A made-up company to look at: %s\nNobody signs in, nothing can be changed, and nothing is kept. Stop it with Ctrl+C.\n", *url)
		return serve()
	}
	store, token, err := server.Open(*data, time.Now)
	if err != nil {
		return err
	}
	switch {
	case *accept:
		return errors.Join(store.AcceptHistory(), store.Close())
	case *reset:
		if token == "" {
			token, err = store.ResetAdminToken()
		}
		if err == nil {
			err = store.Did("command line", "made a new administrator token")
		}
		if err = errors.Join(err, store.Close()); err == nil {
			fmt.Println(token)
		}
		return err
	case noToken:
		err = store.SetAdminToken("")
	case own != "":
		err = store.SetAdminToken(own)
	case token != "":
		fmt.Printf("Administrator token, shown once and stored hashed:\n\n  %s\n\n", token)
	default:
		fmt.Printf("Sign in with the administrator token that the first start showed (data folder: %s).\n"+
			"If you do not have it, stop this server and run: trickdrill-server%s --new-admin-token\n\n", whole(*data), dataFlag(*data))
	}
	if err != nil {
		store.Close()
		return err
	}
	if *keep == -1 {
		*keep = store.Keep()
	}
	if *keep > 0 {
		fmt.Printf("Findings are deleted after %d days (--keep-days).\n", *keep)
	}
	forget := func() {
		if *keep > 0 {
			if err := store.Forget(*keep); err != nil {
				log.Print("delete old findings: ", err)
			}
		}
	}
	forget()
	s := server.New(store, *url)
	s.SSO, s.CanaryURL, s.Proxy = sso, *canary, *proxy
	s.Sending, s.Version = sending, version
	web.Handler = s.Handler()
	fmt.Println("TrickDrill server at", *url)
	go s.Alerts(ctx)
	go s.Send(ctx)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := store.Flush(); err != nil {
					log.Print("save: ", err)
				}
				if err := store.Silent(); err != nil {
					log.Print("store: ", err)
				}
				forget()
			case <-ctx.Done():
				c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				web.Shutdown(c)
				return
			}
		}
	}()
	return errors.Join(serve(), store.Close())
}

const dataFolder = "trickdrill-data"

// listenOn takes the address. If something else has it, it says what to run
// instead: often that is the page of "trickdrill up" on the same laptop.
func listenOn(addr, data string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil || !taken(err) {
		return ln, err
	}
	host, _, _ := net.SplitHostPort(addr)
	for p := 8200; p < 8300; p++ {
		other := net.JoinHostPort(host, strconv.Itoa(p))
		if l, err := net.Listen("tcp", other); err == nil {
			l.Close()
			return nil, fmt.Errorf(`something else on this machine already uses %s.
It can be your own page from "trickdrill up", or a server that is running already. Nothing was started or changed.

To use another port, start it with this, plus your other options:

  trickdrill-server%s --listen %s

Laptops that joined at the old address do not follow; they must join again.`, addr, dataFlag(data), other)
		}
	}
	return nil, err
}

func taken(err error) bool {
	const windows = syscall.Errno(10048) // WSAEADDRINUSE, which Go does not map
	return errors.Is(err, syscall.EADDRINUSE) || runtime.GOOS == "windows" && errors.Is(err, windows)
}

func dataFlag(data string) string {
	if data == dataFolder {
		return ""
	}
	if strings.ContainsAny(data, " '\"$&;()\\`*?") {
		return ` --data "` + data + `"`
	}
	return " --data " + data
}

func whole(path string) string {
	if p, err := filepath.Abs(path); err == nil {
		return p
	}
	return path
}
