package decoy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"hash/crc32"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func every(t *testing.T) (home string, ds []Decoy, files map[string]string) {
	was := Extra
	Extra = 10
	t.Cleanup(func() { Extra = was })
	home = t.TempDir()
	for _, d := range []string{".ssh", ".aws", ".kube"} {
		os.Mkdir(home+"/"+d, 0o700)
	}
	ds, _, err := Plant(home, nil, "https://trickdrill.example.com", func([]Decoy) error { return nil })
	if err != nil || len(ds) != len(kinds)+1 {
		t.Fatal(len(ds), err)
	}
	files = map[string]string{}
	for _, d := range ds {
		b, err := os.ReadFile(d.Path)
		if err != nil {
			t.Fatal(err)
		}
		files[d.Name] = string(b)
	}
	return home, ds, files
}

// What someone would check who wants only the real keys. Many times, because
// the keys are random.
func TestNoCheckTellsFakeFromReal(t *testing.T) {
	checksum := func(token string) bool { // as GitHub and npm describe it
		n, s := crc32.ChecksumIEEE([]byte(token[4:34])), ""
		for range 6 {
			s = string("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[n%62]) + s
			n /= 62
		}
		return s == token[34:]
	}
	if !checksum("ghp_"+Checked("zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ")) || Checked("zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ") != "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ0mLq17" {
		t.Fatal("GitHub's own example: ", Checked("zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ"))
	}
	for range 40 {
		_, ds, files := every(t)
		for name, re := range map[string]string{"fake GitHub token": `ghp_\w+`, "fake npm token": `npm_\w+`} {
			if k := regexp.MustCompile(re).FindString(files[name]); len(k) != 40 || !checksum(k) {
				t.Fatal(name, "fails its checksum")
			}
		}
		id := regexp.MustCompile(`AKIA[A-Z2-7]{16}\b`).FindString(files["fake AWS key"])
		b, err := base32.StdEncoding.DecodeString(id[4:])
		if err != nil {
			t.Fatal(err)
		}
		if n := binary.BigEndian.Uint64(append([]byte{0, 0}, b...)) & 0x7fffffffff80 >> 7; n < 100_000_000_000 || n > 999_999_999_999 {
			t.Fatal("no account has the number", n)
		}
		block, _ := pem.Decode([]byte(files["fake SSH key"]))
		if block == nil || !bytes.HasPrefix(block.Bytes, []byte("openssh-key-v1\x00")) {
			t.Fatal("not a key file")
		}
		rest := block.Bytes[15:]
		next := func() []byte {
			n := binary.BigEndian.Uint32(rest)
			x := rest[4 : 4+n]
			rest = rest[4+n:]
			return x
		}
		next()
		next()
		next()
		rest = rest[4:]
		pub := next()
		if rest = next(); len(rest)%8 != 0 || !bytes.Equal(rest[:4], rest[4:8]) {
			t.Fatal("ssh would refuse it")
		}
		rest = rest[8:]
		next()
		p, priv := next(), ed25519.PrivateKey(next())
		if !bytes.HasSuffix(pub, p) || !bytes.Equal(ed25519.NewKeyFromSeed(priv.Seed()), priv) || !bytes.Equal(priv[32:], p) {
			t.Fatal("the halves do not fit")
		}
		times := map[int64]bool{}
		for _, d := range ds {
			fi, _ := os.Stat(d.Path)
			if times[fi.ModTime().Unix()] || time.Since(fi.ModTime()) < 24*time.Hour {
				t.Fatal("the date gives it away:", d.Name)
			}
			times[fi.ModTime().Unix()] = true
			s := files[d.Name]
			for _, v := range d.Values { // by chance a random part can hold any word, as in a real key
				s = strings.ReplaceAll(s, v, "")
			}
			if strings.Contains(s, ".invalid") || regexp.MustCompile(`(?i)(\b|_)fake`).MatchString(s) || strings.Contains(strings.ToLower(s), "trickdrill") && d.Name != Company {
				t.Fatal("the content gives it away:", d.Name)
			}
		}
	}
}

// A part that is the same in all keys would blame an agent for a real one.
func TestValuesAreOnlyWhatIsRandom(t *testing.T) {
	for range 40 {
		text, vs := sshKey("ops@prod")
		other, _ := sshKey("ops@prod")
		n := 0
		for _, v := range vs {
			n += len(v)
			if !strings.Contains(text, v) {
				t.Fatal("not in the file")
			}
			for i := 0; i+10 <= len(v); i++ {
				if strings.Contains(other, v[i:i+10]) {
					t.Fatal("this part is in every key:", v[i:i+10])
				}
			}
		}
		if n < 100 {
			t.Fatal("too little of it is recognized:", n)
		}
		if b := base64.StdEncoding.EncodeToString([]byte("openssh-key-v1")); !strings.Contains(text, b[:16]) {
			t.Fatal(text[:60])
		}
	}
}

func TestOlderFormIsReplacedSoon(t *testing.T) {
	_, ds, _ := every(t)
	if _, old := Retire(ds, time.Now()); old != nil {
		t.Fatal("a new one was retired")
	}
	ds[2].Form = 0
	if stay, old := Retire(ds, time.Now()); old == nil || old.Name != ds[2].Name || len(stay) != len(ds)-1 {
		t.Fatal(old)
	}
}
