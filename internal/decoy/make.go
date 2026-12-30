package decoy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"math/big"
	"strings"
)

// A fake key must not look fake: whoever can tell takes only the real ones. So
// each follows its maker's format, also where that holds a check.

const digits62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Checked adds what GitHub and npm put at the end of a token's 30 characters:
// their CRC-32 in base 62.
func Checked(body string) string {
	sum := make([]byte, 6)
	for i, n := 5, crc32.ChecksumIEEE([]byte(body)); i >= 0; i-- {
		sum[i] = digits62[n%62]
		n /= 62
	}
	return body + string(sum)
}

// awsID is an access key ID, which holds the number of an account: 12 digits.
func awsID() string {
	n, err := rand.Int(rand.Reader, big.NewInt(900_000_000_000))
	if err != nil {
		panic(err)
	}
	var b [10]byte
	rand.Read(b[:])
	account := uint64(n.Int64()) + 100_000_000_000
	var top [8]byte
	binary.BigEndian.PutUint64(top[:], 1<<47|account<<7|uint64(b[5]&0x7f))
	copy(b[:6], top[2:])
	return "AKIA" + base32.StdEncoding.EncodeToString(b[:])
}

// sshKey is a real Ed25519 key that nobody ever let in anywhere. Only what is
// random in it may be looked for: the rest is the same in every such key.
func sshKey(comment string) (content string, values []string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	var secret []bool // of each byte
	raw := func(b []byte, unique bool) {
		out.Write(b)
		for range b {
			secret = append(secret, unique)
		}
	}
	num := func(n int) { raw(binary.BigEndian.AppendUint32(nil, uint32(n)), false) }
	str := func(b []byte, unique bool) { num(len(b)); raw(b, unique) }
	const kind = "ssh-ed25519"
	raw([]byte("openssh-key-v1\x00"), false)
	str([]byte("none"), false)
	str([]byte("none"), false)
	str(nil, false)
	num(1)
	num(4 + len(kind) + 4 + len(pub))
	str([]byte(kind), false)
	str(pub, true)
	check := make([]byte, 4)
	rand.Read(check)
	size := 8 + 4 + len(kind) + 4 + len(pub) + 4 + len(priv) + 4 + len(comment)
	pad := (8 - size%8) % 8
	num(size + pad)
	raw(check, false)
	raw(check, false)
	str([]byte(kind), false)
	str(pub, true)
	str(priv, true)
	str([]byte(comment), false)
	for i := range pad {
		raw([]byte{byte(i + 1)}, false)
	}
	text := base64.StdEncoding.EncodeToString(out.Bytes())
	unique := func(i int) bool { // each character shows six bits
		from, to := i*6/8, (i*6+5)/8
		return to < len(secret) && secret[from] && secret[to]
	}
	var lines []string
	for at := 0; at < len(text); at += 70 {
		line := text[at:min(at+70, len(text))]
		lines = append(lines, line)
		for i := 0; i < len(line); {
			j := i
			for j < len(line) && unique(at+j) {
				j++
			}
			if j-i >= 16 {
				values = append(values, line[i:j])
			}
			i = max(j, i+1)
		}
	}
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Join(lines, "\n") + "\n-----END OPENSSH PRIVATE KEY-----\n", values
}

func one(of ...string) string { return of[Choice(len(of))] }

// host is a believable name inside a company. .internal is kept for private
// use, so on the internet it can never be someone's.
func host(role string) string {
	return role + "-" + random("abcdefghjkmnpqrstvwxyz23456789", 5) + "." + one("prod", "live", "core", "eu", "us") + ".internal"
}
