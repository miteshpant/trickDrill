package report

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"time"
)

// An evidence file (.tdz) is an ordinary zip file with every format, a list of
// their hashes, and a signature over that list.
const (
	sealFormat = "trickdrill.evidence/1"
	maxFile    = 64 << 20
	maxFiles   = 12
	maxItems   = 200000
)

// Manifest is the signed list.
type Manifest struct {
	Format  string            `json:"format"`
	Made    time.Time         `json:"made"`
	By      string            `json:"by"`
	Version string            `json:"version"`
	Covers  string            `json:"covers"`
	Warning string            `json:"warning,omitempty"`
	Count   int               `json:"findings"`
	Files   map[string]string `json:"sha256"`
	Key     string            `json:"key"`
	History json.RawMessage   `json:"checkpoint,omitempty"` // of the server's history at that time
}

// Seal writes an evidence file.
func (r Report) Seal(w io.Writer, key ed25519.PrivateKey, history []byte) error {
	m := Manifest{Format: sealFormat, Made: r.Made.UTC(), By: r.By, Version: r.Version, Covers: r.Chosen, Warning: r.Warning, Count: len(r.Items),
		Files: map[string]string{}, Key: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), History: history}
	z := zip.NewWriter(w)
	put := func(name string, b []byte) error {
		f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: r.Made.UTC()})
		if err == nil {
			_, err = f.Write(b)
		}
		return err
	}
	for _, k := range Kinds {
		if k.Name == "tdz" {
			continue
		}
		var b bytes.Buffer
		if err := r.Write(&b, k.Name); err != nil {
			return err
		}
		if b.Len() > maxFile {
			return errors.New("too much for one evidence file; choose a shorter time")
		}
		sum := sha256.Sum256(b.Bytes())
		m.Files[k.File] = hex.EncodeToString(sum[:])
		if err := put(k.File, b.Bytes()); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := put("manifest.json", b); err != nil {
		return err
	}
	if err := put("manifest.sig", []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, b))+"\n")); err != nil {
		return err
	}
	return z.Close()
}

// Verify checks an evidence file from anyone. It writes nothing to disk.
func Verify(b []byte) (m Manifest, items []Item, err error) {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return m, nil, errors.New("this is not an evidence file")
	}
	if len(z.File) > maxFiles {
		return m, nil, errors.New("it holds more files than an evidence file has")
	}
	got := map[string][]byte{}
	for _, f := range z.File {
		if got[f.Name] != nil || f.Name != path.Base(f.Name) || !f.Mode().IsRegular() {
			return m, nil, fmt.Errorf("it holds a file that does not belong there: %q", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			return m, nil, fmt.Errorf("%q cannot be read", f.Name)
		}
		c, err := io.ReadAll(io.LimitReader(r, maxFile+1)) // whatever size it claims
		r.Close()
		if err != nil {
			return m, nil, fmt.Errorf("%q was changed or is damaged", f.Name)
		}
		if len(c) > maxFile {
			return m, nil, fmt.Errorf("%q is too large", f.Name)
		}
		got[f.Name] = append([]byte{}, c...)
	}
	man := got["manifest.json"]
	sig, e1 := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(got["manifest.sig"])))
	if man == nil || e1 != nil || json.Unmarshal(man, &m) != nil {
		return m, nil, errors.New("its signed list is missing or damaged")
	}
	if m.Format != sealFormat {
		return m, nil, fmt.Errorf("this version cannot read %q", printable(m.Format))
	}
	key, err := base64.StdEncoding.DecodeString(m.Key)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, man, sig) {
		return m, nil, errors.New("the signature is wrong: the list of files was changed")
	}
	for name, want := range m.Files {
		sum := sha256.Sum256(got[name])
		if got[name] == nil || hex.EncodeToString(sum[:]) != want {
			return m, nil, fmt.Errorf("%q was changed or is missing", printable(name))
		}
	}
	for name := range got {
		if m.Files[name] == "" && name != "manifest.json" && name != "manifest.sig" {
			return m, nil, fmt.Errorf("%q was added", printable(name))
		}
	}
	if m.Files["findings.jsonl"] == "" {
		return m, nil, errors.New("it holds no findings.jsonl")
	}
	if items, err = Read(bytes.NewReader(got["findings.jsonl"]), maxItems); err != nil {
		return m, nil, err
	}
	if len(items) != m.Count {
		return m, nil, errors.New("the number of findings is not the one it states")
	}
	m.By, m.Covers, m.Warning, m.Version = printable(m.By), printable(m.Covers), printable(m.Warning), printable(m.Version)
	return m, items, nil
}
