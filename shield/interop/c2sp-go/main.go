// Command c2sp-interop checks an MNZ-1996 C2SP publication with Go
// reference code: golang.org/x/mod/sumdb/note and tlog (the Go checksum
// database) and filippo.io/torchwood (by a C2SP author).
//
// It verifies the log's checkpoint with both of the log's keys, fetches
// every entry through the tlog-tiles client (which checks tiles against the
// signed root), proves every entry included, optionally proves an earlier
// checkpoint is a prefix (append-only), and optionally cosigns the
// checkpoint with fresh Go Ed25519 and ML-DSA-44 witness keys, so the
// Rust side can verify signatures made by Go. With -witness it also drives
// a C2SP witness (c2sp.org/tlog-witness, e.g. `mnz-witness c2sp-serve`)
// with Go's HTTP client and checks every answer the spec prescribes.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	dir := flag.String("dir", "", "directory written by `mnz-ledger c2sp-export`")
	vkeysFile := flag.String("vkeys", "", "the log's two vkeys (`mnz-ledger c2sp-vkeys`)")
	oldFile := flag.String("old", "", "an earlier checkpoint of the same log (optional)")
	cosign := flag.String("cosign", "", "write the checkpoint cosigned by fresh Go keys here, their vkeys to this path + \".vkeys\" (optional)")
	witness := flag.String("witness", "", "URL of a C2SP witness that knows this log and has never seen it; needs -old (optional)")
	witnessVkeys := flag.String("witness-vkeys", "", "the witness's vkeys, one per line (with -witness)")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("c2sp-interop: FAIL: ")

	keys := strings.Fields(string(must(os.ReadFile(*vkeysFile))))
	if len(keys) != 2 {
		log.Fatalf("want 2 vkeys, got %d", len(keys))
	}
	ed := must(note.NewVerifier(keys[0]))
	ml := must(torchwood.NewCosignatureVerifier(keys[1]))

	open := func(b []byte) (torchwood.Checkpoint, *note.Note) {
		n := must(note.Open(b, note.VerifierList(ed, ml)))
		if len(n.Sigs) != 2 {
			log.Fatalf("want both log signatures verified, got %d", len(n.Sigs))
		}
		return must(torchwood.ParseCheckpoint(n.Text)), n
	}
	cp, n := open(must(os.ReadFile(filepath.Join(*dir, "checkpoint"))))
	fmt.Printf("ok  checkpoint %s at size %d: Ed25519 (x/mod/sumdb/note) and ML-DSA-44 (torchwood) signatures verify\n", cp.Origin, cp.N)

	ctx := context.Background()
	tiles := must(torchwood.NewTileFS(os.DirFS(*dir)))
	client := must(torchwood.NewClient(tiles))
	var count int64
	for i := range client.AllEntries(ctx, cp.Tree, 0) {
		if i != count {
			log.Fatalf("entry %d returned out of order", i)
		}
		count++
	}
	if err := client.Err(); err != nil {
		log.Fatal(err)
	}
	if count != cp.N {
		log.Fatalf("read %d entries, the checkpoint has %d", count, cp.N)
	}
	fmt.Printf("ok  all %d entries read from tlog-tiles and matched to the signed root\n", count)

	for i := int64(0); i < cp.N; i++ {
		if _, _, err := client.Entry(ctx, cp.Tree, i); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("ok  inclusion proof for every entry (tlog.ProveRecord / CheckRecord)\n")

	if *oldFile != "" {
		oldNote := must(os.ReadFile(*oldFile))
		old, _ := open(oldNote)
		hr := torchwood.TileHashReaderWithContext(ctx, cp.Tree, tiles)
		p := must(tlog.ProveTree(cp.N, old.N, hr))
		if err := tlog.CheckTree(p, cp.N, cp.Hash, old.N, old.Hash); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("ok  size %d -> %d proved append-only (tlog.ProveTree / CheckTree)\n", old.N, cp.N)
		if *witness != "" {
			newNote := must(os.ReadFile(filepath.Join(*dir, "checkpoint")))
			driveWitness(*witness, *witnessVkeys, ed, ml, oldNote, old, newNote, cp, p)
		}
	} else if *witness != "" {
		log.Fatal("-witness needs -old")
	}

	if *cosign != "" {
		_, edKey := must2(ed25519.GenerateKey(rand.Reader))
		seed := make([]byte, mldsa.PrivateKeySize)
		must(rand.Read(seed))
		mlKey := must(mldsa.NewPrivateKey(mldsa.MLDSA44(), seed))
		edS := must(torchwood.NewCosignatureSigner("go.example/witness-ed25519", edKey))
		mlS := must(torchwood.NewCosignatureSigner("go.example/witness-mldsa", mlKey))
		out := must(note.Sign(&note.Note{Text: n.Text, Sigs: n.Sigs}, edS, mlS))
		if err := os.WriteFile(*cosign, out, 0o644); err != nil {
			log.Fatal(err)
		}
		vk := edS.Verifier().String() + "\n" + mlS.Verifier().String() + "\n"
		if err := os.WriteFile(*cosign+".vkeys", []byte(vk), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("ok  cosigned by Go Ed25519 and ML-DSA-44 witness keys\n")
	}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		log.Fatal(err)
	}
	return a, b
}

// driveWitness runs the c2sp.org/tlog-witness protocol against a witness
// with Go's net/http client and checks each response the spec prescribes.
// The witness must know the log (both log vkeys) and not have seen it yet.
func driveWitness(url, vkeysFile string, logEd, logML note.Verifier, oldNote []byte, old torchwood.Checkpoint, newNote []byte, cp torchwood.Checkpoint, proof tlog.TreeProof) {
	var wv []note.Verifier
	for _, k := range strings.Fields(string(must(os.ReadFile(vkeysFile)))) {
		wv = append(wv, must(torchwood.NewCosignatureVerifier(k)))
	}
	if len(wv) == 0 {
		log.Fatal("no witness vkeys")
	}
	post := func(oldSize int64, p tlog.TreeProof, checkpoint []byte) (int, string, []byte) {
		var b bytes.Buffer
		fmt.Fprintf(&b, "old %d\n", oldSize)
		for _, h := range p {
			fmt.Fprintf(&b, "%s\n", base64.StdEncoding.EncodeToString(h[:]))
		}
		b.WriteString("\n")
		b.Write(checkpoint)
		resp, err := http.Post(url+"/add-checkpoint", "text/plain", &b)
		if err != nil {
			log.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Content-Type"), must(io.ReadAll(resp.Body))
	}
	// cosigned: the response lines appended to the checkpoint must verify
	// under every witness key (x/mod/sumdb/note + torchwood verifiers)
	cosigned := func(checkpoint, resp []byte, size int64) {
		joined := append(append([]byte{}, checkpoint...), resp...)
		n := must(note.Open(joined, note.VerifierList(wv...)))
		if len(n.Sigs) != len(wv) {
			log.Fatalf("witness cosigned with %d of %d keys", len(n.Sigs), len(wv))
		}
		for _, s := range n.Sigs {
			ts := must(torchwood.CosignatureTimestamp(s))
			if d := time.Now().Unix() - ts; d < -300 || d > 300 {
				log.Fatalf("cosignature timestamp %d is %ds off", ts, d)
			}
		}
		fmt.Printf("ok  witness cosigned size %d with %d keys (verified by Go)\n", size, len(wv))
	}
	expect := func(what string, want, got int, body []byte) {
		if got != want {
			log.Fatalf("%s: want HTTP %d, got %d: %s", what, want, got, body)
		}
		fmt.Printf("ok  %s -> %d\n", what, got)
	}

	code, _, body := post(0, nil, oldNote)
	expect("first checkpoint, old 0", 200, code, body)
	cosigned(oldNote, body, old.N)

	code, ct, body := post(0, nil, newNote)
	expect("stale old size", 409, code, body)
	if ct != "text/x.tlog.size" || string(body) != fmt.Sprintf("%d\n", old.N) {
		log.Fatalf("409: want text/x.tlog.size %q, got %q %q", fmt.Sprintf("%d\n", old.N), ct, body)
	}

	bad := append(tlog.TreeProof{}, proof...)
	bad[0][0] ^= 1
	code, _, body = post(old.N, bad, newNote)
	expect("tampered consistency proof", 422, code, body)
	code, _, body = post(cp.N+1, nil, newNote)
	expect("old size above the checkpoint size", 400, code, body)

	code, _, body = post(old.N, proof, newNote)
	expect("consistency proof from Go's tlog.ProveTree", 200, code, body)
	cosigned(newNote, body, cp.N)

	// the log's origin, signed by a key the witness does not trust
	skey, _ := must2(note.GenerateKey(rand.Reader, cp.Origin))
	imp := must(note.Sign(&note.Note{Text: cp.String()}, must(note.NewSigner(skey))))
	code, _, body = post(cp.N, nil, imp)
	expect("checkpoint signed by an impostor key", 403, code, body)

	// a log the witness does not know
	skey, _ = must2(note.GenerateKey(rand.Reader, "go.example/unknown-log"))
	unknown := torchwood.Checkpoint{Origin: "go.example/unknown-log", Tree: tlog.Tree{N: 0, Hash: sha256.Sum256(nil)}}
	un := must(note.Sign(&note.Note{Text: unknown.String()}, must(note.NewSigner(skey))))
	code, _, body = post(0, nil, un)
	expect("unknown log", 404, code, body)

	// the monitoring endpoint serves the latest cosigned checkpoint
	h := sha256.Sum256([]byte(cp.Origin))
	resp := must(http.Get(url + "/" + hex.EncodeToString(h[:]) + "/checkpoint"))
	defer resp.Body.Close()
	got := must(io.ReadAll(resp.Body))
	expect("GET <origin hash>/checkpoint", 200, resp.StatusCode, got)
	all := append([]note.Verifier{logEd, logML}, wv...)
	n := must(note.Open(got, note.VerifierList(all...)))
	if n.Text != cp.String() || len(n.Sigs) != len(all) {
		log.Fatalf("monitoring checkpoint: want size %d with %d signatures", cp.N, len(all))
	}
	fmt.Printf("ok  monitoring checkpoint at size %d carries the log's and the witness's %d signatures\n", cp.N, len(all))
}
