// Command c2sp-interop checks an MNZ-1996 C2SP publication with Go
// reference code: golang.org/x/mod/sumdb/note and tlog (the Go checksum
// database) and filippo.io/torchwood (by a C2SP author).
//
// It verifies the log's checkpoint with both of the log's keys, fetches
// every entry through the tlog-tiles client (which checks tiles against the
// signed root), proves every entry included, optionally proves an earlier
// checkpoint is a prefix (append-only), and optionally cosigns the
// checkpoint with fresh Go Ed25519 and ML-DSA-44 witness keys, so the
// Rust side can verify signatures made by Go.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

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
		old, _ := open(must(os.ReadFile(*oldFile)))
		hr := torchwood.TileHashReaderWithContext(ctx, cp.Tree, tiles)
		p := must(tlog.ProveTree(cp.N, old.N, hr))
		if err := tlog.CheckTree(p, cp.N, cp.Hash, old.N, old.Hash); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("ok  size %d -> %d proved append-only (tlog.ProveTree / CheckTree)\n", old.N, cp.N)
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
