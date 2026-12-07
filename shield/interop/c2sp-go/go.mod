// Interop check only: never part of MNZ-1996 itself. It reads what
// mnz-ledger publishes with the Go reference implementations of C2SP.
module mnz1996/interop/c2sp

go 1.27.0

require (
	filippo.io/torchwood v0.11.0
	golang.org/x/mod v0.43.0
)

// The reference C2SP witness (c2sp.org/tlog-witness) and its key tools, at
// the same pinned torchwood version: mnz-ledger submits to it in the
// interop script.
tool (
	filippo.io/torchwood/cmd/liteagent
	filippo.io/torchwood/cmd/litewitness
	filippo.io/torchwood/cmd/witnessctl
)
