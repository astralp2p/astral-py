// Command vfsvectors prints the wire vectors astral-py's tests/test_api_vfs.py
// reads from tests/vectors/vfs_types.json, under that file's "Vectors" key.
//
// To run it, copy this file to cmd/vfsvectors/main.go in a tree of astral-go
// ed08bb35 (git archive ed08bb35), the head of astral-go pull request #246,
// and run `go run ./cmd/vfsvectors` there. The SDK never builds or imports it.
//
// Every value is that tree's own api/vfs type, encoded by its own WriteTo,
// json.Marshal and astral.ResolveObjectID.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/astralp2p/astral-go/api/auth"
	"github.com/astralp2p/astral-go/api/vfs"
	"github.com/astralp2p/astral-go/astral"
)

type vector struct {
	Name      string
	Type      string
	Payload   string
	JSON      json.RawMessage
	ObjectID  string
	Blueprint string `json:",omitempty"`
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func payload(o astral.Object) string {
	var b bytesWriter
	must(o.WriteTo(&b))
	return hex.EncodeToString(b)
}

type bytesWriter []byte

func (b *bytesWriter) Write(p []byte) (int, error) { *b = append(*b, p...); return len(p), nil }

func blueprint(o astral.Object) string {
	bp := must(astral.BlueprintOf(o))
	return payload(bp)
}

func vec(name string, o astral.Object, withBlueprint bool) vector {
	v := vector{
		Name:     name,
		Type:     o.ObjectType(),
		Payload:  payload(o),
		JSON:     must(json.Marshal(o)),
		ObjectID: must(astral.ResolveObjectID(o)).String(),
	}
	if withBlueprint {
		v.Blueprint = blueprint(o)
	}
	return v
}

func main() {
	vfsID := must(astral.ParseIdentity("03b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"))
	actor := must(astral.ParseIdentity("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
	id := must(astral.ParseID("data1rq4d1hh59rce647e31c8yabupjmiwzrctjwbffm5tjp6gebqedu7j"))
	mod := astral.Time(time.Unix(0, 1767225600123456789))
	created := astral.Time(time.Unix(0, 1767139200987654321))
	epoch := astral.Time(time.Unix(0, 0))
	check := auth.Check{Nonce: astral.Nonce(0x0102030405060708), ActorID: actor}

	refBundle := astral.NewBundle()
	if err := refBundle.Append(vfsID, &vfs.Ref{VFS: vfsID, Name: "notes"}); err != nil {
		panic(err)
	}

	out := []vector{
		vec("entry_full", &vfs.Entry{Name: "a.txt", ID: *id, Flags: 0, ModTime: mod, CreationTime: created}, true),
		vec("entry_folder", &vfs.Entry{Name: "drafts", ID: *id, Flags: vfs.FlagFolder, ModTime: mod, CreationTime: created}, false),
		// The SDK's zero time is the Unix epoch, not Go's year 1, whose int64
		// nanoseconds wrap (test_api_auth pins that divergence).
		vec("entry_zero", &vfs.Entry{ModTime: epoch, CreationTime: epoch}, false),
		vec("info_full", &vfs.Info{
			VFS: vfsID, Name: "notes", Root: *id, Usage: 6, Quota: 1073741824, Inodes: 1,
			InodeLimit: 1000000, Evaluator: "astral://03b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1:vfs.authorize",
			IdentityUsage: 12, IdentityQuota: 4294967296, IdentityInodes: 3, IdentityInodeLimit: 5000,
		}, true),
		vec("info_zero", &vfs.Info{}, false),
		vec("ref_full", &vfs.Ref{VFS: vfsID, Name: "default"}, true),
		vec("ref_zero", &vfs.Ref{}, false),
		vec("read_action_full", &vfs.ReadAction{Check: check, VFSID: vfsID, Name: "default", Path: "/notes/a.txt"}, true),
		vec("read_action_zero", &vfs.ReadAction{}, false),
		vec("write_action_full", &vfs.WriteAction{Check: check, VFSID: vfsID, Name: "notes", Path: "/a.txt"}, true),
		vec("write_action_zero", &vfs.WriteAction{}, false),
		vec("manage_action_full", &vfs.ManageAction{Check: check, VFSID: vfsID, Name: "notes"}, true),
		vec("manage_action_identity", &vfs.ManageAction{Check: check, VFSID: vfsID}, false),
		vec("manage_action_zero", &vfs.ManageAction{}, false),
		vec("read_clause_ref", &auth.Clause{Type: "mod.vfs.read_action", Constraints: refBundle, Delegation: 1}, false),
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
