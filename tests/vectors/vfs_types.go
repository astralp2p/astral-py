// Command vfsvectors prints the wire vectors astral-py's tests/test_api_vfs.py
// reads from tests/vectors/vfs_types.json, under that file's "Vectors" key.
//
// To run it, copy this file to cmd/vfsvectors/main.go in a tree of astral-go
// main e74fe6bd (git archive e74fe6bd) and run `go run ./cmd/vfsvectors` there.
// The SDK never builds or imports it.
//
// It is built inside a tree of astral-go main e74fe6bd. mod.vfs.entry is that
// tree's own api/vfs.Entry. The named-VFS types are not in that tree, so each
// is a local struct with the type name and the field list the wire spec of the
// parent ticket gives, encoded by astral-go's own reflective codec
// (astral.Objectify), as api/vfs encodes its types at e74fe6bd. The actions
// embed that tree's auth.Check by value, as api/vfs's actions do.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/astralp2p/astral-go/api/auth"
	"github.com/astralp2p/astral-go/api/vfs"
	"github.com/astralp2p/astral-go/astral"
)

type Info struct {
	VFS                *astral.Identity
	Name               astral.String8
	Root               astral.ObjectID
	Usage              astral.Uint64
	Quota              astral.Uint64
	Inodes             astral.Uint64
	InodeLimit         astral.Uint64
	Evaluator          astral.String8
	IdentityUsage      astral.Uint64
	IdentityQuota      astral.Uint64
	IdentityInodes     astral.Uint64
	IdentityInodeLimit astral.Uint64
}

func (Info) ObjectType() string                     { return "mod.vfs.info" }
func (i Info) WriteTo(w io.Writer) (int64, error)   { return astral.Objectify(&i).WriteTo(w) }
func (i *Info) ReadFrom(r io.Reader) (int64, error) { return astral.Objectify(i).ReadFrom(r) }
func (i Info) MarshalJSON() ([]byte, error)         { return astral.Objectify(&i).MarshalJSON() }

type Ref struct {
	VFS  *astral.Identity
	Name astral.String8
}

func (Ref) ObjectType() string                     { return "mod.vfs.ref" }
func (x Ref) WriteTo(w io.Writer) (int64, error)   { return astral.Objectify(&x).WriteTo(w) }
func (x *Ref) ReadFrom(r io.Reader) (int64, error) { return astral.Objectify(x).ReadFrom(r) }
func (x Ref) MarshalJSON() ([]byte, error)         { return astral.Objectify(&x).MarshalJSON() }

type ReadAction struct {
	auth.Check
	VFSID *astral.Identity
	Name  astral.String8
	Path  astral.String16
}

func (ReadAction) ObjectType() string                     { return "mod.vfs.read_action" }
func (a ReadAction) WriteTo(w io.Writer) (int64, error)   { return astral.Objectify(&a).WriteTo(w) }
func (a *ReadAction) ReadFrom(r io.Reader) (int64, error) { return astral.Objectify(a).ReadFrom(r) }

type WriteAction struct {
	auth.Check
	VFSID *astral.Identity
	Name  astral.String8
	Path  astral.String16
}

func (WriteAction) ObjectType() string                     { return "mod.vfs.write_action" }
func (a WriteAction) WriteTo(w io.Writer) (int64, error)   { return astral.Objectify(&a).WriteTo(w) }
func (a *WriteAction) ReadFrom(r io.Reader) (int64, error) { return astral.Objectify(a).ReadFrom(r) }

type ManageAction struct {
	auth.Check
	VFSID *astral.Identity
	Name  astral.String8
}

func (ManageAction) ObjectType() string                     { return "mod.vfs.manage_action" }
func (a ManageAction) WriteTo(w io.Writer) (int64, error)   { return astral.Objectify(&a).WriteTo(w) }
func (a *ManageAction) ReadFrom(r io.Reader) (int64, error) { return astral.Objectify(a).ReadFrom(r) }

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
	if err := refBundle.Append(vfsID, &Ref{VFS: vfsID, Name: "notes"}); err != nil {
		panic(err)
	}

	out := []vector{
		vec("entry_full", &vfs.Entry{Name: "a.txt", ID: *id, Flags: 0, ModTime: mod, CreationTime: created}, true),
		vec("entry_folder", &vfs.Entry{Name: "drafts", ID: *id, Flags: vfs.FlagFolder, ModTime: mod, CreationTime: created}, false),
		// The SDK's zero time is the Unix epoch, not Go's year 1, whose int64
		// nanoseconds wrap (test_api_auth pins that divergence).
		vec("entry_zero", &vfs.Entry{ModTime: epoch, CreationTime: epoch}, false),
		vec("info_full", &Info{
			VFS: vfsID, Name: "notes", Root: *id, Usage: 6, Quota: 1073741824, Inodes: 1,
			InodeLimit: 1000000, Evaluator: "astral://03b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1:vfs.authorize",
			IdentityUsage: 12, IdentityQuota: 4294967296, IdentityInodes: 3, IdentityInodeLimit: 5000,
		}, true),
		vec("info_zero", &Info{}, false),
		vec("ref_full", &Ref{VFS: vfsID, Name: "default"}, true),
		vec("ref_zero", &Ref{}, false),
		vec("read_action_full", &ReadAction{Check: check, VFSID: vfsID, Name: "default", Path: "/notes/a.txt"}, true),
		vec("read_action_zero", &ReadAction{}, false),
		vec("write_action_full", &WriteAction{Check: check, VFSID: vfsID, Name: "notes", Path: "/a.txt"}, true),
		vec("write_action_zero", &WriteAction{}, false),
		vec("manage_action_full", &ManageAction{Check: check, VFSID: vfsID, Name: "notes"}, true),
		vec("manage_action_identity", &ManageAction{Check: check, VFSID: vfsID}, false),
		vec("manage_action_zero", &ManageAction{}, false),
		vec("read_clause_ref", &auth.Clause{Type: "mod.vfs.read_action", Constraints: refBundle, Delegation: 1}, false),
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
