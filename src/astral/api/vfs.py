"""`vfs.*` -- named virtual filesystems: folders and files kept by identity
and name.

A VFS belongs to an identity and has a name. One identity may hold several
VFSes, told apart by name, and the VFS named `DEFAULT_NAME` is the one every
op uses when the caller names none. Fourteen ops have a client below.

| Op | Mode | Answer | Notes |
|---|---|---|---|
| `vfs.volumes` | ST | `mod.vfs.info` per VFS, then `eos` | takes no `vfs` and no `name` |
| `vfs.create` | RR | `ack` | `vfs` required, **mutates** |
| `vfs.set_quota` | RR | `ack` | `vfs` required, takes no `name`, acts on the identity, **mutates** |
| `vfs.set_evaluator` | RR | `ack` | `vfs` required, takes no `name`, acts on the identity, **mutates** |
| `vfs.ls` | ST | `mod.vfs.entry` per entry, then `eos` | |
| `vfs.stat` | RR | `mod.vfs.entry` | |
| `vfs.statfs` | RR | `mod.vfs.info` | |
| `vfs.read` | RAW | the file's bytes | every failure is a query rejection |
| `vfs.write` | writer | `ack`, then `mod.vfs.entry` after the commit | content travels on the body, **mutates** |
| `vfs.mkdir` | RR | `ack` | **mutates** |
| `vfs.move` | RR | `mod.vfs.entry` | **mutates** |
| `vfs.remove` | RR | `ack` | **mutates** |
| `vfs.touch` | RR | `mod.vfs.entry` | sets the node's time, **mutates** |
| `vfs.chtimes` | RR | `mod.vfs.entry` | sets the caller's time, **mutates** |

`vfs.authorize` has no client here. An app that evaluates its own VFS serves
that op, and the node calls it; no app calls it.

## Where the facts come from

**The types are read at astral-go `72c6462a`, ahead of its merge.** That
revision is the head of astral-go pull request #246, which declares named
VFSes in `api/vfs`: `Name` in `mod.vfs.info` and in the three actions,
`mod.vfs.ref`, the identity's limits and the VFS's own usage in
`mod.vfs.info`, `DefaultName`, `ErrInvalidName`, `ErrNoVFSesLeft` and the
method name `vfs.chtimes`. It follows the wire spec of the parent ticket
"VFS: add named VFSes (every op takes a name)"
(https://wiki.satforge.dev/doc/vfs-add-named-vfses-every-op-takes-a-name-JXFwaDKspJ,
Solution plan, Wire spec), which is the authority for how the node treats
`name`. No astrald or astral-docs revision carried named VFSes when this
module was written, and no node running them was queried. The bytes of every
type are pinned in `tests/test_api_vfs.py` against that revision's own types
(`tests/vectors/vfs_types.json`).

The ops are read at astrald master `e4b41fca` (`mod/vfs/src`) and astral-docs
master `daaa334f` (`protocols/vfs`), the merges that added `vfs.chtimes` and
made `vfs.touch` set the node's time: the argument names, the answers and the
error texts. Each claim names its file.

## Names

**Every op that takes `vfs` takes `name` too, except `vfs.set_quota` and
`vfs.set_evaluator`, and sends it only when the caller gives one.** Those two
act on the identity: its limits and its evaluator cover every VFS of it. The node reads a missing `name` as `default`, so a call
without one acts on the default VFS exactly as it did before VFSes had names.
An empty `name` is sent as given, and the node answers it `invalid name`. A
name follows the rules of an entry name: valid UTF-8 of 1 to 255 bytes, no
`/`, no NUL, and not `.` or `..`. This client checks only that a name is a
string. The node applies the rules when it looks up the VFS, after it
authorizes the caller, and answers `invalid name` there.

**`vfs` is an identity, never a directory name.** Every op binds it as
`*astral.Identity`, which parses 66 hex characters or `anyone` and nothing else
(astral-go `astral/identity.go` `ParseIdentity` at `72c6462a`). This client
parses the argument and refuses a name, as `astral.api.nodes` does. Omitted,
it defaults to the caller on every op that does not require it.

## Answers

Every op but `vfs.read` accepts the query and answers an `error_message` when
it refuses, which surfaces as `RemoteError` with one of the `ERR_*` texts
below. `vfs.read` answers raw bytes, so every failure rejects the query and
carries no reason (astrald `mod/vfs/src/op_read.go` `OpRead` at `e4b41fca`),
which surfaces as `QueryRejected`; `vfs.stat` tells the reason.
"""

from __future__ import annotations

from typing import Any, Final, Sequence

from .. import querystring
from ..errors import BadArgument, BadArgumentType, ParseError
from ..object import Ack
from ..record import record, wire
from ..spec import Primitive, Ptr, Spec
# `Nonce` annotates the field every action inherits from `auth.Check`, and
# `inspect.signature(..., eval_str=True)` resolves it in this module.
from ..types import Identity, Nonce, ObjectID, Time  # noqa: F401
from .auth import Check
from .base import ModuleClient
from .objects import WriterContext

__all__ = [
    "DEFAULT_NAME",
    "ERR_ALREADY_EXISTS",
    "ERR_FOLDER_NOT_EMPTY",
    "ERR_INVALID_ENDPOINT",
    "ERR_INVALID_NAME",
    "ERR_INVALID_PATH",
    "ERR_INVALID_TIME",
    "ERR_IS_A_FOLDER",
    "ERR_NOT_A_FOLDER",
    "ERR_NOT_FOUND",
    "ERR_NOT_PERMITTED",
    "ERR_NO_INODES_LEFT",
    "ERR_NO_STORAGE",
    "ERR_NO_SUCH_VFS",
    "ERR_NO_VFSES_LEFT",
    "ERR_QUOTA_EXCEEDED",
    "FLAG_FOLDER",
    "OP_CHTIMES",
    "OP_CREATE",
    "OP_LS",
    "OP_MKDIR",
    "OP_MOVE",
    "OP_READ",
    "OP_REMOVE",
    "OP_SET_EVALUATOR",
    "OP_SET_QUOTA",
    "OP_STAT",
    "OP_STATFS",
    "OP_TOUCH",
    "OP_VOLUMES",
    "OP_WRITE",
    "Entry",
    "Info",
    "ManageAction",
    "ReadAction",
    "Ref",
    "VFS_TYPES",
    "Vfs",
    "WriteAction",
]

# --- names and constants ----------------------------------------------------

OP_VOLUMES: Final = "vfs.volumes"
OP_CREATE: Final = "vfs.create"
OP_SET_QUOTA: Final = "vfs.set_quota"
"""Sets the limits of an identity, which cover all its VFSes together (parent
wire spec, "Limits belong to the identity"). There is no
`vfs.set_identity_quota`."""
OP_SET_EVALUATOR: Final = "vfs.set_evaluator"
OP_LS: Final = "vfs.ls"
OP_STAT: Final = "vfs.stat"
OP_STATFS: Final = "vfs.statfs"
OP_READ: Final = "vfs.read"
OP_WRITE: Final = "vfs.write"
OP_MKDIR: Final = "vfs.mkdir"
OP_MOVE: Final = "vfs.move"
OP_REMOVE: Final = "vfs.remove"
OP_TOUCH: Final = "vfs.touch"
OP_CHTIMES: Final = "vfs.chtimes"
# The names above are astral-go's `Method*` constants (`api/vfs/module.go` at
# `72c6462a`).

DEFAULT_NAME: Final = "default"
"""The name of the VFS an op acts on when the caller names none. astral-go's
`DefaultName` (`api/vfs/name.go` at `72c6462a`)."""

FLAG_FOLDER: Final = 1 << 0
"""Bit 0 of `Entry.flags`: set for a folder, clear for a file. Bits 1 to 15
are zero in this version (astral-go `api/vfs/entry.go` `FlagFolder` at
`72c6462a`)."""

# The error texts, each an `error_message` that surfaces as `RemoteError` with
# this `message`, each astral-go's (`api/vfs/errors.go` at `72c6462a`);
# `ERR_NOT_PERMITTED` is `auth.ErrNotPermitted`'s text.
ERR_NOT_PERMITTED: Final = "not permitted"
ERR_NO_SUCH_VFS: Final = "no such vfs"
ERR_INVALID_NAME: Final = "invalid name"
"""A `name` that breaks the rules of an entry name, the empty name included.
astral-go's `ErrInvalidName` (parent wire spec, "Name rules")."""
ERR_INVALID_PATH: Final = "invalid path"
ERR_NOT_FOUND: Final = "not found"
ERR_NOT_A_FOLDER: Final = "not a folder"
ERR_IS_A_FOLDER: Final = "is a folder"
ERR_ALREADY_EXISTS: Final = "already exists"
ERR_FOLDER_NOT_EMPTY: Final = "folder not empty"
ERR_QUOTA_EXCEEDED: Final = "quota exceeded"
"""A change that would take the identity's bytes over its byte limit."""
ERR_NO_INODES_LEFT: Final = "no inodes left"
"""A change that would take the identity's inodes over its inode limit."""
ERR_NO_VFSES_LEFT: Final = "no vfses left"
"""A new VFS for an identity that already holds as many VFSes as its VFS
limit; nothing is created. astral-go's `ErrNoVFSesLeft` (parent wire spec,
"Limits belong to the identity")."""
ERR_INVALID_TIME: Final = "invalid time"
ERR_NO_STORAGE: Final = "no storage"
ERR_INVALID_ENDPOINT: Final = "invalid endpoint"

_NAME_MAX: Final = 255
"""The longest name in bytes (astral-go `api/vfs/name.go` `MaxNameLen` at
`72c6462a`)."""

_UINT64_MAX: Final = (1 << 64) - 1

# The parameter specs. Every op binds `VFS *astral.Identity`, and the paths,
# the endpoint and the name as text, so a path's width never limits it here
# (astrald `mod/vfs/src/op_*.go` at `e4b41fca`; `name` is the wire spec's
# string8).
_SPECS: Final[dict[str, Spec]] = {
    "bytes": Primitive("uint64"),
    "endpoint": Primitive("string8"),
    "from": Primitive("string16"),
    "inodes": Primitive("uint64"),
    "limit": Primitive("uint64"),
    "name": Primitive("string8"),
    "offset": Primitive("uint64"),
    "path": Primitive("string16"),
    "recursive": Primitive("bool"),
    "time": Primitive("time"),
    "to": Primitive("string16"),
    "vfs": Primitive("identity"),
    "vfses": Primitive("uint64"),
}


# --- wire types ---------------------------------------------------------------


@record("mod.vfs.entry")
class Entry:
    """One name in a folder (astral-go `api/vfs/entry.go` `Entry` at
    `72c6462a`; named VFSes leave it unchanged).

    `id` is the `Object ID` of the content for a file and of the folder's
    `mod.vfs.directory` for a folder, so a file's size is `id.size`. The folder
    bit of `flags` never changes after the entry is created, and
    `creation_time` is set when the name is created and never changes after.
    `vfs.stat` of `/` answers an entry with an empty `name`, the folder bit, the
    root directory's ID and no creation time (astral-docs `vfs.stat.md` at
    `daaa334f`).
    """

    name: str = wire("Name", Primitive("string8"))
    id: ObjectID = wire("ID", Primitive("object_id.sha256"))  # noqa: A003
    flags: int = wire("Flags", Primitive("uint16"))
    mod_time: Time = wire("ModTime", Primitive("time"))
    creation_time: Time = wire("CreationTime", Primitive("time"))

    @property
    def is_folder(self) -> bool:
        """Whether the folder bit is set. astral-go's `IsFolder`."""
        return bool(self.flags & FLAG_FOLDER)


@record("mod.vfs.info")
class Info:
    """The facts about one VFS and the limits of its identity: astral-go
    `72c6462a`'s `Info` (`api/vfs/info.go`), with `Name` after `VFS` and this
    VFS's own usage and the VFS count after `Evaluator`, as the parent wire
    spec orders them.

    Limits belong to the identity and cover all its VFSes together; no VFS
    has limits of its own (parent wire spec, "Limits belong to the
    identity"). `usage` and `inodes` are the identity's totals, the sums over
    every VFS of `vfs`, where content held by two VFSes counts in each.
    `quota` and `inode_limit` are the identity's byte and inode limits in
    effect. `vfs_usage` and `vfs_inodes` are this VFS's own: the bytes of file
    content, each distinct `Object ID` once, and the entries, files and
    folders, not counting the root. `vfs_count` is the number of the
    identity's VFSes, `default` included, and `vfs_limit` its VFS limit in
    effect. A limit of 0 means no limit, and a limit `vfs.set_quota` never set
    is reported with its config value. `evaluator` is the endpoint the node
    asks about a caller its own rules refuse,
    `astral://<identity-or-alias>:<op>`, and empty means none. The evaluator
    belongs to the identity and answers for every VFS of it, so every VFS of
    one identity reports the same `evaluator` (parent wire spec, "Owner role
    and evaluator").
    """

    vfs: Identity | None = wire("VFS", Ptr("identity"))
    name: str = wire("Name", Primitive("string8"))
    root: ObjectID = wire("Root", Primitive("object_id.sha256"))
    usage: int = wire("Usage", Primitive("uint64"))
    quota: int = wire("Quota", Primitive("uint64"))
    inodes: int = wire("Inodes", Primitive("uint64"))
    inode_limit: int = wire("InodeLimit", Primitive("uint64"))
    evaluator: str = wire("Evaluator", Primitive("string8"))
    vfs_usage: int = wire("VFSUsage", Primitive("uint64"))
    vfs_inodes: int = wire("VFSInodes", Primitive("uint64"))
    vfs_count: int = wire("VFSCount", Primitive("uint64"))
    vfs_limit: int = wire("VFSLimit", Primitive("uint64"))


@record("mod.vfs.ref")
class Ref:
    """One named VFS: an identity and a name. New with named VFSes.

    A permit constraint: a `mod.vfs.read_action` or `mod.vfs.write_action`
    clause whose constraints hold a `Ref` covers that one VFS and no other name
    of the same identity (`ReadAction.apply_constraints`).

    `vfs` is a pointer field with a presence byte, as `Info.vfs` and every
    action's `VFSID` are: astral-go `72c6462a` declares `VFS *astral.Identity`
    (`api/vfs/ref.go` `Ref`).
    """

    vfs: Identity | None = wire("VFS", Ptr("identity"))
    name: str = wire("Name", Primitive("string8"))


@record("mod.vfs.read_action")
class ReadAction(Check):
    """Permission for the actor to read the VFS `name` of `vfs_id`.

    The read ops ask it: `vfs.ls`, `vfs.stat`, `vfs.statfs` and `vfs.read`.
    `path` is the path the op names, as sent, and is empty for an action on the
    whole VFS (`vfs.statfs`, a read by `Object ID`). The node always sets the
    resolved name, `default` included (astral-go `api/vfs/actions.go`
    `ReadAction` at `72c6462a`).
    It is also the question an evaluator receives.
    """

    vfs_id: Identity | None = wire("VFSID", Ptr("identity"))
    name: str = wire("Name", Primitive("string8"))
    path: str = wire("Path", Primitive("string16"))

    def apply_constraints(self, constraints: Any) -> bool:
        """Whether a clause's constraints cover this VFS (`_covers`)."""
        return _covers(constraints, self.vfs_id, self.name)


@record("mod.vfs.write_action")
class WriteAction(Check):
    """Permission for the actor to change the VFS `name` of `vfs_id`. It does
    not imply `ReadAction`.

    The write ops ask it: `vfs.write`, `vfs.mkdir`, `vfs.move` (once for each
    of its two paths), `vfs.remove`, `vfs.touch` and `vfs.chtimes` (astral-go
    `api/vfs/actions.go` `WriteAction` at `72c6462a`; astral-docs
    `vfs.chtimes.md` at `daaa334f`).
    """

    vfs_id: Identity | None = wire("VFSID", Ptr("identity"))
    name: str = wire("Name", Primitive("string8"))
    path: str = wire("Path", Primitive("string16"))

    def apply_constraints(self, constraints: Any) -> bool:
        """Whether a clause's constraints cover this VFS (`_covers`)."""
        return _covers(constraints, self.vfs_id, self.name)


@record("mod.vfs.manage_action")
class ManageAction(Check):
    """Permission for the actor to administer VFSes.

    `vfs.volumes`, `vfs.create`, `vfs.set_quota` and `vfs.set_evaluator` ask
    it. `vfs_id` and `name` are both empty for an op over the whole set
    (`vfs.volumes`), and `name` is empty for an op on an identity rather than
    one VFS (`vfs.set_quota` and `vfs.set_evaluator`). It takes no
    constraints, so only a clause without one allows it (astral-go
    `api/vfs/actions.go` `ManageAction` at `72c6462a`).
    """

    vfs_id: Identity | None = wire("VFSID", Ptr("identity"))
    name: str = wire("Name", Primitive("string8"))


def _covers(constraints: Any, vfs_id: Identity | None, name: str) -> bool:
    """Whether a constraints bundle covers the VFS `name` of `vfs_id`.

    The parent wire spec's rule, astral-go `72c6462a`'s `lists`
    (`api/vfs/actions.go`): a member that is a non-zero
    identity covers every VFS of that identity, and a `Ref` with a non-zero
    `vfs` and a valid `name` covers that one VFS. Any other member makes the
    whole bundle cover nothing, and so does a nil or empty bundle.
    """
    if constraints is None:
        return False
    members = list(constraints)
    if not members:
        return False
    listed = False
    for member in members:
        if isinstance(member, Identity):
            if member.is_zero:
                return False
            listed = listed or (vfs_id is not None and member == vfs_id)
        elif isinstance(member, Ref):
            if member.vfs is None or member.vfs.is_zero or not _valid_name(member.name):
                return False
            listed = listed or (
                vfs_id is not None and member.vfs == vfs_id and member.name == name
            )
        else:
            return False
    return listed


def _valid_name(name: str) -> bool:
    """The rules of an entry name, which a VFS name follows: valid UTF-8 of 1
    to 255 bytes, no `/`, no NUL, and not `.` or `..` (astral-go
    `api/vfs/name.go` `ValidateVFSName` and `Ref.IsValid` at `72c6462a`)."""
    if not isinstance(name, str) or name in (".", "..") or "/" in name or "\0" in name:
        return False
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError:
        return False
    return 0 < size <= _NAME_MAX


# --- the module client --------------------------------------------------------


class Vfs(ModuleClient):
    """The `vfs.*` ops, bound to one client.

    Reached as `client.vfs`, a cached property built on first use; `Vfs(client)`
    constructs the same object directly. The scaffolding and the `**kw`
    contract are `ModuleClient`'s.

    Every op that takes `vfs` takes the keyword `name`, sent only when given
    (module docstring, "Names").
    """

    __slots__ = ()

    # --- administration ---

    async def volumes(self, **kw: Any) -> list[Info]:
        """The facts of every VFS of the node, in the order the VFSes were
        created. ST, one `mod.vfs.info` per VFS, then `eos`.

        Takes no arguments. The node asks `mod.vfs.manage_action` with no VFS
        and refuses a query that arrived over a link (astral-docs
        `vfs.volumes.md` at `daaa334f`).
        """
        return [
            self._expect(obj, Info, OP_VOLUMES) for obj in await self._c.call(OP_VOLUMES, **kw)
        ]

    async def create(
        self, vfs: Identity | str, *, name: str | None = None, **kw: Any
    ) -> None:
        """Create the VFS `name` of `vfs`, with an empty root. RR, one
        `ack`. **Mutates.** The new VFS has no evaluator of its own: the
        evaluator of `vfs`, if it names one, answers for it.

        A VFS that exists succeeds, changes nothing and counts nothing. The
        zero identity answers `not permitted` (astral-docs `vfs.create.md` at
        `daaa334f`). When the identity already holds as many VFSes as its VFS
        limit, the node answers `no vfses left` and creates nothing (parent
        wire spec, "Limits belong to the identity").
        """
        obj = await self._c.call_one(
            _query(OP_CREATE, {"vfs": _vfs(vfs, OP_CREATE), "name": _name(name, OP_CREATE)}),
            **kw,
        )
        self._expect(obj, Ack, OP_CREATE)

    async def set_quota(
        self,
        vfs: Identity | str,
        *,
        bytes: int | None = None,  # noqa: A002 -- the op's argument is `bytes`
        inodes: int | None = None,
        vfses: int | None = None,
        **kw: Any,
    ) -> None:
        """Set the limits of one identity, which cover all its VFSes
        together. RR, one `ack`. **Mutates.**

        `bytes` limits the sum of `Usage` over the identity's VFSes, `inodes`
        the sum of `Inodes`, and `vfses` the number of its VFSes, `default`
        included. Each is sent only when given, and an omitted one leaves that
        limit as it is, so a limit never set keeps following the node's
        config; 0 means no limit. A limit below the current usage or count is
        accepted: it refuses growth and new VFSes, and removes nothing.

        Takes no `name`: the limits are the identity's, and the keyword falls
        through to the query keywords, which refuse it. The node asks
        `mod.vfs.manage_action` with `VFSID` set and `Name` empty, refuses a
        query from the network and the zero identity, and needs no VFS of
        `vfs` to exist (parent wire spec, "Limits belong to the identity").
        """
        params = {
            "vfs": _vfs(vfs, OP_SET_QUOTA),
            "bytes": _uint64(bytes, OP_SET_QUOTA, "bytes"),
            "inodes": _uint64(inodes, OP_SET_QUOTA, "inodes"),
            "vfses": _uint64(vfses, OP_SET_QUOTA, "vfses"),
        }
        obj = await self._c.call_one(_query(OP_SET_QUOTA, params), **kw)
        self._expect(obj, Ack, OP_SET_QUOTA)

    async def set_evaluator(
        self,
        vfs: Identity | str,
        *,
        endpoint: str | None = None,
        **kw: Any,
    ) -> None:
        """Set or clear the evaluator of one identity, which answers for
        every VFS of it. RR, one `ack`. **Mutates.**

        `endpoint` is `astral://<identity-or-alias>:<op>`; omitted, it is not
        sent and the op clears the evaluator. The node answers an endpoint of
        another form `invalid endpoint` (astral-docs `vfs.set_evaluator.md` at
        `daaa334f`).

        Takes no `name`: the evaluator is the identity's, and the question the
        node puts to it carries the `Name` of the VFS asked about. The keyword
        falls through to the query keywords, which refuse it. The node asks
        `mod.vfs.manage_action` with `VFSID` set and `Name` empty; without it,
        only the identity itself goes on, naming `vfs.authorize` of any
        identity or any op of itself. It refuses a query from the network and
        needs no VFS of `vfs` to exist (parent wire spec, "Owner role and
        evaluator").
        """
        if endpoint is not None and not isinstance(endpoint, str):
            raise BadArgumentType(
                f"{OP_SET_EVALUATOR}: endpoint expects a string, got "
                f"{type(endpoint).__name__}"
            )
        params = {
            "vfs": _vfs(vfs, OP_SET_EVALUATOR),
            "endpoint": endpoint,
        }
        obj = await self._c.call_one(_query(OP_SET_EVALUATOR, params), **kw)
        self._expect(obj, Ack, OP_SET_EVALUATOR)

    # --- reads ---

    async def ls(
        self,
        path: str | None = None,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> list[Entry]:
        """The entries of a folder, in ascending byte order of `Name`. ST, one
        `mod.vfs.entry` per entry, then `eos`.

        `path` omitted is not sent, and the node lists `/` (astral-docs
        `vfs.ls.md` at `daaa334f`). An `error_message` ends the stream.
        """
        params = {
            "path": _path(path, OP_LS, "path", required=False),
            "vfs": _vfs(vfs, OP_LS),
            "name": _name(name, OP_LS),
        }
        return [
            self._expect(obj, Entry, OP_LS)
            for obj in await self._c.call(_query(OP_LS, params), **kw)
        ]

    async def stat(
        self,
        path: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> Entry:
        """The entry at a path. RR, one `mod.vfs.entry`. `/` names the root."""
        obj = await self._c.call_one(
            _query(OP_STAT, _target(path, vfs, name, OP_STAT)), **kw
        )
        return self._expect(obj, Entry, OP_STAT)

    async def statfs(
        self,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> Info:
        """The facts about one VFS: its root and its own usage and inodes,
        and its identity's evaluator, usage, VFS count and limits. RR, one
        `mod.vfs.info`."""
        params = {"vfs": _vfs(vfs, OP_STATFS), "name": _name(name, OP_STATFS)}
        obj = await self._c.call_one(_query(OP_STATFS, params), **kw)
        return self._expect(obj, Info, OP_STATFS)

    async def read(
        self,
        path: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        offset: int | None = None,
        limit: int | None = None,
        **kw: Any,
    ) -> bytes:
        """A file's bytes. **RAW**: the answer carries no object framing, and
        the whole body is buffered.

        `offset` and `limit` are sent only when given. The node reads from
        `offset`, 0 by default, at most `limit` bytes, and a `limit` of 0 reads
        to the end. Every failure, an unauthorized caller and a missing file
        included, rejects the query and raises `QueryRejected` with no reason
        (astral-docs `vfs.read.md` at `daaa334f`).
        """
        params = _target(path, vfs, name, OP_READ)
        params["offset"] = _uint64(offset, OP_READ, "offset")
        params["limit"] = _uint64(limit, OP_READ, "limit")
        return await self._c.call_raw(_query(OP_READ, params), **kw)

    # --- writes ---

    def write(
        self,
        path: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        ack_timeout: float | None = 30.0,
        **kw: Any,
    ) -> WriterContext[Entry]:
        """`async with vfs.write(path) as w:` -- create or replace a file.
        **Mutates.**

        The node checks the VFS and the path, answers `ack`, then reads `blob`
        frames until one `mod.objects.commit_msg`, and answers the file's
        `mod.vfs.entry` (astrald `mod/vfs/src/op_write.go` `OpWrite` at
        `e4b41fca`). The handle is `astral.api.objects.Writer`, the one
        `objects.create` returns: `w.write(data)` sends the content in
        `CHUNK_SIZE` blob frames, `w.commit()` sends the commit message and
        returns the `Entry`, and leaving the scope without either discards the
        content and raises. Content of no bytes stores an empty file.

        A refusal before the `ack`, `is a folder` or `not a folder` among them,
        raises `RemoteError` on entering the scope. One after it, `quota
        exceeded` or `no inodes left` when the identity would pass its limit
        among them, raises `RemoteError` from `commit()` and changes nothing. `ack_timeout` bounds the `ack` alone, as on `objects.create`.
        """
        qs = _query(OP_WRITE, _target(path, vfs, name, OP_WRITE))
        return WriterContext(self._c, qs, kw, ack_timeout, answer=Entry)

    async def mkdir(
        self,
        path: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> None:
        """Create a folder and its missing parents. RR, one `ack`. **Mutates.**

        A folder at `path` succeeds and changes nothing; a file there answers
        `already exists` (astral-docs `vfs.mkdir.md` at `daaa334f`).
        """
        obj = await self._c.call_one(
            _query(OP_MKDIR, _target(path, vfs, name, OP_MKDIR)), **kw
        )
        self._expect(obj, Ack, OP_MKDIR)

    async def move(
        self,
        from_: str,
        to: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> Entry:
        """Move or rename an entry within one VFS. RR, one `mod.vfs.entry` for
        the entry at its new path. **Mutates.**

        Sent as `from` and `to`. The missing parents of `to` are created, and an
        entry at `to` answers `already exists` (astral-docs `vfs.move.md` at
        `daaa334f`).
        """
        params = {
            "from": _path(from_, OP_MOVE, "from"),
            "to": _path(to, OP_MOVE, "to"),
            "vfs": _vfs(vfs, OP_MOVE),
            "name": _name(name, OP_MOVE),
        }
        obj = await self._c.call_one(_query(OP_MOVE, params), **kw)
        return self._expect(obj, Entry, OP_MOVE)

    async def remove(
        self,
        path: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        recursive: bool = False,
        **kw: Any,
    ) -> None:
        """Remove an entry. RR, one `ack`. **Mutates.**

        `recursive=True` removes a folder with everything below it and is sent
        only when true; without it a folder with entries answers `folder not
        empty` (astral-docs `vfs.remove.md` at `daaa334f`).
        """
        params = _target(path, vfs, name, OP_REMOVE)
        if recursive:
            params["recursive"] = True
        obj = await self._c.call_one(_query(OP_REMOVE, params), **kw)
        self._expect(obj, Ack, OP_REMOVE)

    async def touch(
        self,
        path: str,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> Entry:
        """Set the modification time of an entry to the node's time. RR, one
        `mod.vfs.entry`. **Mutates.**

        The op takes no time: `chtimes` sets one the caller chooses, and a
        `time` keyword here falls through to the query keywords, which refuse
        it (astrald `mod/vfs/src/op_touch.go` `OpTouch` and astral-docs
        `vfs.touch.md` at their merges `e4b41fca` and `daaa334f`).
        """
        obj = await self._c.call_one(
            _query(OP_TOUCH, _target(path, vfs, name, OP_TOUCH)), **kw
        )
        return self._expect(obj, Entry, OP_TOUCH)

    async def chtimes(
        self,
        path: str,
        time: Time,
        *,
        vfs: Identity | str | None = None,
        name: str | None = None,
        **kw: Any,
    ) -> Entry:
        """Set the modification time of an entry to exactly `time`. RR, one
        `mod.vfs.entry`. **Mutates.**

        `path` and `time` are both required. Only `ModTime` changes: the op
        creates nothing, keeps `CreationTime`, and refuses the root. A time
        before the Unix epoch answers `invalid time` (astrald
        `mod/vfs/src/op_chtimes.go` `OpChtimes` at `e4b41fca`; astral-docs
        `vfs.chtimes.md` at `daaa334f`).
        """
        if not isinstance(time, Time):
            raise BadArgumentType(
                f"{OP_CHTIMES}: time expects a Time, got {type(time).__name__}"
            )
        params = _target(path, vfs, name, OP_CHTIMES)
        params["time"] = time
        obj = await self._c.call_one(_query(OP_CHTIMES, params), **kw)
        return self._expect(obj, Entry, OP_CHTIMES)


# --- argument discipline ------------------------------------------------------


def _query(op: str, params: dict[str, Any]) -> str:
    """`op?…`, every parameter through `_SPECS`, an unset one dropped."""
    return querystring.build(op, ModuleClient._encode(_SPECS, params))


def _target(
    path: str, vfs: Identity | str | None, name: str | None, op: str
) -> dict[str, Any]:
    """The three arguments of an op on one path: `path`, `vfs` and `name`."""
    return {
        "path": _path(path, op, "path"),
        "vfs": _vfs(vfs, op),
        "name": _name(name, op),
    }


def _vfs(value: Identity | str | None, op: str) -> Identity | None:
    """A `vfs` argument: an `Identity`, or 66 hex characters or `anyone`.

    The node parses the argument and resolves no directory name, so a name is
    refused here rather than answered as an argument the op cannot read.
    """
    if value is None or isinstance(value, Identity):
        return value
    if not isinstance(value, str):
        raise BadArgumentType(
            f"{op}: vfs expects an identity, got {type(value).__name__}"
        )
    try:
        return Identity.parse(value)
    except ParseError as exc:
        raise ParseError(
            f"{op}: vfs={value!r} is not an identity; the node reads this "
            f"argument as one and resolves no name"
        ) from exc


def _name(value: str | None, op: str) -> str | None:
    """A `name` argument, sent as given. The node applies the name rules."""
    if value is None or isinstance(value, str):
        return value
    raise BadArgumentType(f"{op}: name expects a string, got {type(value).__name__}")


def _path(value: str | None, op: str, arg: str, *, required: bool = True) -> str | None:
    """A path argument, sent as given. The node applies the path rules."""
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise BadArgumentType(
            f"{op}: {arg} expects a path string, got {type(value).__name__}"
        )
    return value


def _uint64(value: int | None, op: str, arg: str) -> int | None:
    """A `uint64` argument, or `None` to leave it unsent."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadArgumentType(
            f"{op}: {arg} expects an integer, got {type(value).__name__}"
        )
    if not 0 <= value <= _UINT64_MAX:
        raise BadArgument(f"{op}: {arg}={value} is not a uint64")
    return value


VFS_TYPES: Final[Sequence[type]] = (
    Entry,
    Info,
    ManageAction,
    ReadAction,
    Ref,
    WriteAction,
)
"""Every wire type this module declares, for a registry sweep.

`ack`, the answer of most writes, is the core's; `mod.objects.commit_msg`,
which `vfs.write` sends, is `astral.api.objects`'. `mod.vfs.directory` and
`mod.vfs.owner_role` are not declared: no op this client calls answers one.
"""

Vfs.TYPES = VFS_TYPES
