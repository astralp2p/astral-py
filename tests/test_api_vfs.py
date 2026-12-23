"""The `vfs` module client and its six wire types.

- **Tier A** pins every type twice. First against the field list the wire
  spec of the parent ticket "VFS: add named VFSes (every op takes a name)"
  gives (`WIRE_SPEC`), which is the authority for field order. Then against
  astral-go's own types: `vectors/vfs_types.json` is the output of
  `vectors/vfs_types.go`, built inside astral-go `72c6462a`, the head of
  astral-go pull request #246, which encodes that revision's `api/vfs` types
  (the file's `Source` says exactly how). Each value round-trips through
  binary, JSON and text, and its ObjectID is astral-go's.
- The constraint rule of the read and write actions, identity and
  `mod.vfs.ref` members, is pinned through `Clause.allows`.
- **Tier B** pins every op's query string against `MockApphost`: the
  arguments each op sends, and `name` present exactly when the caller gives
  one. `vfs.write` is pinned frame by frame: `blob` chunks, then one
  `mod.objects.commit_msg`, answered by `ack` first and a `mod.vfs.entry`
  last.

No live test: no node carrying named VFSes existed when this was written.
"""

from __future__ import annotations

import json
import pathlib
import unittest

from astral import querystring
from astral.api import vfs as vfs_module
from astral.api.auth import Clause
from astral.api.objects import CHUNK_SIZE, CommitMsg, Writer
from astral.api.vfs import (
    DEFAULT_NAME,
    ERR_ALREADY_EXISTS,
    ERR_FOLDER_NOT_EMPTY,
    ERR_INVALID_ENDPOINT,
    ERR_INVALID_NAME,
    ERR_INVALID_PATH,
    ERR_INVALID_TIME,
    ERR_IS_A_FOLDER,
    ERR_NOT_A_FOLDER,
    ERR_NOT_FOUND,
    ERR_NOT_PERMITTED,
    ERR_NO_INODES_LEFT,
    ERR_NO_STORAGE,
    ERR_NO_SUCH_VFS,
    ERR_NO_VFSES_LEFT,
    ERR_QUOTA_EXCEEDED,
    FLAG_FOLDER,
    OP_CHTIMES,
    OP_CREATE,
    OP_LS,
    OP_MKDIR,
    OP_MOVE,
    OP_READ,
    OP_REMOVE,
    OP_SET_EVALUATOR,
    OP_SET_QUOTA,
    OP_STAT,
    OP_STATFS,
    OP_TOUCH,
    OP_VOLUMES,
    OP_WRITE,
    VFS_TYPES,
    Entry,
    Info,
    ManageAction,
    ReadAction,
    Ref,
    Vfs,
    WriteAction,
)
from astral.blueprint import of as blueprint_of
from astral.blueprint import spec_of
from astral.codec import decode, jsoncodec
from astral.codec.binary import object_reader, payload_bytes
from astral.codec.text import decode as text_decode
from astral.codec.text import encode as text_encode
from astral.errors import (
    BadArgument,
    BadArgumentType,
    ParseError,
    ProtocolError,
    QueryRejected,
    RemoteError,
    StreamClosed,
)
from astral.object import Bundle
from astral.objectid import object_id
from astral.registry import default_blueprints
from astral.spec import Primitive, Ptr
from astral.spec import Ref as SpecRef
from astral.types import Identity, Nonce, ObjectID, Time

from mock_apphost import (
    Accept,
    MockApphost,
    MockConn,
    QUERY_ACCEPTED,
    Reject,
    RouteQuery,
    bounded,
)
from test_api_apphost import ACK_FRAME, ApphostCase, error_frame, object_id_frame


VECTORS: dict[str, dict] = {
    v["Name"]: v
    for v in json.loads(
        (pathlib.Path(__file__).parent / "vectors" / "vfs_types.json").read_text()
    )["Vectors"]
}
"""`vectors/vfs_types.json`, by vector name: astral-go's payload, JSON,
ObjectID and, for one vector per type, blueprint."""

VFS_ID = Identity.parse(
    "03b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"
)
ACTOR = Identity.parse(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)
ID_A = ObjectID.parse("data1rq4d1hh59rce647e31c8yabupjmiwzrctjwbffm5tjp6gebqedu7j")
MOD_TIME = Time(1767225600123456789)
CREATED = Time(1767139200987654321)
NONCE = Nonce(0x0102030405060708)
EVALUATOR = f"astral://{VFS_ID.hex()}:vfs.authorize"

STRING8 = Primitive("string8")
STRING16 = Primitive("string16")
UINT64 = Primitive("uint64")
IDENTITY_PTR = Ptr("identity")
CHECK = [("Nonce", Primitive("nonce64")), ("ActorID", IDENTITY_PTR)]

WIRE_SPEC: dict[str, list[tuple[str, object]]] = {
    "mod.vfs.entry": [
        ("Name", STRING8),
        ("ID", Primitive("object_id.sha256")),
        ("Flags", Primitive("uint16")),
        ("ModTime", Primitive("time")),
        ("CreationTime", Primitive("time")),
    ],
    "mod.vfs.info": [
        ("VFS", IDENTITY_PTR),
        ("Name", STRING8),
        ("Root", Primitive("object_id.sha256")),
        ("Usage", UINT64),
        ("Quota", UINT64),
        ("Inodes", UINT64),
        ("InodeLimit", UINT64),
        ("Evaluator", STRING8),
        ("VFSUsage", UINT64),
        ("VFSInodes", UINT64),
        ("VFSCount", UINT64),
        ("VFSLimit", UINT64),
    ],
    "mod.vfs.ref": [("VFS", IDENTITY_PTR), ("Name", STRING8)],
    "mod.vfs.read_action": CHECK
    + [("VFSID", IDENTITY_PTR), ("Name", STRING8), ("Path", STRING16)],
    "mod.vfs.write_action": CHECK
    + [("VFSID", IDENTITY_PTR), ("Name", STRING8), ("Path", STRING16)],
    "mod.vfs.manage_action": CHECK + [("VFSID", IDENTITY_PTR), ("Name", STRING8)],
}
"""The parent wire spec's field lists, in wire order, with the widths
astral-go `72c6462a` declares. `mod.vfs.entry` is unchanged by the spec; the
action fields are `auth.Check`'s `Nonce` and `ActorID`. `Ref.VFS` is
`*astral.Identity` there, a pointer like `Info.VFS`."""

ENTRY = Entry(name="a.txt", id=ID_A, flags=0, mod_time=MOD_TIME, creation_time=CREATED)
FOLDER = Entry(
    name="drafts", id=ID_A, flags=FLAG_FOLDER, mod_time=MOD_TIME, creation_time=CREATED
)
INFO = Info(
    vfs=VFS_ID,
    name="notes",
    root=ID_A,
    usage=12,
    quota=1073741824,
    inodes=3,
    inode_limit=1000000,
    evaluator=EVALUATOR,
    vfs_usage=6,
    vfs_inodes=1,
    vfs_count=2,
    vfs_limit=16,
)

VALUES: dict[str, object] = {
    "entry_full": ENTRY,
    "entry_folder": FOLDER,
    "entry_zero": Entry(),
    "info_full": INFO,
    "info_zero": Info(),
    "ref_full": Ref(vfs=VFS_ID, name=DEFAULT_NAME),
    "ref_zero": Ref(),
    "read_action_full": ReadAction(
        nonce=NONCE, actor_id=ACTOR, vfs_id=VFS_ID, name="default", path="/notes/a.txt"
    ),
    "read_action_zero": ReadAction(),
    "write_action_full": WriteAction(
        nonce=NONCE, actor_id=ACTOR, vfs_id=VFS_ID, name="notes", path="/a.txt"
    ),
    "write_action_zero": WriteAction(),
    "manage_action_full": ManageAction(
        nonce=NONCE, actor_id=ACTOR, vfs_id=VFS_ID, name="notes"
    ),
    "manage_action_identity": ManageAction(nonce=NONCE, actor_id=ACTOR, vfs_id=VFS_ID),
    "manage_action_zero": ManageAction(),
    "read_clause_ref": Clause(
        type="mod.vfs.read_action",
        constraints=Bundle([VFS_ID, Ref(vfs=VFS_ID, name="notes")]),
        delegation=1,
    ),
}
"""Each value the Go program wrote, as this SDK builds it."""


def frame(obj: object) -> tuple[str, bytes]:
    """One `(type, payload)` frame for a mock to send."""
    return (obj.ASTRAL_TYPE, payload_bytes(obj))  # type: ignore[attr-defined]


def params(mock: MockApphost) -> tuple[str, dict[str, str]]:
    """The op and the parameters of the last query the mock received."""
    return querystring.parse(mock.queries[-1].query)


# --- Tier A: the types --------------------------------------------------------


class WireSpecTest(unittest.TestCase):
    """Field order and widths are the wire spec's, and nothing else travels."""

    def test_every_type_declares_the_wire_spec_fields_in_order(self):
        self.assertEqual({cls.ASTRAL_TYPE for cls in VFS_TYPES}, set(WIRE_SPEC))
        for cls in VFS_TYPES:
            with self.subTest(type=cls.ASTRAL_TYPE):
                self.assertEqual(
                    [(f.wire_name, f.spec) for f in cls.FIELDS],
                    WIRE_SPEC[cls.ASTRAL_TYPE],
                )

    def test_name_follows_the_identity_in_every_named_type(self):
        """The one rule the spec adds to the existing types: `Name` right after
        the field naming the identity, and this VFS's own usage and the VFS
        count after `Evaluator`."""
        for cls, before in (
            (Info, "VFS"),
            (Ref, "VFS"),
            (ReadAction, "VFSID"),
            (WriteAction, "VFSID"),
            (ManageAction, "VFSID"),
        ):
            with self.subTest(type=cls.ASTRAL_TYPE):
                names = [f.wire_name for f in cls.FIELDS]
                self.assertEqual(names[names.index(before) + 1], "Name")
        names = [f.wire_name for f in Info.FIELDS]
        self.assertEqual(
            names[names.index("Evaluator") + 1 :],
            ["VFSUsage", "VFSInodes", "VFSCount", "VFSLimit"],
        )

    def test_every_blueprint_is_the_go_codec_s(self):
        """`astral.BlueprintOf` of each Go struct names the same fields with the
        same specs as this SDK's declaration.

        astral-go names an action's embedded `auth.Check` as one field whose
        spec references `mod.auth.check`; the binary wire, and this SDK's
        declaration, carry that base's two fields in its place
        (`test_api_auth.flattened_fields` reads astral-go's blueprints the
        same way)."""
        name = b"astral.blueprint"
        for vector in VECTORS.values():
            if "Blueprint" not in vector:
                continue
            cls = default_blueprints().find(vector["Type"])
            expected = WIRE_SPEC[vector["Type"]]
            with self.subTest(type=vector["Type"]):
                go = decode(bytes([len(name)]) + name + bytes.fromhex(vector["Blueprint"]))
                self.assertEqual(str(go.type), vector["Type"])
                theirs: list[tuple[str, object]] = []
                for field in go.fields:
                    spec = spec_of(field.spec)
                    if spec == SpecRef("mod.auth.check"):
                        theirs.extend(CHECK)
                    else:
                        theirs.append((str(field.name), spec))
                self.assertEqual(theirs, expected)
                mine = blueprint_of(cls)
                self.assertEqual([(f.name, spec_of(f.spec)) for f in mine.fields], expected)
        self.assertEqual(
            {v["Type"] for v in VECTORS.values() if "Blueprint" in v}, set(WIRE_SPEC)
        )


class GoVectorTest(unittest.TestCase):
    """Every value against astral-go's codec, and through its own encodings."""

    def test_every_vector_has_a_value(self):
        self.assertEqual(set(VALUES), set(VECTORS))

    def test_every_value_encodes_to_the_go_bytes(self):
        for name, value in VALUES.items():
            with self.subTest(vector=name):
                self.assertEqual(value.ASTRAL_TYPE, VECTORS[name]["Type"])  # type: ignore[attr-defined]
                self.assertEqual(payload_bytes(value).hex(), VECTORS[name]["Payload"])

    def test_the_go_bytes_decode_to_every_value(self):
        for name, value in VALUES.items():
            with self.subTest(vector=name):
                payload = bytes.fromhex(VECTORS[name]["Payload"])
                got = type(value).read_payload(object_reader(payload))  # type: ignore[attr-defined]
                self.assertEqual(got, value)
                self.assertEqual(payload_bytes(got), payload)

    def test_the_go_json_decodes_to_every_value(self):
        for name, value in VALUES.items():
            with self.subTest(vector=name):
                got = jsoncodec.unmarshal(VECTORS[name]["Type"], VECTORS[name]["JSON"])
                self.assertEqual(got, value)

    def test_every_value_survives_its_own_json(self):
        for name, value in VALUES.items():
            with self.subTest(vector=name):
                mine = jsoncodec.marshal(value)
                self.assertEqual(jsoncodec.unmarshal(VECTORS[name]["Type"], mine), value)

    def test_every_value_survives_its_own_text_line(self):
        for name, value in VALUES.items():
            with self.subTest(vector=name):
                self.assertEqual(text_decode(text_encode(value)), value)

    def test_every_object_id_is_the_go_object_id(self):
        for name, value in VALUES.items():
            with self.subTest(vector=name):
                self.assertEqual(str(object_id(value)), VECTORS[name]["ObjectID"])


class SurfaceTest(unittest.TestCase):
    """Constants, registration and the module's place in the SDK."""

    def test_the_constants_are_the_wire_spec_s_and_astral_go_s(self):
        self.assertEqual(DEFAULT_NAME, "default")
        self.assertEqual(FLAG_FOLDER, 1)
        self.assertEqual(
            [
                ERR_NOT_PERMITTED,
                ERR_NO_SUCH_VFS,
                ERR_INVALID_NAME,
                ERR_INVALID_PATH,
                ERR_NOT_FOUND,
                ERR_NOT_A_FOLDER,
                ERR_IS_A_FOLDER,
                ERR_ALREADY_EXISTS,
                ERR_FOLDER_NOT_EMPTY,
                ERR_QUOTA_EXCEEDED,
                ERR_NO_INODES_LEFT,
                ERR_NO_VFSES_LEFT,
                ERR_INVALID_TIME,
                ERR_NO_STORAGE,
                ERR_INVALID_ENDPOINT,
            ],
            [
                "not permitted",
                "no such vfs",
                "invalid name",
                "invalid path",
                "not found",
                "not a folder",
                "is a folder",
                "already exists",
                "folder not empty",
                "quota exceeded",
                "no inodes left",
                "no vfses left",
                "invalid time",
                "no storage",
                "invalid endpoint",
            ],
        )

    def test_the_op_names_are_the_vfs_ops_but_authorize(self):
        ops = {
            OP_VOLUMES, OP_CREATE, OP_SET_QUOTA, OP_SET_EVALUATOR, OP_LS,
            OP_STAT, OP_STATFS, OP_READ, OP_WRITE, OP_MKDIR, OP_MOVE,
            OP_REMOVE, OP_TOUCH, OP_CHTIMES,
        }
        self.assertEqual(
            {op.removeprefix("vfs.") for op in ops},
            {
                "volumes", "create", "set_quota", "set_evaluator", "ls",
                "stat", "statfs", "read", "write", "mkdir", "move", "remove",
                "touch", "chtimes",
            },
        )
        self.assertFalse(any(name.startswith("OP_AUTH") for name in vfs_module.__all__))
        self.assertNotIn("OP_SET_IDENTITY_QUOTA", vfs_module.__all__)
        self.assertFalse(hasattr(vfs_module, "OP_SET_IDENTITY_QUOTA"))
        self.assertFalse(hasattr(Vfs, "set_identity_quota"))
        for op in ops:
            with self.subTest(op=op):
                self.assertTrue(callable(getattr(Vfs, op.removeprefix("vfs."))))

    def test_every_type_is_registered_under_its_name(self):
        blueprints = default_blueprints()
        self.assertEqual(Vfs.TYPES, VFS_TYPES)
        for cls in VFS_TYPES:
            with self.subTest(type=cls.ASTRAL_TYPE):
                self.assertIs(blueprints.find(cls.ASTRAL_TYPE), cls)

    def test_an_entry_reports_its_folder_bit(self):
        self.assertTrue(FOLDER.is_folder)
        self.assertFalse(ENTRY.is_folder)
        self.assertTrue(Entry(flags=FLAG_FOLDER | 0x8000).is_folder)


# --- the constraint rule ------------------------------------------------------


class ConstraintTest(unittest.TestCase):
    """The parent wire spec's permit constraints, through `Clause.allows`."""

    OTHER = Identity.parse(
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    )

    def action(self, cls=ReadAction, name="notes", vfs=VFS_ID):  # type: ignore[no-untyped-def]
        return cls(nonce=NONCE, actor_id=ACTOR, vfs_id=vfs, name=name, path="/a")

    def allows(self, members, action, cls=ReadAction) -> bool:  # type: ignore[no-untyped-def]
        constraints = None if members is None else Bundle(members)
        return Clause(type=cls.ASTRAL_TYPE, constraints=constraints).allows(action)

    def test_an_identity_covers_every_vfs_of_it(self):
        for cls in (ReadAction, WriteAction):
            for name in ("default", "notes", "photos"):
                with self.subTest(type=cls.ASTRAL_TYPE, name=name):
                    self.assertTrue(self.allows([VFS_ID], self.action(cls, name), cls))
                    self.assertFalse(
                        self.allows([self.OTHER], self.action(cls, name), cls)
                    )

    def test_a_ref_covers_its_one_name_and_no_other(self):
        ref = Ref(vfs=VFS_ID, name="notes")
        for cls in (ReadAction, WriteAction):
            with self.subTest(type=cls.ASTRAL_TYPE):
                self.assertTrue(self.allows([ref], self.action(cls, "notes"), cls))
                self.assertFalse(self.allows([ref], self.action(cls, "default"), cls))
                self.assertFalse(
                    self.allows([ref], self.action(cls, "notes", self.OTHER), cls)
                )

    def test_a_ref_to_the_default_name_covers_the_default_vfs_alone(self):
        ref = Ref(vfs=VFS_ID, name=DEFAULT_NAME)
        self.assertTrue(self.allows([ref], self.action(name="default")))
        self.assertFalse(self.allows([ref], self.action(name="notes")))

    def test_members_combine_and_any_listed_vfs_is_covered(self):
        members = [Ref(vfs=VFS_ID, name="notes"), self.OTHER]
        self.assertTrue(self.allows(members, self.action(name="notes")))
        self.assertTrue(self.allows(members, self.action(name="x", vfs=self.OTHER)))
        self.assertFalse(self.allows(members, self.action(name="default")))

    def test_a_bad_member_makes_the_whole_bundle_cover_nothing(self):
        for bad in (
            Identity.ANYONE,
            Ref(vfs=None, name="notes"),
            Ref(vfs=Identity.ANYONE, name="notes"),
            Ref(vfs=VFS_ID, name=""),
            Ref(vfs=VFS_ID, name="."),
            Ref(vfs=VFS_ID, name=".."),
            Ref(vfs=VFS_ID, name="a/b"),
            Ref(vfs=VFS_ID, name="a\0b"),
            ObjectID.parse("data1rq4d1hh59rce647e31c8yabupjmiwzrctjwbffm5tjp6gebqedu7j"),
        ):
            with self.subTest(member=bad):
                self.assertFalse(self.allows([VFS_ID, bad], self.action()))

    def test_a_ref_with_a_name_over_255_bytes_covers_nothing(self):
        """Such a ref cannot travel, since `Name` is a string8, so the bundle
        is a list here; the rule still refuses it."""
        members = [VFS_ID, Ref(vfs=VFS_ID, name="n" * 256)]
        self.assertFalse(self.action().apply_constraints(members))
        self.assertTrue(self.action().apply_constraints([VFS_ID]))

    def test_the_longest_name_is_valid(self):
        name = "é" * 127 + "x"  # 255 UTF-8 bytes
        self.assertTrue(
            self.allows([Ref(vfs=VFS_ID, name=name)], self.action(name=name))
        )

    def test_a_nil_or_empty_bundle_covers_nothing(self):
        self.assertFalse(self.allows(None, self.action()))
        self.assertFalse(self.allows([], self.action()))

    def test_the_manage_action_takes_no_constraints(self):
        action = ManageAction(nonce=NONCE, actor_id=ACTOR, vfs_id=VFS_ID, name="notes")
        self.assertFalse(hasattr(action, "apply_constraints"))
        self.assertTrue(Clause(type=ManageAction.ASTRAL_TYPE).allows(action))
        self.assertFalse(
            Clause(
                type=ManageAction.ASTRAL_TYPE, constraints=Bundle([VFS_ID])
            ).allows(action)
        )

    def test_the_go_clause_with_a_ref_decodes_and_allows(self):
        payload = bytes.fromhex(VECTORS["read_clause_ref"]["Payload"])
        clause = Clause.read_payload(object_reader(payload))
        self.assertEqual([type(m) for m in clause.constraints], [Identity, Ref])
        self.assertTrue(clause.allows(self.action(name="anything")))


# --- Tier B: the ops ----------------------------------------------------------


class VfsCase(ApphostCase):
    """`ApphostCase`'s client, as the `vfs` module client."""

    async def vfs(self, mock: MockApphost, **kw: object) -> Vfs:
        return (await self.client(mock, **kw)).vfs


ONE_ACK = Accept(objects=[ACK_FRAME])
ONE_ENTRY = Accept(objects=[frame(ENTRY)])
ONE_INFO = Accept(objects=[frame(INFO)])

OP_CASES: list[tuple[str, object, str, dict[str, object], dict[str, str]]] = [
    (OP_CREATE, ONE_ACK, "create", {"vfs": VFS_ID}, {"vfs": VFS_ID.hex()}),
    (OP_LS, Accept(eos=True), "ls", {}, {}),
    (OP_STAT, ONE_ENTRY, "stat", {"path": "/a.txt"}, {"path": "/a.txt"}),
    (OP_STATFS, ONE_INFO, "statfs", {}, {}),
    (OP_READ, Accept(raw=b""), "read", {"path": "/a.txt"}, {"path": "/a.txt"}),
    (OP_MKDIR, ONE_ACK, "mkdir", {"path": "/d"}, {"path": "/d"}),
    (
        OP_MOVE,
        ONE_ENTRY,
        "move",
        {"from_": "/a", "to": "/b"},
        {"from": "/a", "to": "/b"},
    ),
    (OP_REMOVE, ONE_ACK, "remove", {"path": "/a"}, {"path": "/a"}),
    (OP_TOUCH, ONE_ENTRY, "touch", {"path": "/a"}, {"path": "/a"}),
    (
        OP_CHTIMES,
        ONE_ENTRY,
        "chtimes",
        {"path": "/a", "time": Time(1767225600 * 10**9)},
        {"path": "/a", "time": "2026-01-01T00:00:00Z"},
    ),
]
"""Every op that takes `name` except `vfs.write`, which `WriteOpTest` covers:
the route that answers it, the method, its least arguments, and the query
parameters those send."""


class NameArgumentTest(VfsCase):
    """`name` travels exactly when the caller gives one, on every op that
    takes `vfs`."""

    async def call(self, op, route, method, kwargs):  # type: ignore[no-untyped-def]
        async with MockApphost(routes={op: route}) as mock:
            api = await self.vfs(mock)
            await getattr(api, method)(**kwargs)
        return params(mock)

    @bounded()
    async def test_no_name_sends_no_name(self):
        for op, route, method, kwargs, sent in OP_CASES:
            with self.subTest(op=op):
                got_op, got = await self.call(op, route, method, kwargs)
                self.assertEqual(got_op, op)
                self.assertEqual(got, sent)
                self.assertNotIn("name", got)

    @bounded()
    async def test_a_name_is_sent_as_given(self):
        """Any string travels unchanged, one the node will refuse included:
        the name rules are the node's to apply."""
        for op, route, method, kwargs, sent in OP_CASES:
            for name in ("notes", DEFAULT_NAME, "é x/.."):
                with self.subTest(op=op, name=name):
                    _, got = await self.call(op, route, method, {**kwargs, "name": name})
                    self.assertEqual(got, {**sent, "name": name})

    @bounded()
    async def test_an_empty_name_is_sent_for_the_node_to_refuse(self):
        """The wire spec: an empty `name` is invalid, and the node says so.
        The client sends it rather than reading it as no name."""
        for op, route, method, kwargs, sent in OP_CASES:
            with self.subTest(op=op):
                _, got = await self.call(op, route, method, {**kwargs, "name": ""})
                self.assertEqual(got, {**sent, "name": ""})

    @bounded()
    async def test_a_name_that_is_not_a_string_never_reaches_the_node(self):
        for op, route, method, kwargs, _ in OP_CASES:
            with self.subTest(op=op):
                async with MockApphost(routes={op: route}) as mock:
                    api = await self.vfs(mock)
                    with self.assertRaises(BadArgumentType) as caught:
                        await getattr(api, method)(**kwargs, name=b"notes")
                    self.assertIn(f"{op}: name", str(caught.exception))
                self.assertEqual(mock.queries, [])

    @bounded()
    async def test_volumes_set_quota_and_set_evaluator_take_no_name(self):
        """None of the three ops takes `name`, so the keyword falls through to
        the query keywords, which refuse it before a query leaves.
        `vfs.set_quota` and `vfs.set_evaluator` act on the identity."""
        async with MockApphost() as mock:
            api = await self.vfs(mock)
            with self.assertRaises(TypeError):
                await api.volumes(name="notes")
            with self.assertRaises(TypeError):
                await api.set_quota(VFS_ID, name="notes")
            with self.assertRaises(TypeError):
                await api.set_quota(VFS_ID, bytes=1, name="notes")
            with self.assertRaises(TypeError):
                await api.set_evaluator(VFS_ID, name="notes")
            with self.assertRaises(TypeError):
                await api.set_evaluator(VFS_ID, endpoint=EVALUATOR, name="notes")
        self.assertEqual(mock.queries, [])

    @bounded()
    async def test_the_query_string_has_sorted_keys(self):
        async with MockApphost(routes={OP_MOVE: ONE_ENTRY}) as mock:
            api = await self.vfs(mock)
            await api.move("/a b", "/c", vfs=VFS_ID, name="notes")
        self.assertEqual(
            mock.queries[-1].query,
            f"vfs.move?from=%2Fa+b&name=notes&to=%2Fc&vfs={VFS_ID.hex()}",
        )


class OpTest(VfsCase):
    """Each op's own arguments and answer."""

    async def run_op(self, op, route, method, *args, **kwargs):  # type: ignore[no-untyped-def]
        async with MockApphost(routes={op: route}) as mock:
            api = await self.vfs(mock)
            answer = await getattr(api, method)(*args, **kwargs)
        return answer, params(mock)[1]

    @bounded()
    async def test_volumes_answers_every_info_and_sends_nothing(self):
        other = Info(vfs=VFS_ID, name="notes", root=ID_A)
        route = Accept(objects=[frame(INFO), frame(other)], eos=True)
        answer, sent = await self.run_op(OP_VOLUMES, route, "volumes")
        self.assertEqual(answer, [INFO, other])
        self.assertEqual(sent, {})

    @bounded()
    async def test_create_answers_nothing_on_ack(self):
        answer, sent = await self.run_op(OP_CREATE, ONE_ACK, "create", VFS_ID, name="notes")
        self.assertIsNone(answer)
        self.assertEqual(sent, {"vfs": VFS_ID.hex(), "name": "notes"})

    @bounded()
    async def test_set_quota_sends_vfs_and_the_three_limits_of_the_identity(self):
        answer, sent = await self.run_op(
            OP_SET_QUOTA,
            ONE_ACK,
            "set_quota",
            VFS_ID,
            bytes=(1 << 64) - 1,
            inodes=10,
            vfses=4,
        )
        self.assertIsNone(answer)
        self.assertEqual(
            sent,
            {
                "vfs": VFS_ID.hex(),
                "bytes": "18446744073709551615",
                "inodes": "10",
                "vfses": "4",
            },
        )

    @bounded()
    async def test_set_quota_sends_each_limit_only_when_given(self):
        """An omitted limit is not sent, so the node leaves it as it is."""
        for kwargs, limits in (
            ({}, {}),
            ({"bytes": 2147483648}, {"bytes": "2147483648"}),
            ({"inodes": 5000}, {"inodes": "5000"}),
            ({"vfses": 0}, {"vfses": "0"}),
            ({"bytes": 0, "vfses": 2}, {"bytes": "0", "vfses": "2"}),
        ):
            with self.subTest(kwargs=kwargs):
                _, sent = await self.run_op(
                    OP_SET_QUOTA, ONE_ACK, "set_quota", VFS_ID.hex(), **kwargs
                )
                self.assertEqual(sent, {"vfs": VFS_ID.hex(), **limits})
                self.assertNotIn("name", sent)

    @bounded()
    async def test_set_evaluator_sends_the_endpoint_only_when_given(self):
        answer, sent = await self.run_op(
            OP_SET_EVALUATOR, ONE_ACK, "set_evaluator", VFS_ID, endpoint=EVALUATOR
        )
        self.assertIsNone(answer)
        self.assertEqual(sent, {"vfs": VFS_ID.hex(), "endpoint": EVALUATOR})
        # Omitted, the endpoint is not sent and the node clears the evaluator.
        _, sent = await self.run_op(
            OP_SET_EVALUATOR, ONE_ACK, "set_evaluator", VFS_ID.hex()
        )
        self.assertEqual(sent, {"vfs": VFS_ID.hex()})

    @bounded()
    async def test_set_evaluator_sends_no_name(self):
        """The evaluator belongs to the identity and answers for every VFS of
        it, so the query carries `vfs` and `endpoint` and never `name`
        (parent wire spec, "Owner role and evaluator")."""
        async with MockApphost(routes={OP_SET_EVALUATOR: ONE_ACK}) as mock:
            api = await self.vfs(mock)
            await api.set_evaluator(VFS_ID, endpoint=EVALUATOR)
            await api.set_evaluator(VFS_ID, endpoint="")
        self.assertEqual(
            [q.query for q in mock.queries],
            [
                f"vfs.set_evaluator?endpoint=astral%3A%2F%2F{VFS_ID.hex()}"
                f"%3Avfs.authorize&vfs={VFS_ID.hex()}",
                f"vfs.set_evaluator?endpoint=&vfs={VFS_ID.hex()}",
            ],
        )

    @bounded()
    async def test_ls_answers_the_entries_and_sends_the_path(self):
        route = Accept(objects=[frame(ENTRY), frame(FOLDER)], eos=True)
        answer, sent = await self.run_op(
            OP_LS, route, "ls", "/notes", vfs=VFS_ID, name="notes"
        )
        self.assertEqual(answer, [ENTRY, FOLDER])
        self.assertEqual(sent, {"path": "/notes", "vfs": VFS_ID.hex(), "name": "notes"})

    @bounded()
    async def test_stat_statfs_move_and_touch_answer_their_object(self):
        answer, _ = await self.run_op(OP_STAT, ONE_ENTRY, "stat", "/a.txt")
        self.assertEqual(answer, ENTRY)
        answer, _ = await self.run_op(OP_STATFS, ONE_INFO, "statfs", vfs=VFS_ID)
        self.assertEqual(answer, INFO)
        answer, _ = await self.run_op(OP_MOVE, ONE_ENTRY, "move", "/a", "/b")
        self.assertEqual(answer, ENTRY)
        answer, sent = await self.run_op(OP_TOUCH, ONE_ENTRY, "touch", "/a")
        self.assertEqual(answer, ENTRY)
        self.assertEqual(sent, {"path": "/a"})

    @bounded()
    async def test_chtimes_sends_the_path_and_the_exact_time(self):
        """Both are required, and the time travels to the nanosecond."""
        answer, sent = await self.run_op(
            OP_CHTIMES,
            ONE_ENTRY,
            "chtimes",
            "/notes/a.txt",
            MOD_TIME,
            vfs=VFS_ID,
            name="notes",
        )
        self.assertEqual(answer, ENTRY)
        self.assertEqual(
            sent,
            {
                "path": "/notes/a.txt",
                "time": "2026-01-01T00:00:00.123456789Z",
                "vfs": VFS_ID.hex(),
                "name": "notes",
            },
        )

    @bounded()
    async def test_touch_takes_no_time(self):
        """`vfs.touch` sets the node's time; a `time` keyword falls through to
        the query keywords, which refuse it before a query leaves."""
        async with MockApphost(routes={OP_TOUCH: ONE_ENTRY}) as mock:
            api = await self.vfs(mock)
            with self.assertRaises(TypeError) as caught:
                await api.touch("/a", time=MOD_TIME)
            self.assertIn("time", str(caught.exception))
        self.assertEqual(mock.queries, [])

    @bounded()
    async def test_remove_sends_recursive_only_when_true(self):
        _, sent = await self.run_op(OP_REMOVE, ONE_ACK, "remove", "/a", recursive=True)
        self.assertEqual(sent, {"path": "/a", "recursive": "true"})
        _, sent = await self.run_op(OP_REMOVE, ONE_ACK, "remove", "/a", recursive=False)
        self.assertEqual(sent, {"path": "/a"})

    @bounded()
    async def test_read_answers_the_raw_bytes_and_sends_offset_and_limit(self):
        answer, sent = await self.run_op(
            OP_READ, Accept(raw=b"ell"), "read", "/a.txt", name="notes", offset=1, limit=3
        )
        self.assertEqual(answer, b"ell")
        self.assertEqual(sent, {"path": "/a.txt", "name": "notes", "offset": "1", "limit": "3"})

    @bounded()
    async def test_a_refused_read_is_a_rejection(self):
        """`vfs.read` has no `error_message`: every failure rejects the query."""
        async with MockApphost(routes={OP_READ: Reject(1)}) as mock:
            api = await self.vfs(mock)
            with self.assertRaises(QueryRejected):
                await api.read("/missing", name="notes")

    @bounded()
    async def test_a_refusal_is_a_remote_error_with_the_node_s_text(self):
        for op, method, args, kwargs, text in (
            (OP_STAT, "stat", ("/a",), {"name": ""}, ERR_INVALID_NAME),
            (OP_LS, "ls", (), {"name": "missing"}, ERR_NO_SUCH_VFS),
            (OP_CREATE, "create", (VFS_ID,), {"name": "notes"}, ERR_NOT_PERMITTED),
            (OP_CREATE, "create", (VFS_ID,), {"name": "photos"}, ERR_NO_VFSES_LEFT),
            (OP_SET_QUOTA, "set_quota", (VFS_ID,), {}, ERR_NOT_PERMITTED),
        ):
            with self.subTest(op=op):
                route = Accept(objects=[error_frame(text)])
                async with MockApphost(routes={op: route}) as mock:
                    api = await self.vfs(mock)
                    with self.assertRaises(RemoteError) as caught:
                        await getattr(api, method)(*args, **kwargs)
                self.assertEqual(caught.exception.message, text)

    @bounded()
    async def test_an_answer_of_the_wrong_type_is_a_protocol_error(self):
        for op, method, args, route in (
            (OP_STAT, "stat", ("/a",), ONE_INFO),
            (OP_STATFS, "statfs", (), ONE_ENTRY),
            (OP_MKDIR, "mkdir", ("/d",), ONE_ENTRY),
            (OP_LS, "ls", (), Accept(objects=[frame(INFO)], eos=True)),
        ):
            with self.subTest(op=op):
                async with MockApphost(routes={op: route}) as mock:
                    api = await self.vfs(mock)
                    with self.assertRaises(ProtocolError):
                        await getattr(api, method)(*args)

    @bounded()
    async def test_a_malformed_argument_never_reaches_the_node(self):
        async with MockApphost(routes={OP_STAT: ONE_ENTRY}) as mock:
            api = await self.vfs(mock)
            with self.assertRaises(ParseError) as caught:
                await api.stat("/a", vfs="furry-bolt")
            self.assertIn("vfs.stat: vfs='furry-bolt'", str(caught.exception))
            with self.assertRaises(BadArgumentType):
                await api.stat("/a", vfs=3)  # type: ignore[arg-type]
            with self.assertRaises(BadArgumentType):
                await api.stat(None)  # type: ignore[arg-type]
            with self.assertRaises(BadArgument):
                await api.set_quota(VFS_ID, bytes=-1)
            with self.assertRaises(BadArgument):
                await api.set_quota(VFS_ID, inodes=1 << 64)
            with self.assertRaises(BadArgument):
                await api.set_quota(VFS_ID, vfses=-1)
            with self.assertRaises(BadArgumentType):
                await api.set_quota(VFS_ID, bytes=True)
            with self.assertRaises(BadArgumentType):
                await api.set_quota(VFS_ID, vfses="16")  # type: ignore[arg-type]
            with self.assertRaises(BadArgumentType):
                await api.read("/a", offset="1")  # type: ignore[arg-type]
            with self.assertRaises(BadArgumentType):
                await api.set_evaluator(VFS_ID, endpoint=b"astral://x:y")  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                await api.create()  # type: ignore[call-arg]
            with self.assertRaises(TypeError):
                await api.chtimes("/a")  # type: ignore[call-arg]
            with self.assertRaises(BadArgumentType) as caught:
                await api.chtimes("/a", "2026-01-01T00:00:00Z")  # type: ignore[arg-type]
            self.assertIn("vfs.chtimes: time", str(caught.exception))
        self.assertEqual(mock.queries, [])


# --- Tier B: vfs.write ------------------------------------------------------


class WriteRoute:
    """astrald's `OpWrite`: check, `ack`, read `blob` frames until one
    `mod.objects.commit_msg`, then answer the entry or an `error_message`."""

    def __init__(
        self,
        *,
        answer: tuple[str, bytes] = frame(ENTRY),
        before_ack: str | None = None,
    ) -> None:
        self.answer = answer
        self.before_ack = before_ack
        self.frames: list[tuple[str, bytes]] = []

    @property
    def types(self) -> list[str]:
        return [name for name, _ in self.frames]

    @property
    def blobs(self) -> list[bytes]:
        return [payload for name, payload in self.frames if name == ""]

    async def __call__(self, conn: MockConn, query: RouteQuery) -> None:
        conn.send_frame(QUERY_ACCEPTED)
        if self.before_ack is not None:
            conn.send_frame(*error_frame(self.before_ack))
            await conn.flush()
            await conn.aclose()
            return
        conn.send_frame(*ACK_FRAME)
        await conn.flush()
        while True:
            received = await conn.recv_frame_or_none()
            if received is None:
                break
            self.frames.append(received)
            if received[0] == CommitMsg.ASTRAL_TYPE:
                conn.send_frame(*self.answer)
                await conn.flush()
                break
        await conn.aclose()


class WriteOpTest(VfsCase):
    """`vfs.write`: `ack`, content as `blob` chunks, one commit message, the
    entry."""

    @bounded()
    async def test_the_content_travels_as_blob_chunks_then_one_commit(self):
        route = WriteRoute()
        async with MockApphost(routes={OP_WRITE: route}) as mock:
            api = await self.vfs(mock)
            async with api.write("/a.txt", vfs=VFS_ID, name="notes") as writer:
                self.assertIsInstance(writer, Writer)
                await writer.write(b"x" * (CHUNK_SIZE + 1))
                await writer.write(b"tail")
                entry = await writer.commit()
            self.assertEqual(entry, ENTRY)
            self.assertTrue(writer.committed)
            self.assertEqual(writer.answer, ENTRY)
            self.assertEqual(writer.object_id, ENTRY.id)
        self.assertEqual(route.types, ["", "", "", CommitMsg.ASTRAL_TYPE])
        self.assertEqual(route.blobs, [b"x" * CHUNK_SIZE, b"x", b"tail"])
        self.assertEqual(route.frames[-1], (CommitMsg.ASTRAL_TYPE, b""))
        self.assertEqual(
            params(mock), (OP_WRITE, {"path": "/a.txt", "vfs": VFS_ID.hex(), "name": "notes"})
        )

    @bounded()
    async def test_no_name_sends_no_name_and_empty_content_sends_only_the_commit(self):
        route = WriteRoute()
        async with MockApphost(routes={OP_WRITE: route}) as mock:
            api = await self.vfs(mock)
            async with api.write("/empty") as writer:
                await writer.commit()
        self.assertEqual(route.types, [CommitMsg.ASTRAL_TYPE])
        self.assertEqual(params(mock), (OP_WRITE, {"path": "/empty"}))

    @bounded()
    async def test_a_refusal_before_the_ack_raises_on_entering_the_scope(self):
        route = WriteRoute(before_ack=ERR_IS_A_FOLDER)
        async with MockApphost(routes={OP_WRITE: route}) as mock:
            api = await self.vfs(mock)
            with self.assertRaises(RemoteError) as caught:
                async with api.write("/notes", name="notes"):
                    self.fail("the scope must not be entered")
        self.assertEqual(caught.exception.message, ERR_IS_A_FOLDER)

    @bounded()
    async def test_a_refusal_after_the_commit_leaves_the_writer_discarded(self):
        route = WriteRoute(answer=error_frame(ERR_QUOTA_EXCEEDED))
        async with MockApphost(routes={OP_WRITE: route}) as mock:
            api = await self.vfs(mock)
            async with api.write("/big") as writer:
                await writer.write(b"data")
                with self.assertRaises(RemoteError) as caught:
                    await writer.commit()
                self.assertTrue(writer.resolved)
                self.assertFalse(writer.committed)
                self.assertIsNone(writer.object_id)
        self.assertEqual(caught.exception.message, ERR_QUOTA_EXCEEDED)

    @bounded()
    async def test_a_commit_answered_with_an_object_id_is_a_protocol_error(self):
        """`vfs.write` answers an entry; the `objects.create` answer is the
        remote breaking the op's contract."""
        route = WriteRoute(answer=object_id_frame(ID_A))
        async with MockApphost(routes={OP_WRITE: route}) as mock:
            api = await self.vfs(mock)
            async with api.write("/a") as writer:
                with self.assertRaises(ProtocolError) as caught:
                    await writer.commit()
        self.assertIn("'mod.vfs.entry'", str(caught.exception))

    @bounded()
    async def test_leaving_the_scope_unresolved_discards_and_raises(self):
        route = WriteRoute()
        async with MockApphost(routes={OP_WRITE: route}) as mock:
            api = await self.vfs(mock)
            with self.assertRaises(StreamClosed):
                async with api.write("/a") as writer:
                    await writer.write(b"lost")
        self.assertNotIn(CommitMsg.ASTRAL_TYPE, route.types)

    @bounded()
    async def test_a_malformed_argument_never_reaches_the_node(self):
        async with MockApphost(routes={OP_WRITE: WriteRoute()}) as mock:
            api = await self.vfs(mock)
            with self.assertRaises(BadArgumentType):
                api.write("/a", name=1)  # type: ignore[arg-type]
            with self.assertRaises(BadArgumentType):
                api.write(None)  # type: ignore[arg-type]
        self.assertEqual(mock.queries, [])


if __name__ == "__main__":
    unittest.main()
