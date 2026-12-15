"""The `sys` module client and its two wire types.

- **Tier A** pins `mod.sys.register_manager_request` and
  `mod.sys.policy_binding` against astral-go's own output: every vector in
  `MANAGER_GO_VECTORS` is a Go program's output, printing
  `hex.EncodeToString` of what `WriteTo` wrote, `json.Marshal` of the value,
  the line `channel.TextSender` wrote, and `astral.ResolveObjectID`. The
  binding's were written linked against the head of astral-go branch
  `intern0/dev/sys-api`, which merged as `4a3e111c`, which the pin `1ec701ca`
  carries. The request's, and its blueprint, were written linked against
  astral-go `8bfa2352` (branch `grzegorz/dev/ss-ag-appreg-drop`, bound for
  astrald-interim), which drops `GrantPermits`; the same program linked
  against `1ec701ca` reproduces the four-field vectors they replace byte for
  byte. The request is therefore read ahead of the pins, as
  `test_api_apphost` reads `mod.apphost.register_request`, and `CitationTest`
  reads both types at `8bfa2352`. The node's answers are captures from
  `apphost.register_manager` on an isolated astrald built from `5b4dde12`, the
  op `sys.register_manager` replaces; neither frame names the op.
- **Tier B** pins the query and the request object against `MockApphost`.

No live test: the op mutates the node once and for all (design section 7.3).
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest

from astral.api import apphost as apphost_module
from astral.api import sys as sys_module
from astral.api.apphost import AccessToken
from astral.api.auth import Permit
from astral.api.sys import (
    ERR_NOT_FRESH,
    OP_REGISTER_MANAGER,
    SYS_TYPES,
    PolicyBinding,
    RegisterManagerRequest,
    Sys,
)
from astral.blueprint import of as blueprint_of
from astral.blueprint import spec_of
from astral.codec import decode, jsoncodec
from astral.codec.binary import object_reader, payload_bytes
from astral.codec.text import decode as text_decode
from astral.codec.text import encode as text_encode
from astral.errors import BadArgument, BadArgumentType, ProtocolError, RemoteError
from astral.objectid import object_id
from astral.registry import default_blueprints
from astral.spec import Primitive, Slice
from astral.types import Duration, Identity

import reference
from mock_apphost import MockApphost, bounded
from test_api_apphost import (
    ACK_FRAME,
    CONTRACT_PERMIT,
    DISCOVERY_PERMIT,
    REGISTER_GO_REV,
    ApphostCase,
    body,
    frames_of,
    read_one_then,
)


# Bindings the node refuses (`astral.api.sys`), kept as wire vectors: they pin
# the codec of the request's `Policies` field against astral-go's bytes.
EXAMPLE_BINDING = PolicyBinding(
    policy="example_policy",
    operation="cp.example_op",
    timeout=Duration(30 * 10**9),
)
OTHER_BINDING = PolicyBinding(policy="other_policy", operation="cp.other_op")
MANAGER_REQUEST = RegisterManagerRequest(
    name="manager",
    contract_permits=[DISCOVERY_PERMIT, CONTRACT_PERMIT],
    policies=[EXAMPLE_BINDING, OTHER_BINDING],
)

# Name -> (value, payload hex, JSON, text line, ObjectID), each string the
# output of a Go program for the Go struct literal the value mirrors. The
# binding's were written linked against the head of astral-go branch
# `intern0/dev/sys-api`; their payload and JSON strings equal the
# `mod.apphost.*` ones astral-go `2481dd7a` wrote, as the rename changes the
# type name, which only the text line and the ObjectID carry, and
# `policy_binding_full` was written again by astral-go `12592999` for the
# neutral binding names of astral-go's own fixture (`api/sys/types_test.go`).
# The request's were written linked against astral-go `8bfa2352`, which drops
# `GrantPermits`: `register_manager_request_full` asks for both permits the
# earlier vector split between `GrantPermits` and `ContractPermits`, so the
# discovery permit still pins a constrained permit in the list.
MANAGER_GO_VECTORS: dict[str, tuple[object, str, str, str, str]] = {
    "policy_binding_full": (
        EXAMPLE_BINDING,
        "0e6578616d706c655f706f6c6963790d63702e6578616d706c655f6f7000000006fc23ac"
        "00",
        '{"Operation":"cp.example_op","Policy":"example_policy","Timeout":30000000'
        '000}',
        "#[mod.sys.policy_binding]:DmV4YW1wbGVfcG9saWN5DWNwLmV4YW1wbGVfb3AAAAAG/C"
        "OsAA==",
        "data1ryc4zdfqhy65bqf1sp6sx593xi8zwbmrahimx9dag88souqmphzaq",
    ),
    "policy_binding_zero": (
        PolicyBinding(),
        "00000000000000000000",
        '{"Operation":"","Policy":"","Timeout":0}',
        "#[mod.sys.policy_binding]:AAAAAAAAAAAAAA==",
        "data1nmbd4frqe5ia3bg8j8sc83166dzzoizadpcxh4u6w79abcgyqxy7k",
    ),
    "register_manager_request_full": (
        MANAGER_REQUEST,
        "076d616e616765720000000201256d6f642e73657276696365732e736572766963655f64"
        "6973636f766572795f616374696f6e0100000001000000351c6d6f642e73657276696365"
        "732e646973636f766572795f73636f70650000000101000000010109696e666572656e63"
        "650000000000011b6d6f642e617574682e7365655f6f626a656374735f616374696f6e00"
        "0100000002010e6578616d706c655f706f6c6963790d63702e6578616d706c655f6f7000"
        "000006fc23ac00010c6f746865725f706f6c6963790b63702e6f746865725f6f70000000"
        "0000000000",
        '{"ContractPermits":[{"Action":"mod.services.service_discovery_action","Co'
        'nstraints":[{"Type":"mod.services.discovery_scope","Object":{"Rules":[{"N'
        'odes":[],"Services":["inference"]}]}}],"Delegation":0},{"Action":"mod.aut'
        'h.see_objects_action","Constraints":null,"Delegation":1}],"Name":"manager'
        '","Policies":[{"Operation":"cp.example_op","Policy":"example_policy","Tim'
        'eout":30000000000},{"Operation":"cp.other_op","Policy":"other_policy","Ti'
        'meout":0}]}',
        "#[mod.sys.register_manager_request]:B21hbmFnZXIAAAACASVtb2Quc2VydmljZXMu"
        "c2VydmljZV9kaXNjb3ZlcnlfYWN0aW9uAQAAAAEAAAA1HG1vZC5zZXJ2aWNlcy5kaXNjb3Zl"
        "cnlfc2NvcGUAAAABAQAAAAEBCWluZmVyZW5jZQAAAAAAARttb2QuYXV0aC5zZWVfb2JqZWN0"
        "c19hY3Rpb24AAQAAAAIBDmV4YW1wbGVfcG9saWN5DWNwLmV4YW1wbGVfb3AAAAAG/COsAAEM"
        "b3RoZXJfcG9saWN5C2NwLm90aGVyX29wAAAAAAAAAAA=",
        "data1org5jo4tponuwidc9wr4yj498i7dpdk371nsd3fb64idibrger1gi",
    ),
    "register_manager_request_zero": (
        RegisterManagerRequest(),
        "000000000000000000",
        '{"ContractPermits":[],"Name":"","Policies":[]}',
        "#[mod.sys.register_manager_request]:AAAAAAAAAAAA",
        "data1nh81ggwiq19eb39yyu78s8i7apfk6nywhrtgq637aza8o5pb6n7ph",
    ),
}

# `astral.BlueprintOf` from the same Go programs, `astral.blueprint` payloads in
# hex: the request's linked against astral-go `8bfa2352`. No node running the
# sys module answered `objects.get_blueprint` for them.
MANAGER_BLUEPRINT_PAYLOADS = {
    "mod.sys.register_manager_request": (
        "00206d6f642e7379732e72656769737465725f6d616e616765725f726571756573740000"
        "00030100044e616d651f61737472616c2e626c75657072696e742e7072696d6974697665"
        "5f737065630007737472696e673801000f436f6e74726163745065726d6974731b617374"
        "72616c2e626c75657072696e742e736c6963655f73706563000f6d6f642e617574682e70"
        "65726d6974010008506f6c69636965731b61737472616c2e626c75657072696e742e736c"
        "6963655f7370656300166d6f642e7379732e706f6c6963795f62696e64696e670000"
    ),
    "mod.sys.policy_binding": (
        "00166d6f642e7379732e706f6c6963795f62696e64696e6700000003010006506f6c6963"
        "791f61737472616c2e626c75657072696e742e7072696d69746976655f73706563000773"
        "7472696e67380100094f7065726174696f6e1f61737472616c2e626c75657072696e742e"
        "7072696d69746976655f737065630007737472696e673801000754696d656f75741f6173"
        "7472616c2e626c75657072696e742e7072696d69746976655f7370656300086475726174"
        "696f6e0000"
    ),
}

MANAGER_BLUEPRINTS = {
    "mod.sys.register_manager_request": [
        ("Name", Primitive("string8")),
        ("ContractPermits", Slice("mod.auth.permit")),
        ("Policies", Slice("mod.sys.policy_binding")),
    ],
    "mod.sys.policy_binding": [
        ("Policy", Primitive("string8")),
        ("Operation", Primitive("string8")),
        ("Timeout", Primitive("duration")),
    ],
}

LIVE_MANAGER_TOKEN_BODY = bytes.fromhex(
    "14617070686f73742e6163636573735f746f6b656e0000004b"  # frame, 75 B
    "01" "03831c1b8085669f85e01bc90bc278d718c9b279ec75d0a5aa44c4b06953e19d2f"
    "20" "3153385332784a596548466243677972574d32515f705f4645774872794748"
    "61"
    "1d44eb824dd84b2c"                                    # ExpiresAt
)
"""`apphost.register_manager` from a token-less session on a fresh isolated
astrald built from `5b4dde12`, default gate, sent the four-field
`register_manager_request_full`, with `GrantPermits`, as astral-go wrote it
before its bindings took neutral names. One frame, then EOF. The node, and the
token with it, is gone. Captured before the rename to `sys.register_manager`;
the frame names no op, so it stands for the sys op by inference
(`astral.api.sys`)."""

LIVE_NOT_FRESH_BODY = bytes.fromhex(
    "0d6572726f725f6d6573736167650000001300116e6f6465206973206e6f74206672657368"
)
"""`apphost.register_manager` from a token-less session on the same node once
claimed: `error_message{"node is not fresh"}`, then EOF. Captured before the
rename, as `LIVE_MANAGER_TOKEN_BODY` was."""


class SysCase(ApphostCase):
    """`ApphostCase`'s client, as the `sys` module client."""

    async def sys(self, mock: MockApphost, **kw: object) -> Sys:
        return Sys(await self.client(mock, **kw))


class ManagerTypesTest(unittest.TestCase):
    """The manager request, against astral-go `8bfa2352`, and its binding
    element, against astral-go branch `intern0/dev/sys-api`."""

    def test_every_value_encodes_to_the_go_bytes(self):
        for name, (value, payload, _, _, _) in MANAGER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(payload_bytes(value).hex(), payload)

    def test_the_go_bytes_decode_to_every_value(self):
        for name, (value, payload, _, _, _) in MANAGER_GO_VECTORS.items():
            with self.subTest(vector=name):
                got = type(value).read_payload(object_reader(bytes.fromhex(payload)))
                self.assertEqual(got, value)

    def test_the_go_json_decodes_to_every_value(self):
        for name, (value, _, go_json, _, _) in MANAGER_GO_VECTORS.items():
            with self.subTest(vector=name):
                got = jsoncodec.unmarshal(value.ASTRAL_TYPE, json.loads(go_json))
                self.assertEqual(got, value)

    def test_a_populated_value_marshals_to_the_go_json(self):
        for name in ("policy_binding_full", "policy_binding_zero"):
            value, _, go_json, _, _ = MANAGER_GO_VECTORS[name]
            with self.subTest(vector=name):
                self.assertEqual(jsoncodec.marshal(value), json.loads(go_json))

    def test_every_value_survives_its_own_json(self):
        """The full request holds a discovery rule's empty `Nodes`, which the
        SDK marshals as `null` and Go as `[]`, the divergence
        `test_an_empty_list_marshals_to_null_where_go_sends_an_array` pins."""
        for name, (value, _, _, _, _) in MANAGER_GO_VECTORS.items():
            with self.subTest(vector=name):
                mine = jsoncodec.marshal(value)
                self.assertEqual(jsoncodec.unmarshal(value.ASTRAL_TYPE, mine), value)

    def test_an_empty_list_marshals_to_null_where_go_sends_an_array(self):
        value, _, go_json, _, _ = MANAGER_GO_VECTORS["register_manager_request_zero"]
        theirs = json.loads(go_json)
        mine = jsoncodec.marshal(value)
        lists = {key for key, item in theirs.items() if item == []}
        self.assertEqual(lists, {"ContractPermits", "Policies"})
        self.assertEqual({key: mine[key] for key in lists}, dict.fromkeys(lists))
        self.assertEqual(mine["Name"], theirs["Name"])
        self.assertEqual(jsoncodec.unmarshal(value.ASTRAL_TYPE, mine), value)

    def test_the_text_line_is_the_go_line_both_ways(self):
        for name, (value, _, _, line, _) in MANAGER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(text_encode(value), line)
                self.assertEqual(text_decode(line), value)

    def test_every_object_id_is_the_go_object_id(self):
        for name, (value, _, _, _, oid) in MANAGER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(str(object_id(value)), oid)

    def test_every_field_declaration_matches_the_go_blueprint(self):
        for cls in (RegisterManagerRequest, PolicyBinding):
            with self.subTest(type=cls.ASTRAL_TYPE):
                expected = MANAGER_BLUEPRINTS[cls.ASTRAL_TYPE]
                self.assertEqual([(f.wire_name, f.spec) for f in cls.FIELDS], expected)
                got = blueprint_of(cls)
                self.assertEqual([(f.name, spec_of(f.spec)) for f in got.fields], expected)
                name = b"astral.blueprint"
                go = decode(
                    bytes([len(name)]) + name
                    + bytes.fromhex(MANAGER_BLUEPRINT_PAYLOADS[cls.ASTRAL_TYPE])
                )
                self.assertEqual(str(go.type), cls.ASTRAL_TYPE)
                self.assertEqual(
                    [(str(f.name), spec_of(f.spec)) for f in go.fields], expected
                )

    def test_register_manager_request_has_no_grant_permits(self):
        """Grants no longer exist, so the manager asks for its permits in
        `ContractPermits` alone, as astral-go `8bfa2352`'s
        `TestRegisterManagerRequestHasNoGrantPermits` pins it, and a grant list
        is a `TypeError` at construction rather than a field that travels."""
        self.assertEqual(
            [f.wire_name for f in RegisterManagerRequest.FIELDS],
            ["Name", "ContractPermits", "Policies"],
        )
        with self.assertRaises(TypeError):
            RegisterManagerRequest(grant_permits=[])  # type: ignore[call-arg]
        self.assertNotIn(
            "GrantPermits",
            json.dumps(jsoncodec.marshal(RegisterManagerRequest(name="control-plane"))),
        )

    def test_the_captured_token_decodes_and_re_encodes(self):
        (type_name, payload), = frames_of(LIVE_MANAGER_TOKEN_BODY)
        self.assertEqual(type_name, AccessToken.ASTRAL_TYPE)
        token = AccessToken.read_payload(object_reader(payload))
        self.assertEqual(
            token.identity,
            Identity.parse(
                "03831c1b8085669f85e01bc90bc278d718c9b279ec75d0a5aa44c4b06953e19d2f"
            ),
        )
        self.assertEqual(len(token.token), 32)
        self.assertEqual(payload_bytes(token), payload)

    def test_the_captured_refusal_is_the_not_fresh_text(self):
        (type_name, payload), = frames_of(LIVE_NOT_FRESH_BODY)
        self.assertEqual(type_name, "error_message")
        self.assertEqual(payload[2:].decode(), ERR_NOT_FRESH)
        self.assertEqual(ERR_NOT_FRESH, "node is not fresh")


class RegisterManagerTest(SysCase):
    """`sys.register_manager`: WA, one `mod.sys.register_manager_request` in,
    one `apphost.access_token` out, and `apphost.register`'s argument
    handling."""

    async def register_manager(self, **kw: object) -> tuple[AccessToken, MockApphost]:
        (reply,) = frames_of(LIVE_MANAGER_TOKEN_BODY)
        async with MockApphost(
            routes={OP_REGISTER_MANAGER: read_one_then(reply)}
        ) as mock:
            api = await self.sys(mock)
            token = await api.register_manager(**kw)
        return token, mock

    @bounded()
    async def test_no_arguments_send_one_zero_request_and_answer_a_token(self):
        token, mock = await self.register_manager()
        self.assertEqual(mock.queries[-1].query, OP_REGISTER_MANAGER)
        self.assertEqual(
            body(mock),
            [
                (
                    RegisterManagerRequest.ASTRAL_TYPE,
                    bytes.fromhex(MANAGER_GO_VECTORS["register_manager_request_zero"][1]),
                )
            ],
        )
        self.assertEqual(token.token, "1S8S2xJYeHFbCgyrWM2Q_p_FEwHryGHa")

    @bounded()
    async def test_every_field_travels_in_the_object_with_no_binding(self):
        """The request carries every argument and an empty `Policies`, which
        is the only form the node accepts."""
        _, mock = await self.register_manager(
            name="manager",
            contract_permits=(p for p in [DISCOVERY_PERMIT, CONTRACT_PERMIT]),
        )
        expected = RegisterManagerRequest(
            name="manager",
            contract_permits=[DISCOVERY_PERMIT, CONTRACT_PERMIT],
            policies=[],
        )
        self.assertEqual(
            body(mock),
            [(RegisterManagerRequest.ASTRAL_TYPE, payload_bytes(expected))],
        )

    @bounded()
    async def test_a_malformed_argument_never_reaches_the_node(self):
        async with MockApphost(routes={OP_REGISTER_MANAGER: read_one_then()}) as mock:
            api = await self.sys(mock)
            with self.assertRaises(TypeError):
                await api.register_manager(policies=[EXAMPLE_BINDING])  # type: ignore[call-arg]
            with self.assertRaises(BadArgument):
                await api.register_manager(name="n" * 256)
            with self.assertRaises(BadArgumentType):
                await api.register_manager(contract_permits="mod.user.see_swarm_action")
            with self.assertRaises(TypeError):
                await api.register_manager("manager")  # type: ignore[misc]
            self.assertEqual(mock.queries, [])

    @bounded()
    async def test_an_action_name_travels_as_a_permit_without_constraints(self):
        """A `str` entry is `Permit(action=...)`; the longest `string8` action
        travels."""
        longest = "é" * 127 + "x"  # 255 UTF-8 bytes
        _, mock = await self.register_manager(
            contract_permits=["mod.user.see_swarm_action", longest]
        )
        expected = RegisterManagerRequest(
            contract_permits=[
                Permit(action="mod.user.see_swarm_action"),
                Permit(action=longest),
            ],
            policies=[],
        )
        self.assertEqual(
            body(mock),
            [(RegisterManagerRequest.ASTRAL_TYPE, payload_bytes(expected))],
        )

    @bounded()
    async def test_a_malformed_permit_never_reaches_the_node(self):
        """An action is a `string8`, so an empty one or one over 255 UTF-8
        bytes is refused, and so is an entry or a list of another type. Each
        refusal names the op and the argument."""
        async with MockApphost(routes={OP_REGISTER_MANAGER: read_one_then()}) as mock:
            api = await self.sys(mock)
            for permits, error in (
                ([""], BadArgument),
                (["n" * 256], BadArgument),
                ([Permit(action="")], BadArgument),
                ([3], BadArgumentType),
                ([b"mod.user.see_swarm_action"], BadArgumentType),
                (b"mod.user.see_swarm_action", BadArgumentType),
                (DISCOVERY_PERMIT, BadArgumentType),
            ):
                with self.subTest(permits=permits):
                    with self.assertRaises(error) as caught:
                        await api.register_manager(contract_permits=permits)
                    self.assertIn(f"{OP_REGISTER_MANAGER}: contract_permits", str(caught.exception))
            self.assertEqual(mock.queries, [])

    @bounded()
    async def test_register_manager_refuses_the_removed_grant_permits(self):
        """`grant_permits` left with the request's grant list. It falls through
        to the query keywords, which refuse it, so a caller still passing it
        learns it before a query leaves rather than losing those permits
        unseen."""
        async with MockApphost(routes={OP_REGISTER_MANAGER: read_one_then()}) as mock:
            api = await self.sys(mock)
            with self.assertRaises(TypeError) as caught:
                await api.register_manager(grant_permits=["mod.user.see_swarm_action"])
            self.assertIn("grant_permits", str(caught.exception))
            self.assertEqual(mock.queries, [])

    @bounded()
    async def test_a_node_that_is_not_fresh_is_a_remote_error(self):
        """The captured refusal: the op accepts, then answers the text."""
        (reply,) = frames_of(LIVE_NOT_FRESH_BODY)
        async with MockApphost(
            routes={OP_REGISTER_MANAGER: read_one_then(reply)}
        ) as mock:
            api = await self.sys(mock)
            with self.assertRaises(RemoteError) as caught:
                await api.register_manager()
        self.assertEqual(caught.exception.message, ERR_NOT_FRESH)

    @bounded()
    async def test_an_answer_of_the_wrong_type_or_none_is_a_protocol_error(self):
        for route in (read_one_then(ACK_FRAME), read_one_then()):
            with self.subTest(route=route):
                async with MockApphost(routes={OP_REGISTER_MANAGER: route}) as mock:
                    api = await self.sys(mock)
                    with self.assertRaises(ProtocolError):
                        await api.register_manager()


class SurfaceTest(unittest.TestCase):
    """The rename is hard: one op name, two type names, no alias."""

    def test_the_op_constant_is_astral_go_s_method_name(self):
        self.assertEqual(OP_REGISTER_MANAGER, "sys.register_manager")
        self.assertEqual(ERR_NOT_FRESH, "node is not fresh")

    def test_both_types_are_registered_under_the_sys_names_alone(self):
        blueprints = default_blueprints()
        self.assertEqual(
            {cls.ASTRAL_TYPE for cls in SYS_TYPES},
            {"mod.sys.register_manager_request", "mod.sys.policy_binding"},
        )
        self.assertEqual(Sys.TYPES, SYS_TYPES)
        for cls in SYS_TYPES:
            with self.subTest(type=cls.ASTRAL_TYPE):
                self.assertIs(blueprints.find(cls.ASTRAL_TYPE), cls)
        for name in ("mod.apphost.register_manager_request", "mod.apphost.policy_binding"):
            with self.subTest(type=name):
                self.assertFalse(blueprints.has(name))

    def test_apphost_carries_no_manager_surface(self):
        for name in (
            "OP_REGISTER_MANAGER",
            "ERR_NOT_FRESH",
            "PolicyBinding",
            "RegisterManagerRequest",
        ):
            with self.subTest(name=name):
                self.assertFalse(hasattr(apphost_module, name))
                self.assertNotIn(name, apphost_module.__all__)
        self.assertFalse(hasattr(apphost_module.Apphost, "register_manager"))


class CitationTest(unittest.TestCase):
    """Every `path:line` the module cites, read at the pins.

    The anchors are listed here by first and last line, each with the text the
    line must carry. `test_every_citation_is_checked` reads the citations out
    of the module's own prose, so a citation added without an anchor here
    names itself.
    """

    GO, D = reference.ASTRAL_GO, reference.ASTRALD
    REQ = "api/sys/register_manager_request.go"
    OP = "mod/sys/src/op_register_manager.go"
    # The request as astral-go `8bfa2352` declares it, read ahead of the pins.
    AHEAD = {
        (GO, REQ, 31): "// RegisterManagerRequest is the registration an app sends to",
        (GO, REQ, 33): "ContractPermits are the permits the manager asks",
        (GO, REQ, 39): "whether it keeps them is still open.",
        (GO, REQ, 40): "type RegisterManagerRequest struct {",
        (GO, REQ, 41): "Name            astral.String8",
        (GO, REQ, 42): "ContractPermits []*auth.Permit",
        (GO, REQ, 43): "Policies        []*PolicyBinding",
        (GO, REQ, 44): "}",
        (GO, REQ, 67): "type PolicyBinding struct {",
        (GO, REQ, 71): "}",
    }
    ANCHORS = {
        # The request a node at the pin reads, with `GrantPermits` in it.
        (GO, REQ, 36): "type RegisterManagerRequest struct {",
        (GO, REQ, 38): "GrantPermits    []*auth.Permit",
        (GO, REQ, 41): "}",
        (GO, "api/sys/module.go", 10): 'MethodRegisterManager = "sys.register_manager"',
        (GO, "api/sys/errors.go", 7): 'ErrNotFresh = astral.NewError("node is not fresh")',
        (GO, "api/vfs/actions.go", 16): 'func (ReadAction) ObjectType() string { return "mod.vfs.read_action" }',
        (GO, "api/vfs/actions.go", 54): 'func (ManageAction) ObjectType() string { return "mod.vfs.manage_action" }',
        (GO, "api/sys/client/register_manager.go", 26): "func (client *Client) RegisterManager(",
        (GO, "api/sys/client/register_manager.go", 42): "}",
        (D, OP, 33): "func (mod *Module) OpRegisterManager(",
        (D, OP, 38): "query.Origin() == astral.OriginNetwork",
        (D, OP, 40): "}",
        (D, OP, 53): "return ch.Send(astral.Err(err))",
        (D, OP, 58): "}",
        (D, OP, 62): "func (mod *Module) appointManager(",
        (D, OP, 67): "return nil, sysapi.ErrNotFresh",
        (D, OP, 81): "}",
        (D, OP, 83): "validateManagerRequest refuses a request that names Policies.",
        (D, OP, 94): "}",
        (D, "mod/sys/src/state.go", 27): "func (mod *Module) Manager()",
        (D, "mod/sys/src/state.go", 32): "}",
        (D, "mod/sys/src/state.go", 42): "func (mod *Module) NodeState(",
        (D, "mod/sys/src/state.go", 60): "}",
        (D, "mod/sys/src/authorizers.go", 11): "AuthorizeConfigureNodeState grants changes to this node's tree",
        (D, "mod/sys/src/authorizers.go", 18): "func (mod *Module) AuthorizeConfigureNodeState(",
        (D, "mod/sys/src/authorizers.go", 19): "return mod.isManager(a.Actor())",
        (D, "mod/sys/src/authorizers.go", 20): "}",
        (D, "mod/sys/src/authorizers.go", 22): "AuthorizeVFSManage grants the administration of every VFS",
        (D, "mod/sys/src/authorizers.go", 27): "func (mod *Module) AuthorizeVFSManage(",
        (D, "mod/sys/src/authorizers.go", 32): "manager, in every node state. No write is granted.",
        (D, "mod/sys/src/authorizers.go", 36): "func (mod *Module) AuthorizeVFSRead(",
        (D, "mod/sys/src/authorizers.go", 38): "}",
        (D, "mod/sys/src/authorizers.go", 40): "AuthorizeRegisterSigner grants the appointed manager a crypto.register_signer",
        (D, "mod/sys/src/authorizers.go", 52): "mod.NodeState(ctx) == user.StateUnclaimed && mod.isManager(a.Actor())",
        (D, "mod/sys/src/authorizers.go", 68): "authmod.IsLocalQuery(ctx) && mod.isManager(a.Actor())",
        (D, "mod/sys/src/authorizers.go", 69): "}",
        (D, "mod/sys/src/authorizers.go", 71): "isManager reports whether actor is the non-zero appointed manager.",
        (D, "mod/sys/src/authorizers.go", 74): "return !manager.IsZero() && actor.IsEqual(manager)",
        (D, "mod/sys/src/authorizers.go", 75): "}",
        (D, "mod/apphost/src/config.go", 98): '"sys.register_manager",',
        (D, "mod/apphost/src/config.go", 104): '"sys.register_manager",',
        (D, "mod/apphost/src/config.go", 102): "Fresh: []string{",
        (D, "mod/apphost/src/config.go", 119): "},",
        (D, "mod/user/src/op_bootstrap.go", 298): "isNodeOrManager reports whether caller is this node or its manager.",
        (D, "mod/user/src/op_bootstrap.go", 302): "mod.isManager(caller)",
        (D, "mod/user/src/op_bootstrap.go", 303): "}",
    }

    def text(self) -> str:
        return " ".join(
            filter(
                None,
                [sys_module.__doc__]
                + [
                    getattr(obj, "__doc__", None)
                    for obj in vars(sys_module).values()
                    if getattr(obj, "__module__", None) == sys_module.__name__
                ],
            )
        ) + pathlib.Path(sys_module.__file__).read_text()

    def test_every_pinned_anchor_lands_on_its_claim(self):
        for (repo, path, number), fragment in sorted(self.ANCHORS.items()):
            with self.subTest(citation=f"{path}:{number}"):
                try:
                    line = reference.cited_line(repo, path, number)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)

    def test_every_anchor_ahead_of_the_pins_lands_on_its_claim(self):
        for (repo, path, number), fragment in sorted(self.AHEAD.items()):
            with self.subTest(citation=f"{path}:{number}@{REGISTER_GO_REV}"):
                try:
                    line = reference.cited_line(repo, path, number, REGISTER_GO_REV)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)

    def test_every_citation_is_checked(self):
        """Each number of each `path:a-b,c` the module writes, and each bare
        `:a-b` that continues the path before it, is an anchor above."""
        anchored = {(path, number) for _, path, number in self.ANCHORS | self.AHEAD}
        cited = set()
        path = None
        for match in re.finditer(
            r"`(?:((?:api|mod)/[\w/.]+\.go))?:([\d,-]+)`", self.text()
        ):
            path = match.group(1) or path
            for part in match.group(2).split(","):
                for number in part.split("-"):
                    cited.add((path, int(number)))
        self.assertTrue(cited)
        self.assertEqual(cited - anchored, set())

    def test_the_types_are_the_ones_8bfa2352_declares(self):
        """The two type names and their fields, in order, as `api/sys` declares
        them at astral-go `8bfa2352`, where the request's vectors were
        written."""
        try:
            source = reference.read(reference.ASTRAL_GO, self.REQ, REGISTER_GO_REV)
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for cls, go in (
            (RegisterManagerRequest, "RegisterManagerRequest"),
            (PolicyBinding, "PolicyBinding"),
        ):
            with self.subTest(type=go):
                self.assertIn(
                    f'func ({go}) ObjectType() string {{ return "{cls.ASTRAL_TYPE}" }}',
                    source,
                )
                body = source.split(f"type {go} struct {{")[1].split("}")[0]
                fields = [line.split()[0] for line in body.strip().splitlines()]
                self.assertEqual(fields, [f.wire_name for f in cls.FIELDS])


if __name__ == "__main__":
    unittest.main()
