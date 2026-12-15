"""The `auth` module client, its four wire types, and the action field base.

Three tiers in one file, and every Tier-A vector in it is bytes the node or
astral-go wrote rather than bytes this SDK produced, so a round trip cannot
agree with itself while disagreeing with them. The contract vectors are
astral-go `9fb021e`'s, because `furry-bolt` predates `RequestID` and the
Membership permit, and so are the signable-text vectors, the line astrald
`63c94b69` checks:

- **Tier A** pins the schema and the two embed rules. The node's own
  `astral.blueprint` for each of the three types is compared field for field
  against `astral.blueprint.of()` on the declaration here -- a stronger check
  than a zero-payload vector, because it names every field and every spec rather
  than the bytes they happen to produce when empty. The zero payloads are pinned
  too, in both façades, and they are what proves the embed asymmetry:
  `mod.auth.signed_contract` nests its embedded pointer under `"Contract"` in
  JSON and flattens it in binary, while every action type flattens its embedded
  **value** in both.
- **Tier B** pins the four ops against `MockApphost`: the fact that
  `sign_contract` puts the contract on the channel **body** with an `eos` after
  it, and the query strings the three authorizer ops build.
- **Tier C** runs the read-only half against a real node: the op inventory from
  `shell.spec`, the three zero values from `objects.new`, the three blueprints
  from `objects.get_blueprint`, and `auth.sign_contract`'s refusal shape.
  Nothing in the live tier signs or stores anything: `auth.sign_contract` is
  opened and closed with no contract on the body, so there is nothing for the
  node to sign.

Of the four ops only `auth.list_authorizers` is a read: `auth.sign_contract`
needs the node to hold two private keys, and the two authorizer setters change
who decides. So the live tier lists the authorizers and exercises
`auth.sign_contract`'s **refusal** and the module's types, which is the whole of
what a read-only tier is entitled to.
"""

from __future__ import annotations

import base64
import dataclasses
import functools
import json
import pathlib
import re
import unittest

import astral
from astral import blueprint
from astral.blueprint import RefSpec
from astral.api.auth import (
    AUTH_TYPES,
    Action,
    Auth,
    AuthorizerAssignment,
    Contract,
    MAX_CONTRACT_TEXT_LEN,
    OP_LIST_AUTHORIZERS,
    OP_REMOVE_AUTHORIZER,
    OP_SET_AUTHORIZER,
    OP_SIGN_CONTRACT,
    Permit,
    SignedContract,
)
from astral.client import Client, connect
from astral.codec import decode, encode, jsoncodec
from astral.codec.binary import object_reader, payload_bytes
from astral.errors import (
    BadArgument,
    BadArgumentType,
    ProtocolError,
    QueryRejected,
    RangeError,
    RemoteError,
    RouteNotFound,
    ShortRead,
)
from astral.errors import QueryTimeout
from astral.object import Bundle
from astral.objectid import object_id
from astral.primitives import String8
from astral.querystring import parse
from astral.record import record, wire
from astral.registry import Blueprints, default_blueprints
from astral.session import Session, flush_cancels
from astral.spec import Primitive, Ptr, Slice
from astral.types import Identity, Nonce, ObjectID, Time
from astral.wire import Writer

import live_support
import reference
from astral.api import auth as auth_module
from mock_apphost import (
    Accept,
    FURRY_BOLT,
    MockConn,
    MockApphost,
    QUERY_ACCEPTED,
    Reject,
    RouteQuery,
    bounded,
    socket_fds,
)

OTHER = Identity.parse(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)

# --- vectors captured from `furry-bolt` this session ----------------------
#
# `objects.get_blueprint?type=<t>`: the node's own schema for each type, as the
# payload of the `astral.blueprint` object it answered with.

NODE_BLUEPRINTS = {
    "mod.auth.contract": (
        "00116d6f642e617574682e636f6e74726163740000000401000649737375657219"
        "61737472616c2e626c75657072696e742e7074725f7370656300086964656e7469"
        "74790100075375626a6563741961737472616c2e626c75657072696e742e707472"
        "5f7370656300086964656e746974790100075065726d6974731b61737472616c2e"
        "626c75657072696e742e736c6963655f73706563000f6d6f642e617574682e7065"
        "726d69740100094578706972657341741f61737472616c2e626c75657072696e74"
        "2e7072696d69746976655f73706563000474696d650000"
    ),
    "mod.auth.permit": (
        "000f6d6f642e617574682e7065726d697400000003010006416374696f6e1f6173"
        "7472616c2e626c75657072696e742e7072696d69746976655f7370656300077374"
        "72696e673801000b436f6e73747261696e74731961737472616c2e626c75657072"
        "696e742e7074725f73706563000662756e646c6501000a44656c65676174696f6e"
        "1f61737472616c2e626c75657072696e742e7072696d69746976655f7370656300"
        "0575696e74380000"
    ),
    "mod.auth.signed_contract": (
        "00186d6f642e617574682e7369676e65645f636f6e747261637400000003010008"
        "436f6e74726163741961737472616c2e626c75657072696e742e7074725f737065"
        "6300116d6f642e617574682e636f6e74726163740100094973737565725369671961"
        "737472616c2e626c75657072696e742e7074725f7370656300146d6f642e637279"
        "70746f2e7369676e617475726501000a5375626a6563745369671961737472616c"
        "2e626c75657072696e742e7074725f7370656300146d6f642e63727970746f2e73"
        "69676e61747572650000"
    ),
}

# `objects.new?type=<t>`: the zero value's payload, and the same value in JSON.
NODE_ZERO_BINARY = {
    "mod.auth.contract": "000000000000a1b203eb3d1a0000",
    "mod.auth.permit": "000000",
    "mod.auth.signed_contract": "000000",
}
NODE_ZERO_JSON = {
    "mod.auth.contract": (
        '{"ExpiresAt":"0001-01-01T00:00:00Z","Issuer":null,"Permits":[],'
        '"Subject":null}'
    ),
    "mod.auth.permit": '{"Action":"","Constraints":null,"Delegation":0}',
    "mod.auth.signed_contract": (
        '{"Contract":null,"IssuerSig":null,"SubjectSig":null}'
    ),
}

# astral-go `91639546` appends `RequestID *astral.ObjectID` to `auth.Contract`
# (`api/auth/contract.go:35` there), and `furry-bolt` predates it, so the
# contract vectors above are the pre-RequestID form, which no longer decodes.
# These are the same three values as astral-go `91639546` writes them: the
# payload of `astral.BlueprintOf`, then `WriteTo` and `json.Marshal` of
# `astral.New("mod.auth.contract")`, from a program linked against that commit.
GO_CONTRACT_BLUEPRINT = (
    "00116d6f642e617574682e636f6e7472616374000000050100064973737565721961"
    "737472616c2e626c75657072696e742e7074725f7370656300086964656e74697479"
    "0100075375626a6563741961737472616c2e626c75657072696e742e7074725f7370"
    "656300086964656e746974790100075065726d6974731b61737472616c2e626c7565"
    "7072696e742e736c6963655f73706563000f6d6f642e617574682e7065726d697401"
    "00094578706972657341741f61737472616c2e626c75657072696e742e7072696d69"
    "746976655f73706563000474696d650100095265717565737449441961737472616c"
    "2e626c75657072696e742e7074725f7370656300106f626a6563745f69642e736861"
    "3235360000"
)
GO_CONTRACT_ZERO_BINARY = "000000000000a1b203eb3d1a000000"
GO_CONTRACT_ZERO_JSON = (
    '{"ExpiresAt":"0001-01-01T00:00:00Z","Issuer":null,"Permits":[],'
    '"RequestID":null,"Subject":null}'
)


def zero_binary(name: str) -> str:
    """The zero payload the SDK must match: astral-go `91639546`'s for the
    contract, the node's for the two types the field did not change."""
    if name == "mod.auth.contract":
        return GO_CONTRACT_ZERO_BINARY
    return NODE_ZERO_BINARY[name]


# Every action type on the node flattens its embedded `auth.Action`. Both
# façades, captured the same way.
NODE_ACTION_BINARY = {
    "mod.auth.action": "000000000000000000",
    "mod.auth.sudo_action": "00000000000000000000",
    "mod.objects.create_object_action": "000000000000000000",
    "mod.user.admin_swarm_action": "0000000000000000000000",
}
NODE_ACTION_JSON = {
    "mod.auth.sudo_action": '{"Nonce":"0","ActorID":null,"AsID":null}',
    "mod.objects.create_object_action": '{"Nonce":"0","ActorID":null}',
    "mod.user.admin_swarm_action": (
        '{"Nonce":"0","ActorID":null,"Subject":null,"ObjectID":null}'
    ),
}

# Every action type embeds auth.Action, and astral-go 5b1d282 gave that struct an
# ObjectType and registered it. The embedded field is therefore a reference to a
# named type rather than an opaque struct, and this is the spec it derives to.
NODE_ACTION_EMBEDDED_SPEC = RefSpec(type="mod.auth.action")

def frame_error(message: str) -> tuple[str, bytes]:
    w = Writer()
    w.string16(message)
    return ("error_message", w.getvalue())


ACK_FRAME = ("ack", b"")


def a_contract() -> Contract:
    """A fully populated contract: two identities, one permit, an expiry."""
    return Contract(
        issuer=FURRY_BOLT,
        subject=OTHER,
        permits=[
            Permit(
                action="mod.auth.see_objects_action",
                constraints=None,
                delegation=2,
            )
        ],
        expires_at=Time.parse("2030-01-01T00:00:00Z"),
    )


class SigningNode:
    """A mock route that reads its input **before** answering, like the op does.

    `Accept(read=True)` cannot serve a write-and-answer op: it writes the answer
    first, and a client that has its answer closes the stream, which discards
    whatever the mock had not yet read -- `MemTransport.abandon` models a socket
    RST and drops unread bytes. So the frames the client sent would be
    unobservable exactly when the exchange succeeded. This handler reads first,
    which is also the order `ch.Switch` reads in.
    """

    def __init__(self, answer: tuple[str, bytes] | None = None, expect: int = 2) -> None:
        self.answer = answer
        self.expect = expect
        self.received: list[tuple[str, bytes]] = []

    async def __call__(self, conn: MockConn, query: RouteQuery) -> None:
        conn.send_frame(QUERY_ACCEPTED)
        await conn.flush()
        for _ in range(self.expect):
            got = await conn.recv_frame_or_none()
            if got is None:
                break
            self.received.append(got)
        if self.answer is not None:
            conn.send_frame(*self.answer)
            await conn.flush()

    @property
    def types(self) -> list[str]:
        return [name for name, _ in self.received]


def a_signature(scheme: str, data: bytes) -> object:
    """One `mod.crypto.signature`, built through the registry by wire name.

    The class belongs to `astral.api.crypto`; this file reaches it by **name**
    rather than by import, because that is exactly the coupling the declaration
    states: `Ptr("mod.crypto.signature")` resolves through the registry and
    `astral.api.auth` never imports the class. The fields are addressed through
    the schema for the same reason -- `Scheme` and `Data` are Go's names and
    travel, the Python attributes are that module's to choose.
    """
    value = default_blueprints().new("mod.crypto.signature")
    attrs = {f.wire_name: f.attr for f in type(value).FIELDS}
    setattr(value, attrs["Scheme"], scheme)
    setattr(value, attrs["Data"], data)
    return value


def a_signed_contract() -> SignedContract:
    """The same contract with both signatures set."""
    return SignedContract(
        contract=a_contract(),
        issuer_sig=a_signature("asn1", b"\x01\x02\x03"),
        subject_sig=a_signature("bip137", b"\xaa"),
    )


# --- Tier A: the types, against the node's own schema ---------------------


class AuthTypesTest(unittest.TestCase):
    """What this module registers, and what it deliberately does not."""

    def test_the_three_types_are_registered_under_their_wire_names(self):
        registry = default_blueprints()
        for cls in (Contract, Permit, SignedContract):
            with self.subTest(type=cls.ASTRAL_TYPE):
                self.assertIs(registry.find(cls.ASTRAL_TYPE), cls)
        self.assertEqual(
            {cls.ASTRAL_TYPE for cls in AUTH_TYPES},
            {
                "mod.auth.authorizer_assignment",
                "mod.auth.contract",
                "mod.auth.permit",
                "mod.auth.signed_contract",
            },
        )
        self.assertEqual(Auth.TYPES, AUTH_TYPES)

    def test_mod_auth_action_is_not_a_registered_type(self):
        """This SDK declares no `mod.auth.action`: the two fields are carried
        inline by every concrete action, so a record here would nest them in
        JSON under a key nothing sends. astral-go registers the name from
        `5b1d282` on; what this asserts is the SDK's own registry."""
        self.assertFalse(default_blueprints().has("mod.auth.action"))
        self.assertFalse(hasattr(Action, "ASTRAL_TYPE"))
        self.assertNotIn(Action, AUTH_TYPES)

    def test_mod_auth_sudo_action_is_not_declared_here(self):
        """It exists -- astral-go's `api/auth` declares and registers it from
        `5923624`, and a live node answered a ten-byte zero instance -- but no
        op sends one, so this module does not declare it."""
        self.assertFalse(default_blueprints().has("mod.auth.sudo_action"))

    def test_the_signature_type_the_declaration_points_at_is_registered(self):
        """Both signature fields are `Ptr("mod.crypto.signature")`, resolved by
        name at decode time. `astral.api.crypto` owns the class; this module
        never imports it, and importing `astral.api` registers both."""
        self.assertTrue(default_blueprints().has("mod.crypto.signature"))
        specs = {f.wire_name: f.spec for f in SignedContract.FIELDS}
        self.assertEqual(specs["IssuerSig"], Ptr("mod.crypto.signature"))
        self.assertEqual(specs["SubjectSig"], Ptr("mod.crypto.signature"))


class BlueprintParityTest(unittest.TestCase):
    """The node's schema for each type, field for field, against this module's.

    Stronger than a zero-payload vector: a blueprint names every field and every
    spec, so a declaration that produced the right zero bytes with the wrong
    field order still fails here.
    """

    def test_every_declaration_equals_the_node_s_own_blueprint(self):
        for cls in (Permit, SignedContract):
            with self.subTest(type=cls.ASTRAL_TYPE):
                raw = bytes.fromhex(NODE_BLUEPRINTS[cls.ASTRAL_TYPE])
                theirs = blueprint.Blueprint.read_payload(object_reader(raw))
                self.assertEqual(theirs, blueprint.of(cls))

    def test_the_contract_declaration_equals_astral_go_s_blueprint(self):
        raw = bytes.fromhex(GO_CONTRACT_BLUEPRINT)
        theirs = blueprint.Blueprint.read_payload(object_reader(raw))
        self.assertEqual(theirs, blueprint.of(Contract))
        self.assertEqual(payload_bytes(theirs), raw)

    def test_the_node_s_contract_blueprint_is_astral_go_s_without_request_id(self):
        """The only schema change is the appended field: the node's four
        fields are astral-go `91639546`'s first four, in order."""
        node = blueprint.Blueprint.read_payload(
            object_reader(bytes.fromhex(NODE_BLUEPRINTS["mod.auth.contract"]))
        )
        go = blueprint.Blueprint.read_payload(
            object_reader(bytes.fromhex(GO_CONTRACT_BLUEPRINT))
        )
        self.assertEqual(list(node.fields), list(go.fields)[:-1])
        self.assertEqual(str(list(go.fields)[-1].name), "RequestID")

    def test_the_node_s_blueprint_re_encodes_byte_for_byte(self):
        """The vector is the node's bytes, so decode-then-encode is the identity
        on them or the vector is not what it claims to be."""
        for name, hexed in NODE_BLUEPRINTS.items():
            with self.subTest(type=name):
                raw = bytes.fromhex(hexed)
                theirs = blueprint.Blueprint.read_payload(object_reader(raw))
                self.assertEqual(payload_bytes(theirs), raw)

    def test_the_contract_field_order_is_the_node_s(self):
        self.assertEqual(
            [(f.wire_name, f.spec) for f in Contract.FIELDS],
            [
                ("Issuer", Ptr("identity")),
                ("Subject", Ptr("identity")),
                ("Permits", Slice("mod.auth.permit")),
                ("ExpiresAt", Primitive("time")),
                ("RequestID", Ptr("object_id.sha256")),
            ],
        )

    def test_the_authorizer_assignment_field_order_is_the_node_s(self):
        """`objects.get_blueprint?type=mod.auth.authorizer_assignment` on an
        isolated astrald built from `1286a469`, and the 14-byte zero payload
        `objects.new` answered there: three empty strings around a nil flag,
        a zero duration, and three more empty strings."""
        self.assertEqual(
            [(f.wire_name, f.spec) for f in AuthorizerAssignment.FIELDS],
            [
                ("Action", Primitive("string8")),
                ("Actor", Ptr("identity")),
                ("Endpoint", Primitive("string8")),
                ("Timeout", Primitive("duration")),
                ("TokenFile", Primitive("string8")),
                ("TokenEnv", Primitive("string8")),
                ("TokenValue", Primitive("string8")),
            ],
        )
        self.assertEqual(payload_bytes(AuthorizerAssignment()), bytes(14))

    def test_the_permit_field_order_is_the_node_s(self):
        self.assertEqual(
            [(f.wire_name, f.spec) for f in Permit.FIELDS],
            [
                ("Action", Primitive("string8")),
                ("Constraints", Ptr("bundle")),
                ("Delegation", Primitive("uint8")),
            ],
        )


class ZeroValueTest(unittest.TestCase):
    """The node's zero payloads, decoded and re-encoded."""

    def test_every_zero_payload_decodes_and_re_encodes(self):
        for cls in (Contract, Permit, SignedContract):
            with self.subTest(type=cls.ASTRAL_TYPE):
                raw = bytes.fromhex(zero_binary(cls.ASTRAL_TYPE))
                value = cls.read_payload(object_reader(raw))
                self.assertEqual(payload_bytes(value), raw)

    def test_the_node_s_pre_request_id_zero_contract_is_refused(self):
        """Fourteen bytes stop where `RequestID`'s nil flag should be, so the
        decode runs out of input, as astral-go `91639546`'s does."""
        raw = bytes.fromhex(NODE_ZERO_BINARY["mod.auth.contract"])
        self.assertEqual(raw + b"\x00", bytes.fromhex(GO_CONTRACT_ZERO_BINARY))
        with self.assertRaises(ShortRead):
            Contract.read_payload(object_reader(raw))

    def test_the_permit_and_signed_contract_zeros_are_this_sdk_s_too(self):
        """Three bytes each, and the SDK constructs the same value the node
        does: a string8 length, a nil flag and a uint8 for the permit; three nil
        flags for the signed contract."""
        self.assertEqual(payload_bytes(Permit()).hex(), NODE_ZERO_BINARY["mod.auth.permit"])
        self.assertEqual(
            payload_bytes(SignedContract()).hex(),
            NODE_ZERO_BINARY["mod.auth.signed_contract"],
        )

    def test_the_contract_zero_differs_from_the_node_s_in_the_timestamp_alone(self):
        """astral-go's zero `Time` is Go's zero `time.Time`, year 1, whose
        `UnixNano()` overflows int64; the SDK's zero `time` is the Unix epoch.
        The first six bytes -- two nil flags and a zero permit count -- are
        identical, the eight that follow are the only difference, and the last
        byte is `RequestID`'s nil flag in both."""
        theirs = bytes.fromhex(GO_CONTRACT_ZERO_BINARY)
        mine = payload_bytes(Contract())
        self.assertEqual(len(theirs), len(mine))
        self.assertEqual(theirs[:6], mine[:6])
        self.assertNotEqual(theirs[6:14], mine[6:14])
        self.assertEqual(theirs[14:], mine[14:])

    def test_the_node_s_zero_timestamp_reads_as_the_instant_its_bytes_encode(self):
        """`a1b203eb3d1a0000` is what Go writes for year 1 and reads back as
        1754-08-30. The SDK reproduces the bytes and the instant, because the
        wire is int64 nanoseconds and that is the value on it."""
        raw = bytes.fromhex(GO_CONTRACT_ZERO_BINARY)
        contract = Contract.read_payload(object_reader(raw))
        self.assertEqual(str(contract.expires_at), "1754-08-30T22:43:41.128654848Z")

    def test_the_node_s_zero_json_matches_this_module_s_field_names(self):
        """Keys and values both: the JSON the node sends is what this module's
        walker produces, save for the empty-slice and zero-time divergences the
        `DivergenceTest` below pins."""
        for name in ("mod.auth.permit", "mod.auth.signed_contract"):
            with self.subTest(type=name):
                theirs = json.loads(NODE_ZERO_JSON[name])
                cls = default_blueprints().find(name)
                self.assertEqual(jsoncodec.marshal(cls()), theirs)


class EmbedTest(unittest.TestCase):
    """The one asymmetry: a pointer embed nests in JSON, a value embed does not.

    Both halves are the node's own output. The distinction is invisible in
    binary -- everything flattens there -- so JSON is the only place it can be
    observed, and getting it wrong makes an object that encodes correctly and
    decodes into silence.
    """

    def test_the_embedded_contract_nests_under_its_type_name_in_json(self):
        theirs = json.loads(NODE_ZERO_JSON["mod.auth.signed_contract"])
        self.assertEqual(sorted(theirs), ["Contract", "IssuerSig", "SubjectSig"])
        for key in ("Issuer", "Subject", "Permits", "ExpiresAt"):
            self.assertNotIn(key, theirs)

    def test_a_populated_embed_carries_the_contract_s_own_keys_one_level_down(self):
        value = jsoncodec.marshal(a_signed_contract())
        self.assertEqual(sorted(value), ["Contract", "IssuerSig", "SubjectSig"])
        self.assertEqual(
            sorted(value["Contract"]),
            ["ExpiresAt", "Issuer", "Permits", "RequestID", "Subject"],
        )

    def test_the_embedded_contract_flattens_in_binary(self):
        """A pointer embed is a nil flag and the payload inline. The signed
        contract's zero payload is three bytes, one per pointer, so the embed
        costs exactly one byte when absent."""
        self.assertEqual(len(payload_bytes(SignedContract())), 3)
        signed = a_signed_contract()
        inner = payload_bytes(signed.contract)
        self.assertIn(inner, payload_bytes(signed))

    def test_an_action_s_value_embed_flattens_in_both_facades(self):
        """`mod.user.admin_swarm_action` on astrald `26bb51d5`: eleven binary
        bytes and four top-level JSON keys, with no `Action` key anywhere."""
        theirs = json.loads(NODE_ACTION_JSON["mod.user.admin_swarm_action"])
        self.assertEqual(sorted(theirs), ["ActorID", "Nonce", "ObjectID", "Subject"])
        self.assertNotIn("Action", theirs)
        self.assertEqual(
            len(bytes.fromhex(NODE_ACTION_BINARY["mod.user.admin_swarm_action"])),
            11,
        )


class ActionBaseTest(unittest.TestCase):
    """`Action` as a field base: the two fields, promoted, in Go's order."""

    def setUp(self) -> None:
        # A private registry with no parent, so this fixture never claims a name
        # in the process-wide one -- `astral.api.user` owns this type and a child
        # registry would collide with it the moment it lands.
        self.registry = Blueprints()

        @record("mod.user.admin_swarm_action", registry=self.registry)
        class AdminSwarmAction(Action):
            subject: Identity | None = wire("Subject", Ptr("identity"))
            object_id: ObjectID | None = wire("ObjectID", Ptr("object_id.sha256"))

        self.cls = AdminSwarmAction

    def test_the_base_fields_come_first_and_in_the_node_s_order(self):
        self.assertEqual(
            [f.wire_name for f in self.cls.FIELDS],
            ["Nonce", "ActorID", "Subject", "ObjectID"],
        )

    def test_the_zero_payload_is_the_node_s(self):
        self.assertEqual(
            payload_bytes(self.cls()).hex(),
            NODE_ACTION_BINARY["mod.user.admin_swarm_action"],
        )

    def test_the_zero_json_is_the_node_s(self):
        self.assertEqual(
            jsoncodec.marshal(self.cls()),
            json.loads(NODE_ACTION_JSON["mod.user.admin_swarm_action"]),
        )

    def test_an_action_with_no_extra_field_is_nine_bytes(self):
        """`mod.objects.create_object_action` adds nothing to the base, so the
        base alone is a nonce and one nil flag."""

        @record("mod.objects.create_object_action", registry=self.registry)
        class CreateObjectAction(Action):
            pass

        self.assertEqual(
            payload_bytes(CreateObjectAction()).hex(),
            NODE_ACTION_BINARY["mod.objects.create_object_action"],
        )

    def test_a_populated_action_round_trips(self):
        value = self.cls(nonce=Nonce(0x1122334455667788), actor_id=FURRY_BOLT, subject=OTHER)
        raw = payload_bytes(value)
        back = self.cls.read_payload(object_reader(raw, registry=self.registry))
        self.assertEqual(back, value)
        self.assertEqual(payload_bytes(back), raw)

    def test_the_base_is_a_dataclass_and_not_a_record(self):
        self.assertTrue(dataclasses.is_dataclass(Action))
        self.assertFalse(hasattr(Action, "ASTRAL_TYPE"))


class PermitTest(unittest.TestCase):
    """`allows`, the constraints bundle, and the delegation byte."""

    def test_a_permit_allows_its_own_action_type_and_no_other(self):
        permit = Permit(action="mod.auth.see_objects_action")

        class Anything:
            ASTRAL_TYPE = "mod.auth.see_objects_action"

        class Other:
            ASTRAL_TYPE = "mod.user.admin_swarm_action"

        self.assertTrue(permit.allows(Anything()))
        self.assertFalse(permit.allows(Other()))

    def test_an_action_that_declares_constraints_decides_for_itself(self):
        bundle = Bundle([String8("x")])
        permit = Permit(action="a", constraints=bundle)
        seen: list[object] = []

        class Constrained:
            ASTRAL_TYPE = "a"

            def apply_constraints(self, constraints):  # type: ignore[no-untyped-def]
                seen.append(constraints)
                return False

        self.assertFalse(permit.allows(Constrained()))
        self.assertEqual(seen, [bundle])

    def test_an_action_with_no_constraint_method_is_allowed_regardless(self):
        """astral-go's rule, ported unchanged: a type that does not implement
        `Constrainable` is permitted whatever the constraints say. The trap is
        that a new action type which forgets the method is unconstrained rather
        than refused."""
        permit = Permit(action="a", constraints=Bundle([String8("no")]))

        class Unconstrained:
            ASTRAL_TYPE = "a"

        self.assertTrue(permit.allows(Unconstrained()))

    def test_a_permit_with_a_bundle_round_trips(self):
        permit = Permit(action="a", constraints=Bundle([String8("x")]), delegation=3)
        raw = payload_bytes(permit)
        back = Permit.read_payload(object_reader(raw))
        self.assertEqual(back, permit)
        self.assertEqual(payload_bytes(back), raw)

    def test_delegation_is_one_byte(self):
        self.assertEqual(payload_bytes(Permit(delegation=255)).hex(), "0000ff")
        with self.assertRaises((RangeError, ValueError)):
            payload_bytes(Permit(delegation=256))


class ContractTest(unittest.TestCase):
    """The contract's own reads: permits, expiry and the two signing preimages."""

    def test_a_populated_contract_round_trips(self):
        contract = a_contract()
        raw = payload_bytes(contract)
        back = Contract.read_payload(object_reader(raw))
        self.assertEqual(back, contract)
        self.assertEqual(payload_bytes(back), raw)

    def test_a_permit_slice_element_carries_its_own_presence_byte(self):
        """`Permits` is `[]*Permit` in Go, whose element type is a pointer, so
        `ptrValue` writes the flag and the container synthesizes none. The SDK's
        slice-of-named-type rule writes the same byte, which is why the two
        spellings are the same bytes."""
        contract = a_contract()
        raw = payload_bytes(contract)
        # 1 issuer flag + 33 identity, 1 subject flag + 33 identity = 68, then
        # the uint32 count, then the element's own flag.
        self.assertEqual(raw[68:72], b"\x00\x00\x00\x01")
        self.assertEqual(raw[72], 0x01)
        element = payload_bytes(contract.permits[0])
        self.assertEqual(raw[73 : 73 + len(element)], element)

    def test_an_absent_permit_decodes_to_none_and_re_encodes_to_the_same_byte(self):
        contract = Contract(permits=[None])
        raw = payload_bytes(contract)
        back = Contract.read_payload(object_reader(raw))
        self.assertEqual(back.permits, [None])
        self.assertEqual(payload_bytes(back), raw)

    def test_has_permit_selects_by_action_type(self):
        read = Permit(action="mod.auth.see_objects_action")
        admin = Permit(action="mod.user.admin_swarm_action")
        contract = Contract(permits=[read, None, admin, read])
        self.assertEqual(
            contract.has_permit("mod.auth.see_objects_action"), [read, read]
        )
        self.assertEqual(contract.has_permit("mod.apphost.hosted_app_action"), [])

    def test_has_permit_accepts_an_action_object(self):
        read = Permit(action="mod.auth.see_objects_action")

        class ReadAction:
            ASTRAL_TYPE = "mod.auth.see_objects_action"

        self.assertEqual(Contract(permits=[read]).has_permit(ReadAction()), [read])

    def test_expiry_is_the_whole_of_the_validity_window(self):
        past = Contract(expires_at=Time(Time.now() - 10**9))
        future = Contract(expires_at=Time(Time.now() + 3600 * 10**9))
        self.assertTrue(past.expired)
        self.assertFalse(future.expired)

    def test_signable_hash_is_the_object_id_hash_of_the_contract(self):
        contract = a_contract()
        self.assertEqual(contract.signable_hash(), object_id(contract).hash)
        self.assertEqual(len(contract.signable_hash()), 32)

    def test_signable_text_renders_an_absent_identity_as_sixty_six_zeros(self):
        """Go's `(*Identity).String()` maps a nil receiver and the zero key to
        the same 66 zeros, so the signed text cannot distinguish them."""
        text = Contract().signable_text()
        self.assertEqual(text.count("0" * 66), 2)
        self.assertTrue(text.startswith(Identity.ANYONE.text()))

    def test_signable_text_truncates_the_timestamp_to_the_second(self):
        contract = Contract(expires_at=Time.parse("2030-01-01T00:00:00.999999999Z"))
        self.assertTrue(contract.signable_text().endswith("2030-01-01 00:00:00"))


class SignedContractTest(unittest.TestCase):
    """The signed wrapper: the pointer embed, the two signatures, the predicate."""

    def test_a_populated_signed_contract_round_trips_through_the_registry(self):
        """The signature type is resolved by name, so this is also the check
        that `Ptr("mod.crypto.signature")` reaches `astral.api.crypto`."""
        signed = a_signed_contract()
        raw = payload_bytes(signed)
        back = SignedContract.read_payload(object_reader(raw))
        self.assertEqual(back, signed)
        self.assertEqual(payload_bytes(back), raw)
        self.assertEqual(back.issuer_sig.ASTRAL_TYPE, "mod.crypto.signature")

    def test_fully_signed_is_both_signatures_present(self):
        signed = a_signed_contract()
        self.assertTrue(signed.fully_signed)
        signed.subject_sig = None
        self.assertFalse(signed.fully_signed)
        self.assertFalse(SignedContract().fully_signed)

    def test_the_contract_is_reached_through_the_field_and_not_forwarded(self):
        """The embedded pointer is nullable, so a forwarding hop through `None`
        would produce a worse message than the direct one."""
        signed = a_signed_contract()
        self.assertEqual(signed.contract.issuer, FURRY_BOLT)
        with self.assertRaises(AttributeError):
            signed.issuer  # noqa: B018 -- the assertion is the access

    def test_an_absent_contract_is_one_nil_byte(self):
        self.assertEqual(payload_bytes(SignedContract(contract=None))[0], 0x00)


class RequestIdGoVectorTest(unittest.TestCase):
    """`mod.auth.contract` and `mod.auth.signed_contract` as astral-go
    `9fb021e` writes them, with `RequestID` set and nil.

    The contract vectors of `vectors/request_id.json` are pure data: a program
    linked against astral-go `9fb021e` wrote each value with `WriteTo`,
    `astral.EncodeBytes` and `json.Marshal` and resolved its ObjectID; its
    `Source` names the values. The two contracts are that revision's own
    golden contracts (`api/user/testdata/swarmstate_vectors.json`): astral-go
    `91639546`'s golden contracts (`api/auth/contract_test.go`) with the
    Membership permit `mod.user.member_action`. Each payload must decode,
    re-encode to the same bytes and hash to Go's ID, and each JSON form must
    read back to the same payload. The `RequestID` field's own claims are read
    at `91639546`, where it arrived.
    """

    GO_REV = "91639546"
    GOLDEN_GO_REV = "9fb021e"
    """Where the golden contracts carry the Membership permit."""
    REQUEST_ID = ObjectID(size=1234, hash=b"\xab" * 32)
    """`goldenRequestID` of `api/auth/contract_test.go` at `91639546`."""

    @classmethod
    def setUpClass(cls) -> None:
        path = pathlib.Path(__file__).parent / "vectors" / "request_id.json"
        cls.vectors = {
            v["Name"]: v
            for v in json.loads(path.read_text())["Vectors"]
            if v["Type"].startswith("mod.auth.")
        }

    def decoded(self, name: str):
        vector = self.vectors[name]
        cls = default_blueprints().find(vector["Type"])
        return cls.read_payload(object_reader(bytes.fromhex(vector["Payload"])))

    def contract_of(self, name: str) -> Contract:
        value = self.decoded(name)
        return value.contract if isinstance(value, SignedContract) else value

    @staticmethod
    def golden_contract(request_id: ObjectID | None) -> Contract:
        """`goldenContract` of astral-go `91639546` with the Membership
        permit, as astral-go `9fb021e` holds it: the claim membership of
        secp256k1 G to 2G, expiring 2027-12-08 00:00:00 UTC."""
        return Contract(
            issuer=OTHER,
            subject=Identity.parse(
                "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
            ),
            permits=[Permit(action="mod.user.member_action")],
            expires_at=Time.parse("2027-12-08T00:00:00Z"),
            request_id=request_id,
        )

    def test_the_three_vectors_are_present(self):
        self.assertEqual(
            sorted(self.vectors),
            [
                "contract_with_request_id",
                "contract_without_request_id",
                "signed_contract_with_request_id",
            ],
        )

    def test_every_payload_decodes_and_re_encodes_byte_for_byte(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                self.assertEqual(payload_bytes(self.decoded(name)).hex(), vector["Payload"])

    def test_every_object_id_is_go_s(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                self.assertEqual(str(object_id(self.decoded(name))), vector["ID"])

    def test_request_id_is_read_where_it_is_set_and_none_where_it_is_nil(self):
        self.assertEqual(
            self.contract_of("contract_with_request_id").request_id, self.REQUEST_ID
        )
        self.assertIsNone(self.contract_of("contract_without_request_id").request_id)
        self.assertEqual(
            self.contract_of("signed_contract_with_request_id").request_id, self.REQUEST_ID
        )

    def test_contract_roundtrips_request_id(self):
        """Built here, the contract encodes to Go's bytes and reads back with
        the same `request_id`."""
        contract = self.golden_contract(self.REQUEST_ID)
        payload = payload_bytes(contract)
        self.assertEqual(payload.hex(), self.vectors["contract_with_request_id"]["Payload"])
        again = Contract.read_payload(object_reader(payload))
        self.assertEqual(again.request_id, self.REQUEST_ID)
        self.assertEqual(again, contract)

    def test_contract_without_request_id_encodes_nil_flag(self):
        """A nil `RequestID` is one `0x00` after `ExpiresAt`: Go's nil-vector
        payload, and nothing else is added to the earlier fields."""
        payload = payload_bytes(self.golden_contract(None))
        self.assertEqual(payload.hex(), self.vectors["contract_without_request_id"]["Payload"])
        self.assertEqual(payload[-1:], b"\x00")
        stamp = Time.parse("2027-12-08T00:00:00Z")
        self.assertEqual(payload[-9:-1], int(stamp).to_bytes(8, "big"))

    def test_the_nil_and_set_forms_differ_in_the_last_field_alone(self):
        """A nil `RequestID` is one `0x00`; a set one is `0x01` and the
        40-byte ObjectID. Everything before it is the same bytes."""
        with_id = bytes.fromhex(self.vectors["contract_with_request_id"]["Payload"])
        without = bytes.fromhex(self.vectors["contract_without_request_id"]["Payload"])
        self.assertEqual(without[-1:], b"\x00")
        self.assertEqual(with_id[: len(without) - 1], without[:-1])
        self.assertEqual(len(with_id), len(without) + 40)
        self.assertEqual(with_id[len(without) - 1], 0x01)

    def test_decode_refuses_contract_missing_the_trailing_flag(self):
        """A contract in the layout before `RequestID` -- Go's nil vector
        without its last byte -- runs out of input, as astral-go `91639546`'s
        `TestLegacyContractDoesNotDecode` does. No tolerant decode exists."""
        legacy = bytes.fromhex(self.vectors["contract_without_request_id"]["Payload"])[:-1]
        with self.assertRaises(ShortRead):
            Contract.read_payload(object_reader(legacy))

    def test_contract_decodes_astral_go_interim_golden_hex_after_ag_rid(self):
        """`Encoded` is `astral.EncodeBytes`: the type name, then the payload.
        Read by the type name alone, each golden is a contract with the
        `RequestID` Go set, and encodes back to the same bytes and ID."""
        for name, want in (
            ("contract_without_request_id", None),
            ("contract_with_request_id", self.REQUEST_ID),
        ):
            with self.subTest(vector=name):
                vector = self.vectors[name]
                raw = bytes.fromhex(vector["Encoded"])
                value = decode(raw)
                self.assertIsInstance(value, Contract)
                self.assertEqual(value.request_id, want)
                self.assertEqual(encode(value), raw)
                self.assertEqual(str(object_id(value)), vector["ID"])

    def test_the_golden_hex_is_astral_go_s_own(self):
        """The two contract goldens and their IDs are the strings astral-go
        `9fb021e` pins in `api/user/testdata/swarmstate_vectors.json`, so this
        suite and astral-go test one set of bytes."""
        try:
            source = reference.read(
                reference.ASTRAL_GO,
                "api/user/testdata/swarmstate_vectors.json",
                self.GOLDEN_GO_REV,
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for name in ("contract_without_request_id", "contract_with_request_id"):
            with self.subTest(vector=name):
                self.assertIn(f'"encoded": "{self.vectors[name]["Encoded"]}"', source)
                self.assertIn(f'"id": "{self.vectors[name]["ID"]}"', source)

    def test_signed_contract_matches_go_golden_hex(self):
        """The golden contract with `RequestID`, signed by both parties, built
        here from its parts: Go's `astral.EncodeBytes` hex, byte for byte."""
        vector = self.vectors["signed_contract_with_request_id"]
        sigs = vector["JSON"]
        signed = SignedContract(
            contract=self.golden_contract(self.REQUEST_ID),
            issuer_sig=a_signature("asn1", base64.b64decode(sigs["IssuerSig"]["Data"])),
            subject_sig=a_signature("asn1", base64.b64decode(sigs["SubjectSig"]["Data"])),
        )
        self.assertEqual(encode(signed).hex(), vector["Encoded"])
        self.assertTrue(self.decoded("signed_contract_with_request_id").fully_signed)

    def test_the_go_json_reads_back_to_the_go_payload_and_marshals_to_itself(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                value = jsoncodec.unmarshal(vector["Type"], vector["JSON"])
                self.assertEqual(payload_bytes(value).hex(), vector["Payload"])
                self.assertEqual(jsoncodec.marshal(self.decoded(name)), vector["JSON"])

    def test_astral_go_appends_request_id_after_expires_at(self):
        """The citation in `Contract`'s docstring, read at astral-go
        `91639546` rather than at the pin, which predates the field."""
        try:
            source = reference.read(reference.ASTRAL_GO, "api/auth/contract.go", self.GO_REV)
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        lines = source.splitlines()
        self.assertIn("RequestID *astral.ObjectID", lines[35 - 1])
        self.assertIn("ExpiresAt astral.Time", lines[18 - 1])
        self.assertEqual(lines[36 - 1], "}")


class ContractTextGoVectorTest(unittest.TestCase):
    """`Contract.signable_text` as astral-go `9fb021e` renders it.

    `vectors/contract_text.json` is pure data: a program linked against
    astral-go `9fb021e` and a generator test added to an export of it printed
    `SignableText` for the cases of `api/auth/contract_text_test.go` and for
    the permits that declare a word, with fixed identities in place of
    generated ones. Its `Source` names each value. astrald `63c94b69`
    requires astral-go `9fb021e`, so the node checks this line. A
    signature is over the bytes of the line, and one character of difference
    is a signature that never verifies, so every text is asserted whole.
    """

    GO_REV = "9fb021e"

    ACTIONS_AND_DEPTH = {
        "no permits": "none depth 0",
        "shortened": "auth.sudo,auth.see_objects depth 2",
        "largest depth": "auth.sudo,auth.see_objects depth 7",
        "distinct actions": "vfs.read depth 1",
        "unnamed actions are counted": "vfs.read,+2 depth 0",
        "refused word falls back to the type": "authtest.bad_word depth 0",
        "only unnamed": "+1 depth 255",
    }
    """The `want` of each case of `TestContractSignableText_ActionsAndDepth`
    but `word`, whose action type that Go test registers for itself."""

    ACTION_WORDS = {
        "mod.auth.sudo_action": "auth.sudo",
        "mod.user.admin_swarm_action": "user.admin_swarm",
        "mod.x9.y_9_action": "x9.y_9",
        "mod.authtest.bad_word_action": "authtest.bad_word",
        "mod.auth.action": "",
        "mod.auth._action": "",
        "mod..sudo_action": "",
        "mod.a.b.c_action": "",
        "mod.Auth.sudo_action": "",
        "auth.sudo_action": "",
        "mod.auth.sudo": "",
        "mod.auth.sudo,x_action": "",
        "mod.auth.sudo until_action": "",
        "": "",
    }
    """`TestActionWord`'s table but `mod.authtest.word_action`, whose word
    that Go test registers for itself. An empty word is no word."""

    PERMIT_WORDS = {
        "mod.user.member_action": "member",
        "mod.user.manage_swarm_action": "manage_swarm",
        "mod.user.manage_user_data_action": "manage_user_data",
        "mod.apphost.hosted_app_action": "hosted_app",
    }
    """The `PermitWord` of each action that declares one
    (`api/user/membership.go:23`, `api/user/management.go:34-35`,
    `api/apphost/hosted_app_action.go:36`)."""

    VALID_PERMIT_WORDS = {
        "privileged": True,
        "member": True,
        "": False,
        "Member": False,
        "privileged_member_plus": False,
        "tier 1": False,
    }
    """`TestValidPermitWord`'s table."""

    @classmethod
    def setUpClass(cls) -> None:
        path = pathlib.Path(__file__).parent / "vectors" / "contract_text.json"
        data = json.loads(path.read_text())
        cls.vectors = {v["Name"]: v for v in data["Vectors"]}
        cls.worst = data["WorstCase"]

    def go_source(self, path: str) -> str:
        try:
            return reference.read(reference.ASTRAL_GO, path, self.GO_REV)
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))

    @staticmethod
    def identity(text: str | None) -> Identity | None:
        return None if text is None else Identity.parse(text)

    @classmethod
    def contract_of(cls, vector: dict) -> Contract:
        return Contract(
            issuer=cls.identity(vector["Issuer"]),
            subject=cls.identity(vector["Subject"]),
            permits=[
                None if p is None else Permit(action=p["Action"], delegation=p["Delegation"])
                for p in vector["Permits"]
            ],
            expires_at=Time.parse(vector["ExpiresAt"]),
        )

    def actions_of(self, contract: Contract) -> str:
        """The `<actions> depth <d>` part of the text, as the Go test's
        `actionsOf` cuts it: the issuer and subject before it, the expiry
        after it."""
        text = contract.signable_text()
        head = f"{contract.issuer.text()} grants {contract.subject.text()} "
        tail = f" until {contract.expires_at.datetime:%Y-%m-%d %H:%M:%S}"
        self.assertTrue(text.startswith(head), text)
        self.assertTrue(text.endswith(tail), text)
        return text[len(head) : -len(tail)]

    def test_every_vector_renders_go_s_text_byte_for_byte(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                text = self.contract_of(vector).signable_text()
                self.assertEqual(text, vector["Text"])
                self.assertLessEqual(len(text.encode("ascii")), MAX_CONTRACT_TEXT_LEN)

    def test_actions_and_depth(self):
        """`TestContractSignableText_ActionsAndDepth`: the distinct actions in
        permit order, each as its word or `<module>.<name>`, the others counted,
        and the largest delegation."""
        for name, want in self.ACTIONS_AND_DEPTH.items():
            with self.subTest(case=name):
                vector = self.vectors[name]
                self.assertEqual(vector["GoTest"], "TestContractSignableText_ActionsAndDepth")
                self.assertEqual(self.actions_of(self.contract_of(vector)), want)

    def test_a_permit_with_a_word_shows_it(self):
        """A permit shows the word its action declares, which
        `TestNewMembership` and `TestNewManagementContract` check in
        `api/user/swarm_state_test.go` and `TestHostedAppContractSignableText`
        in `api/apphost/hosted_app_action_test.go`."""
        for action, word in self.PERMIT_WORDS.items():
            with self.subTest(action=action):
                vector = self.vectors[f"word {word}"]
                self.assertEqual(vector["Permits"], [{"Action": action, "Delegation": 0}])
                self.assertEqual(self.actions_of(self.contract_of(vector)), f"{word} depth 0")

    def test_the_tier_permits_name_no_word(self):
        """The removed tier actions declare no word any more: each shows as
        its shortened type, so a signer reads that it is no Membership."""
        for action, shown in (
            ("mod.user.trusted_action", "user.trusted"),
            ("mod.user.privileged_action", "user.privileged"),
        ):
            with self.subTest(action=action):
                self.assertEqual(auth_module._action_word(action), shown)

    def test_a_membership_names_member(self):
        """The golden membership of `vectors/request_id.json`, G to 2G with
        the one Membership permit, is the line a user key signs in a
        ceremony."""
        vector = self.vectors["golden membership"]
        contract = self.contract_of(vector)
        self.assertEqual(contract, RequestIdGoVectorTest.golden_contract(None))
        self.assertEqual(
            contract.signable_text(),
            f"{OTHER.text()} grants "
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5 "
            "member depth 0 until 2027-12-08 00:00:00",
        )

    def test_no_permits_and_absent_identities(self):
        """`Contract()`: 66 zeros for each absent identity and `none` for the
        empty permit list."""
        self.assertEqual(Contract().signable_text(), self.vectors["absent identities"]["Text"])

    def test_overflow_counts_the_actions_it_leaves_out(self):
        """`TestContractSignableText_Overflow`: the actions the line has no room
        for are counted, never dropped."""
        vector = self.vectors["overflow"]
        contract = self.contract_of(vector)
        self.assertEqual(len(contract.permits), 50)
        self.assertLessEqual(len(contract.signable_text()), MAX_CONTRACT_TEXT_LEN)
        items = self.actions_of(contract).removesuffix(" depth 0").split(",")
        self.assertRegex(items[-1], r"^\+\d+$")
        shown, left = len(items) - 1, int(items[-1][1:])
        self.assertGreater(shown, 0)
        self.assertEqual(shown + left, len(contract.permits))

    def worst_contract(self) -> Contract:
        worst = self.worst
        return Contract(
            issuer=Identity.parse(worst["Issuer"]),
            subject=Identity.parse(worst["Subject"]),
            permits=[
                Permit(action=p["Action"], delegation=p["Delegation"])
                for p in worst["Permits"]
            ],
            expires_at=Time(worst["ExpiresAt"]),
            request_id=ObjectID(
                size=worst["RequestIDSize"], hash=bytes.fromhex(worst["RequestIDHash"])
            ),
        )

    def worst_lines(self):
        """Each summary of `TestContractSignableText_WorstCase` rendered here,
        with the commitment prefix a text signer adds (`signableLine`)."""
        contract = self.worst_contract()
        prefix = "[" + base64.b64encode(contract.signable_hash()[:15]).decode() + "] "
        for summary in self.worst["Summaries"]:
            words = [summary["Word"]] * summary["Count"]
            text = auth_module._contract_text(
                contract, words, summary["Hidden"], summary["Depth"]
            )
            yield summary, text, prefix + text

    def test_worst_case_fits_a_text_signer(self):
        """`TestContractSignableText_WorstCase`: at most 240 bytes of printable
        ASCII with the commitment prefix, whatever the summary."""
        self.assertEqual(self.worst_contract().signable_hash().hex(), self.worst["SignableHash"])
        for summary, _, line in self.worst_lines():
            with self.subTest(words=summary["Count"], hidden=summary["Hidden"]):
                raw = line.encode("ascii")
                self.assertLessEqual(len(raw), 240)
                self.assertTrue(all(0x20 <= b <= 0x7E for b in raw), line)

    def test_worst_case_renders_go_s_line_byte_for_byte(self):
        """Every summary. Go sums the shown and hidden counts in a uint64, and
        its worst case hides `MaxUint32` actions, the most a contract holds,
        so no count wraps (astral-go `19bb24b`)."""
        for summary, text, line in self.worst_lines():
            with self.subTest(words=summary["Count"], hidden=summary["Hidden"]):
                self.assertLess(summary["Count"] + summary["Hidden"], 2**64)
                self.assertEqual(text, summary["Text"])
                self.assertEqual(line, summary["Line"])

    def test_the_count_is_every_action_left_out_past_a_uint64(self):
        """No contract reaches Go's uint64 wrap: a slice carries a `uint32`
        count, so a contract has fewer than 2**32 permits. A Python int does
        not wrap, so a count past it is still every action the line leaves
        out."""
        word, hidden = "z" * auth_module._MAX_PERMIT_WORD_LEN, 2**64 - 1
        text = auth_module._contract_text(self.worst_contract(), [word] * 100, hidden, 255)
        self.assertLessEqual(len(text), MAX_CONTRACT_TEXT_LEN)
        actions = text.split(" grants ", 1)[1].split(" ")[1]
        items = actions.split(",")
        shown, left = len(items) - 1, int(items[-1].removeprefix("+"))
        self.assertEqual(items[:shown], [word] * shown)
        self.assertEqual(shown + left, 100 + hidden)

    def test_action_word(self):
        """`TestActionWord`, and the permit words in place of its test type."""
        for action, want in {**self.ACTION_WORDS, **self.PERMIT_WORDS}.items():
            with self.subTest(action=action):
                self.assertEqual(auth_module._action_word(action), want or None)

    def test_valid_permit_word(self):
        """`TestValidPermitWord`, and every permit word."""
        cases = {**self.VALID_PERMIT_WORDS, **{w: True for w in self.PERMIT_WORDS.values()}}
        for word, want in cases.items():
            with self.subTest(word=word):
                self.assertEqual(auth_module._valid_permit_word(word), want)

    def test_request_id_changes_the_commitment_and_not_the_text(self):
        """`TestContractSignableText_BindsRequestID`: the text leaves
        `request_id` out, and the hash the signer prefixes binds it."""
        contract = self.contract_of(self.vectors["shortened"])
        text, digest = contract.signable_text(), contract.signable_hash()
        contract.request_id = RequestIdGoVectorTest.REQUEST_ID
        self.assertEqual(contract.signable_text(), text)
        self.assertNotEqual(contract.signable_hash(), digest)

    def test_the_tables_are_astral_go_s_own(self):
        """`ACTIONS_AND_DEPTH`, `ACTION_WORDS` and `VALID_PERMIT_WORDS` are
        strings of `api/auth/contract_text_test.go` at `9fb021e`."""
        source = self.go_source("api/auth/contract_text_test.go")
        for name, want in self.ACTIONS_AND_DEPTH.items():
            with self.subTest(case=name):
                # One case: from its key to the next case's key or the map's end.
                start = source.index(f'\n\t\t"{name}":')
                ends = [source.find(mark, start + 1) for mark in ('\n\t\t"', "\n\t}")]
                end = min(i for i in ends if i != -1)
                self.assertIn(f'"{want}"}},', source[start:end])
        for action, want in self.ACTION_WORDS.items():
            with self.subTest(action=action):
                self.assertRegex(source, rf'\n\t\t"{re.escape(action)}":\s+"{re.escape(want)}",\n')
        for word, want in self.VALID_PERMIT_WORDS.items():
            with self.subTest(word=word):
                self.assertRegex(source, rf'\n\t\t"{re.escape(word)}":\s+{str(want).lower()},\n')

    def test_the_cited_lines_land(self):
        """The citations of `Contract.signable_text` and of the permit words,
        read at `9fb021e`."""
        for path, number, fragment in (
            ("api/auth/contract.go", 100, "// MaxContractTextLen is the longest SignableText"),
            ("api/auth/contract.go", 103, "const MaxContractTextLen = 240 - 23"),
            ("api/auth/contract.go", 108, "<issuer> grants <subject> <actions> depth <d> until"),
            ("api/auth/contract.go", 125, "func (c *Contract) SignableText() string"),
            ("api/auth/contract.go", 138, "// MaxPermitWordLen is the longest PermitWord"),
            ("api/auth/contract.go", 140, "why 17: the signable text's worst case"),
            ("api/auth/contract.go", 141, "manage_user_data (16) is the longest declared word"),
            ("api/auth/contract.go", 143, "const MaxPermitWordLen = 17"),
            ("api/auth/contract.go", 154, "func actionWord(action string) (string, bool)"),
            ("api/auth/contract.go", 237, "func actionList(s permitSummary, budget int) string"),
            ("api/auth/contract.go", 275, "}"),
            ("api/user/membership.go", 21, 'ObjectType() string { return "mod.user.member_action" }'),
            ("api/user/membership.go", 23, 'PermitWord() string { return "member" }'),
            ("api/user/management.go", 31, 'return "mod.user.manage_swarm_action"'),
            ("api/user/management.go", 32, 'return "mod.user.manage_user_data_action"'),
            ("api/user/management.go", 34, 'PermitWord() string    { return "manage_swarm" }'),
            ("api/user/management.go", 35, 'PermitWord() string { return "manage_user_data" }'),
            ("api/apphost/hosted_app_action.go", 33, 'return "mod.apphost.hosted_app_action"'),
            ("api/apphost/hosted_app_action.go", 36, 'PermitWord() string { return "hosted_app" }'),
        ):
            with self.subTest(citation=f"{path}:{number}"):
                line = self.go_source(path).splitlines()[number - 1]
                self.assertIn(fragment, line)


class DivergenceTest(unittest.TestCase):
    """Two places where this SDK and the node do not agree, both recorded.

    Neither is in a path any shipped op takes today -- no channel format but
    binary is implemented -- and neither is fixable inside this module. They are
    pinned so that a change to either is deliberate.
    """

    def test_an_empty_permit_list_marshals_to_null_where_the_node_sends_an_array(self):
        """`astral-go/astral/slice_value.go:119` allocates a non-nil array so an
        empty slice marshals to `[]`, and the node's zero contract carries
        `"Permits":[]`. The SDK's JSON codec maps an empty container to `null`,
        which astral-go reads back as a nil slice, so the divergence is in the
        emission and not in the round trip."""
        self.assertIn('"Permits":[]', NODE_ZERO_JSON["mod.auth.contract"])
        self.assertIn('"Permits":[]', GO_CONTRACT_ZERO_JSON)
        self.assertIsNone(jsoncodec.marshal(Contract())["Permits"])
        self.assertEqual(
            jsoncodec.unmarshal("mod.auth.contract", {"Permits": []}).permits, []
        )

    def test_the_node_s_zero_contract_json_is_out_of_int64_nanosecond_range(self):
        """`"ExpiresAt":"0001-01-01T00:00:00Z"` is Go's zero `time.Time`, which
        is -6.2e19 nanoseconds and does not fit the int64 the binary wire
        carries. The SDK refuses it rather than truncating. The same value in
        binary arrives as `a1b203eb3d1a0000` and decodes, because that is the
        wrapped int64 Go actually wrote."""
        with self.assertRaises(RangeError):
            jsoncodec.unmarshal("mod.auth.contract", json.loads(GO_CONTRACT_ZERO_JSON))
        Contract.read_payload(object_reader(bytes.fromhex(GO_CONTRACT_ZERO_BINARY)))


# --- Tier B: the four ops, against the mock ------------------------------


class AuthCase(unittest.IsolatedAsyncioTestCase):
    """An `Auth` over a mock apphost, closed by the teardown whatever a test does."""

    async def asyncSetUp(self) -> None:
        self.clients: list[astral.Client] = []
        self.sockets_before = socket_fds()

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.aclose()
        await flush_cancels(5.0)

    def connector(self, mock: MockApphost):  # type: ignore[no-untyped-def]
        async def open_session() -> Session:
            return await Session.over(
                await mock.open(), endpoint="mem:mock", connector=open_session
            )

        return open_session

    async def auth(self, mock: MockApphost, **kw: object) -> Auth:
        client = await connect(connector=self.connector(mock), **kw)  # type: ignore[arg-type]
        self.clients.append(client)
        return Auth(client)

    def sent(self, mock: MockApphost) -> str:
        self.assertEqual(len(mock.queries), 1, f"queries: {mock.queries}")
        return mock.queries[0].query


class SignContractOpTest(AuthCase):
    """`auth.sign_contract`: WA, the contract on the body, an `eos` after it."""

    def signed_frame(self) -> tuple[str, bytes]:
        return ("mod.auth.signed_contract", payload_bytes(a_signed_contract()))

    async def node(self, answer: tuple[str, bytes] | None, **kw: object) -> tuple[
        Auth, SigningNode, MockApphost
    ]:
        """A client, the route that serves it, and the mock, all torn down by
        the case's teardown."""
        route = SigningNode(answer, **kw)  # type: ignore[arg-type]
        mock = MockApphost(routes={OP_SIGN_CONTRACT: route})
        await self.enterAsyncContext(mock)
        return await self.auth(mock), route, mock

    @bounded()
    async def test_the_contract_travels_on_the_body_and_not_in_the_query_string(self):
        api, route, mock = await self.node(self.signed_frame())
        answer = await api.sign_contract(a_contract())
        self.assertEqual(self.sent(mock), OP_SIGN_CONTRACT)
        self.assertIsInstance(answer, SignedContract)
        self.assertEqual(answer.contract, a_contract())
        self.assertEqual(route.types, ["mod.auth.contract", "eos"])
        self.assertEqual(route.received[0][1], payload_bytes(a_contract()))

    @bounded()
    async def test_the_terminator_is_sent_because_this_op_breaks_on_it(self):
        """`auth.sign_contract`'s reader is `channel.Batch`, which breaks on the
        terminator and mirrors it. A body-input op whose reader omits an `eos`
        branch answers the same frame with an `error_message`, which is why the
        terminator is a per-op contract rather than a protocol rule.
        `ReaderSourceTest` pins the reader against astrald's own source."""
        api, route, _ = await self.node(self.signed_frame())
        await api.sign_contract(a_contract())
        self.assertEqual(route.types[-1], "eos")

    @bounded()
    async def test_the_answer_is_typed(self):
        api, _, _ = await self.node(self.signed_frame())
        answer = await api.sign_contract(a_contract())
        self.assertTrue(answer.fully_signed)
        self.assertEqual(answer.issuer_sig.ASTRAL_TYPE, "mod.crypto.signature")

    @bounded()
    async def test_an_answer_of_another_type_is_a_protocol_error(self):
        api, _, _ = await self.node(ACK_FRAME)
        with self.assertRaises(ProtocolError) as caught:
            await api.sign_contract(a_contract())
        self.assertIn("mod.auth.signed_contract", str(caught.exception))

    @bounded()
    async def test_a_stream_that_answers_nothing_is_reported(self):
        """The op read the contract, accepted it and closed. `expect=1` reads
        one answer and stops, so the report is the SDK's rather than a deadline
        the caller waited out."""
        api, _, _ = await self.node(None)
        with self.assertRaises(ProtocolError) as caught:
            await api.sign_contract(a_contract())
        self.assertIn("without answering", str(caught.exception))

    @bounded()
    async def test_an_error_message_surfaces_as_a_remote_error(self):
        api, _, _ = await self.node(frame_error("sign as issuer: key not found"))
        with self.assertRaises(RemoteError) as caught:
            await api.sign_contract(a_contract())
        self.assertIn("sign as issuer", str(caught.exception))

    @bounded()
    async def test_a_signed_contract_is_refused_before_it_is_sent(self):
        """The op reads the unsigned body and wraps it in a **new**
        `SignedContract`, discarding any signatures, so sending a signed one is
        a round trip that cannot mean what the caller meant."""
        api, _, mock = await self.node(None)
        with self.assertRaises(BadArgumentType) as caught:
            await api.sign_contract(a_signed_contract())  # type: ignore[arg-type]
        self.assertEqual(mock.queries, [])
        self.assertIn("unsigned body", str(caught.exception))


class AuthorizerOpTest(AuthCase):
    """`auth.set_authorizer`, `auth.remove_authorizer` and
    `auth.list_authorizers`: two RR writes and one ST read."""

    @bounded()
    async def test_set_sends_every_argument_under_its_own_name(self):
        mock = MockApphost(routes={OP_SET_AUTHORIZER: Accept(objects=[ACK_FRAME])})
        async with mock:
            api = await self.auth(mock)
            self.assertIsNone(
                await api.set_authorizer(
                    "mod.auth.see_objects_action",
                    "https://authority.example/decide",
                    actor=OTHER,
                    timeout="30s",
                    token="t0ken",
                )
            )
        self.assertEqual(
            parse(self.sent(mock)),
            (
                OP_SET_AUTHORIZER,
                {
                    "action": "mod.auth.see_objects_action",
                    "endpoint": "https://authority.example/decide",
                    "actor": OTHER.text(),
                    "timeout": "30s",
                    "token": "t0ken",
                },
            ),
        )

    @bounded()
    async def test_set_with_no_actor_is_action_wide(self):
        mock = MockApphost(routes={OP_SET_AUTHORIZER: Accept(objects=[ACK_FRAME])})
        async with mock:
            api = await self.auth(mock)
            await api.set_authorizer("mod.auth.see_objects_action", "astral://localnode:x")
        self.assertEqual(
            parse(self.sent(mock))[1],
            {
                "action": "mod.auth.see_objects_action",
                "endpoint": "astral://localnode:x",
            },
        )

    @bounded()
    async def test_an_empty_required_argument_never_reaches_the_node(self):
        mock = MockApphost(routes={OP_SET_AUTHORIZER: Accept(objects=[ACK_FRAME])})
        async with mock:
            api = await self.auth(mock)
            with self.assertRaises(BadArgument):
                await api.set_authorizer("", "astral://localnode:x")
            with self.assertRaises(BadArgument):
                await api.set_authorizer("mod.auth.see_objects_action", "")
            with self.assertRaises(BadArgument):
                await api.remove_authorizer("mod.auth.see_objects_action", actor="")
        self.assertEqual(mock.queries, [])

    @bounded()
    async def test_remove_sends_the_action_and_the_actor(self):
        mock = MockApphost(
            routes={OP_REMOVE_AUTHORIZER: Accept(objects=[ACK_FRAME])}
        )
        async with mock:
            api = await self.auth(mock)
            await api.remove_authorizer("mod.auth.see_objects_action", actor="somebody")
        self.assertEqual(
            parse(self.sent(mock)),
            (
                OP_REMOVE_AUTHORIZER,
                {"action": "mod.auth.see_objects_action", "actor": "somebody"},
            ),
        )

    @bounded()
    async def test_a_refused_assignment_surfaces_as_a_remote_error(self):
        mock = MockApphost(
            routes={
                OP_SET_AUTHORIZER: Accept(
                    objects=[frame_error("the authority cannot be the actor")]
                )
            }
        )
        async with mock:
            api = await self.auth(mock)
            with self.assertRaises(RemoteError):
                await api.set_authorizer(
                    "mod.auth.see_objects_action", "astral://x:y", actor="x"
                )

    @bounded()
    async def test_list_reads_assignments_to_the_eos(self):
        listed = AuthorizerAssignment(
            action="mod.auth.see_objects_action",
            actor=OTHER,
            endpoint="https://authority.example/decide",
            token_env="AUTHORITY_TOKEN",
        )
        mock = MockApphost(
            routes={
                OP_LIST_AUTHORIZERS: Accept(
                    objects=[(listed.ASTRAL_TYPE, payload_bytes(listed))], eos=True
                )
            }
        )
        async with mock:
            api = await self.auth(mock)
            self.assertEqual(await api.list_authorizers(), [listed])
        self.assertEqual(self.sent(mock), OP_LIST_AUTHORIZERS)


class AuthPlumbingTest(AuthCase):
    """What every op shares: the keyword set, routing, and closing the stream."""

    @bounded()
    async def test_query_keywords_reach_the_client(self):
        mock = MockApphost(
            routes={OP_REMOVE_AUTHORIZER: Accept(objects=[ACK_FRAME])}
        )
        async with mock:
            api = await self.auth(mock)
            await api.remove_authorizer(
                "mod.auth.see_objects_action", caller=FURRY_BOLT, target=OTHER
            )
        query = mock.queries[0]
        self.assertEqual(query.caller, FURRY_BOLT)
        self.assertEqual(query.target, OTHER)

    @bounded()
    async def test_an_unrouted_op_is_route_not_found(self):
        async with MockApphost() as mock:
            api = await self.auth(mock)
            with self.assertRaises(RouteNotFound):
                await api.remove_authorizer("mod.auth.see_objects_action")

    @bounded()
    async def test_a_rejected_query_surfaces_as_query_rejected(self):
        """The routing layer refuses a query before the op runs, and the shape
        it produces is pinned here so the distinction from an `error_message`
        is kept: a rejection carries a code and no message."""
        mock = MockApphost(routes={OP_REMOVE_AUTHORIZER: Reject(1)})
        async with mock:
            api = await self.auth(mock)
            with self.assertRaises(QueryRejected):
                await api.remove_authorizer("mod.auth.see_objects_action")

    @bounded()
    async def test_every_op_closes_its_stream(self):
        """A stream left open burns one of the node's 32 workers until the node
        restarts, so every op is run and the client is then asserted idle."""
        mock = MockApphost(
            routes={
                OP_LIST_AUTHORIZERS: Accept(eos=True),
                OP_REMOVE_AUTHORIZER: Accept(objects=[ACK_FRAME]),
                OP_SET_AUTHORIZER: Accept(objects=[ACK_FRAME]),
                OP_SIGN_CONTRACT: SigningNode(
                    ("mod.auth.signed_contract", payload_bytes(a_signed_contract()))
                ),
            }
        )
        async with mock:
            api = await self.auth(mock)
            await api.list_authorizers()
            await api.remove_authorizer("mod.auth.see_objects_action")
            await api.set_authorizer("mod.auth.see_objects_action", "astral://localnode:x")
            await api.sign_contract(a_contract())
            self.assertEqual(api.client.live_streams, 0)


# --- Tier C: the live node ----------------------------------------------


class LiveAuthTest(live_support.LiveCase):
    """The read-only half against a real node.

    Nothing here signs or stores. `auth.sign_contract` is opened and closed
    with nothing on the body, so the node has nothing to sign. That is the op's
    refusal shape, verified rather than assumed.
    """

    @bounded(30.0)
    async def test_the_module_s_op_surface_is_exactly_these_four(self):
        """`shell.spec` is the node's own op registry, so this is the inventory
        rather than a copy of it."""
        async with await self.client() as client:
            body = await client.call_raw("shell.spec?out=json", timeout=20.0)
        names = {
            json.loads(line)["Object"]["Name"]
            for line in body.decode().splitlines()
            if line and json.loads(line)["Type"] == "routing.op_spec"
        }
        self.assertEqual(
            {name for name in names if name.startswith("auth.")},
            {
                OP_LIST_AUTHORIZERS,
                OP_REMOVE_AUTHORIZER,
                OP_SET_AUTHORIZER,
                OP_SIGN_CONTRACT,
            },
        )
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_listed_authorizers_carry_no_token_value(self):
        """`auth.list_authorizers` is the one read: every assignment decodes,
        and none carries its token value
        (`mod/auth/src/op_list_authorizers.go`, `listedAssignments`)."""
        async with await self.client() as client:
            listed = await Auth(client).list_authorizers(timeout=20.0)
        for assignment in listed:
            with self.subTest(action=assignment.action):
                self.assertIsInstance(assignment, AuthorizerAssignment)
                self.assertEqual(assignment.token_value, "")
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_the_three_zero_values_decode_and_re_encode(self):
        """`objects.new` is read-only and answers a zero-valued instance, so
        this is the whole schema exercised against the node with no state
        touched."""
        async with await self.client() as client:
            for cls in (Contract, Permit, SignedContract):
                with self.subTest(type=cls.ASTRAL_TYPE):
                    value = await client.call_one(
                        f"objects.new?type={cls.ASTRAL_TYPE}", timeout=20.0
                    )
                    self.assertIsInstance(value, cls)
                    self.assertEqual(
                        payload_bytes(value).hex(),
                        zero_binary(cls.ASTRAL_TYPE),
                    )
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_every_declaration_matches_the_node_s_live_blueprint(self):
        async with await self.client() as client:
            for cls in (Contract, Permit, SignedContract):
                with self.subTest(type=cls.ASTRAL_TYPE):
                    theirs = await client.call_one(
                        f"objects.get_blueprint?type={cls.ASTRAL_TYPE}", timeout=20.0
                    )
                    self.assertEqual(theirs, blueprint.of(cls))

    @bounded(30.0)
    async def test_mod_auth_action_is_a_type_on_the_node(self):
        """The base struct is registered. astral-go `5b1d282` gave `auth.Action`
        an `ObjectType` and an `astral.MustAdd`; at `6ea26c7` it had neither and
        `objects.new` answered `nil` for the name. Nine bytes: a nonce and one
        nil pointer."""
        async with await self.client() as client:
            async with client.stream(
                "objects.new?type=mod.auth.action", allow_unparsed=True, timeout=20.0
            ) as stream:
                objects = [obj async for obj in stream.raw_objects()]
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0].ASTRAL_TYPE, "mod.auth.action")
        self.assertEqual(
            objects[0].payload.hex(), NODE_ACTION_BINARY["mod.auth.action"]
        )

    @bounded(30.0)
    async def test_mod_auth_sudo_action_is_a_type_on_the_node(self):
        """astral-go's `api/auth` declares and registers it from `5923624`,
        and the pins carry that commit, so the node answers with astral-go's
        type. Ten bytes: a nonce and two nil flags, the embedded `auth.Action`
        flattened."""
        async with await self.client() as client:
            async with client.stream(
                "objects.new?type=mod.auth.sudo_action", allow_unparsed=True, timeout=20.0
            ) as stream:
                objects = [obj async for obj in stream.raw_objects()]
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0].ASTRAL_TYPE, "mod.auth.sudo_action")
        self.assertEqual(
            objects[0].payload.hex(), NODE_ACTION_BINARY["mod.auth.sudo_action"]
        )

    @bounded(30.0)
    async def test_every_action_type_has_a_blueprint_on_the_node(self):
        """Each action type is describable, and its embedded `auth.Action` is a
        reference rather than a flattened anonymous struct.

        This reverses what the tree asserted before. astral-go `6ea26c7` gave
        `auth.Action` neither an `ObjectType` nor a registration, the derivation
        stopped at the embedded value, and every action type was refused with
        `type auth.Action does not implement Object and is not a supported
        container`. `5b1d282` added both, and `specFromType` probes
        `tryObjectType` ahead of its container dispatch, so the embedded field
        now yields a `RefSpec` naming `mod.auth.action`. astrald `6974d9e7`
        requires `1ec701ca`, the SDK's own astral-go pin, which is past
        `5b1d282`.
        """
        async with await self.client() as client:
            for name in (
                "mod.auth.sudo_action",
                "mod.objects.create_object_action",
                "mod.user.admin_swarm_action",
            ):
                with self.subTest(type=name):
                    theirs = await client.call_one(
                        f"objects.get_blueprint?type={name}", timeout=20.0
                    )
                    self.assertEqual(theirs.type, name)
                    embedded = theirs.fields[0]
                    self.assertEqual(embedded.name, "Action")
                    self.assertEqual(embedded.spec, NODE_ACTION_EMBEDDED_SPEC)

    @bounded(30.0)
    async def test_sign_contract_accepts_and_says_nothing_until_it_is_given_one(self):
        """The WA shape, verified without signing anything: the op accepts and
        then blocks on its own reader, so a caller that waits for an answer it
        never asked for waits for the deadline. Closing with no contract on the
        body ends the op -- `Switch` returns on EOF and the deferred close runs
        -- and nothing has been signed."""
        async with await self.client() as client:
            async with client.stream(OP_SIGN_CONTRACT, timeout=20.0) as stream:
                with self.assertRaises(QueryTimeout):
                    await stream.first(timeout=2.0)
        await self.assert_no_open_sockets()


# --- the docstring, held to what the tree actually carries ---------------


class DocstringTest(unittest.TestCase):
    """Claims in the module docstring that the tree can check."""

    def test_the_docstring_matches_whether_client_carries_an_auth_property(self):
        """`client.auth` is the surface design section 5.1 specifies. It is not
        declared in `client.py`, and the docstring says so; when the property
        lands, this test fails and that sentence changes with it."""
        declared = isinstance(
            getattr(Client, "auth", None), functools.cached_property
        )
        doc = auth_module.__doc__ or ""
        claimed = "is not declared in `client.py`" not in doc
        self.assertEqual(
            declared,
            claimed,
            "the module docstring and `Client` disagree about `client.auth`",
        )

    def test_the_op_table_names_the_four_ops_and_no_others(self):
        doc = auth_module.__doc__ or ""
        found = set(re.findall(r"`(auth\.[a-z_]+)`", doc))
        self.assertEqual(
            found,
            {
                OP_LIST_AUTHORIZERS,
                OP_REMOVE_AUTHORIZER,
                OP_SET_AUTHORIZER,
                OP_SIGN_CONTRACT,
            },
        )


class ReaderSourceTest(unittest.TestCase):
    """`auth.sign_contract` reads with `channel.Batch`, read out of astrald and
    astral-go.

    The module carried `ch.Switch(handler, channel.BreakOnEOS)` for
    `auth.sign_contract` while the op had been `channel.Batch` at every revision
    this SDK has pinned, and nothing here read the source, so the claim drifted
    silently and took its `expect=1` rationale with it.
    """

    def source(self, repo: str, path: str) -> str:
        try:
            return reference.read(repo, path)
        except reference.Unavailable as exc:  # pragma: no cover -- may be absent
            self.skipTest(str(exc))

    def test_sign_contract_reads_with_batch_and_not_a_bare_switch(self):
        src = self.source(reference.ASTRALD, "mod/auth/src/op_sign_contract.go")
        self.assertIn("return channel.Batch(ch, func(c *auth.Contract)", src)
        self.assertNotIn("ch.Switch", src)
        self.assertNotIn("BreakOnEOS", src)

    def test_the_active_contract_query_and_the_withdrawal_land(self):
        """The module docstring's validity-window paragraph, read at the pin."""
        lines = self.source(reference.ASTRALD, "mod/auth/src/db.go").splitlines()
        for number, fragment in (
            (16, "func (db *DB) findActiveContracts("),
            (19, 'Where("starts_at <= ?", now)'),
            (20, 'Where("expires_at > ?", now)'),
            (21, 'Where("withdrawn_at IS NULL")'),
            (67, "withdrawContracts marks every unexpired, unwithdrawn contract"),
            (82, 'Update("withdrawn_at", now)'),
            (84, "}"),
        ):
            with self.subTest(line=number):
                self.assertIn(fragment, lines[number - 1])
        withdraw = self.source(reference.ASTRALD, "mod/apphost/src/op_withdraw_relay.go")
        self.assertIn("mod.Auth.WithdrawContracts(identity, &nodes.RelayForAction{})", withdraw)
        # astrald `63c94b69` renames the op, and it withdraws hosted_app contracts.
        try:
            renamed = reference.read(
                reference.ASTRALD, "mod/apphost/src/op_withdraw_hosted_app.go", "63c94b69"
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        self.assertIn(
            "mod.Auth.WithdrawContractsTo(identity, &apphost.HostedAppAction{})", renamed
        )

    def test_batch_mirrors_an_explicit_terminator_and_not_an_eof(self):
        """The half the module's `eos` claim rests on: a stream the caller ends
        with `eos` is answered with a final `eos`, and one ended by EOF is not.
        """
        src = self.source(reference.ASTRAL_GO, "astral/channel/batch.go")
        self.assertIn("if !sawEOS {\n\t\treturn nil\n\t}", src)
        self.assertIn("return ch.Send(&astral.EOS{})", src)
        self.assertIn("MarkEOS(&sawEOS)", src)


class CitationTest(unittest.TestCase):
    """Every `path:line` in this module lands on the claim it is cited for."""

    GO = reference.ASTRAL_GO

    CITATIONS = {
        "astral/channel/switch.go:110": "NewErrUnexpectedObject",
        "astral/struct_value.go:163": "s.Type().Field(i).Name",
        "astral/time.go:16": "func (t Time) WriteTo",
        "astral/identity.go:90": "func (id *Identity) String()",
        "astral/slice_value.go:119": "make([]json.RawMessage",
    }

    def test_every_cited_line_lands_on_its_claim(self):
        """Read at the pinned revision: a citation is a claim about a revision,
        and reading whatever the sibling checkout holds makes somebody else's
        `git pull` a failure of this suite."""
        for citation, expected in self.CITATIONS.items():
            path, _, number = citation.rpartition(":")
            with self.subTest(citation=citation):
                try:
                    line = reference.cited_line(self.GO, path, int(number))
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(expected, line)

    def test_only_the_lines_this_test_checks_are_cited(self):
        """A citation added without a line here would go unchecked, which is
        worse than an absent one: it makes a reader distrust the exact ones.
        Both the module and this file are scanned, because a vector's provenance
        is cited where the vector lives."""
        prose = pathlib.Path(auth_module.__file__).read_text(encoding="utf-8")
        prose += pathlib.Path(__file__).read_text(encoding="utf-8")
        cited = set(re.findall(r"astral-go/(astral/[\w/]+\.go:\d+)", prose))
        self.assertEqual(cited, set(self.CITATIONS))
