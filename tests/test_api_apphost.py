"""The `apphost` module client, its data types, and the eager-import rule.

Three tiers in one file, because they assert three different things about the
same ten ops:

- **Tier A** pins the wire: `apphost.access_token` byte for byte, the missing
  `mod.` prefix that would make every token frame undecodable, and the registry
  contents -- including the one type that must *not* be there.
  `mod.apphost.register_request` is pinned against **astral-go's own output**:
  its six vectors in `REGISTER_GO_VECTORS` and its blueprint were produced by a
  Go program linked against astral-go `8bfa2352` (branch
  `grzegorz/dev/ss-ag-appreg-drop`, bound for astrald-interim), which drops
  `GrantPermits` and `ContractPermits`, printing `hex.EncodeToString` of what
  `WriteTo` wrote, `json.Marshal` of the value, the line `channel.TextSender`
  wrote, and `astral.ResolveObjectID`. The same program linked against
  `1ec701ca` reproduces the five-field vectors these replace byte for byte.
  The manager types left with the manager appointment:
  `tests/test_api_sys.py` pins `mod.sys.*` and `sys.register_manager`.
- **Tier B** pins the query strings and the shapes against `MockApphost`. A
  module client is argument marshalling plus one call, so the marshalling is
  what can be wrong: a capitalised key is silently dropped by the node, an
  omitted parameter and an empty one are different things, and an op's mode is a
  declaration that a test has to make as well.
- **Tier C** asks the node, as the node through `ASTRAL_TEST_NODE_TOKEN`, and
  only through the three read-only ops. `apphost.register` mutates the node
  and is exercised against the mock alone (design section 7.3). Skipped with a reason when
  `ASTRAL_TEST_ENDPOINT` is unset.

The assertion that is not about apphost at all: **importing `astral.api` imports
every module in the package.** Wire-type registration is a side effect of import,
so a module that this package's `__init__` forgets is a type that decodes in one
program and raises `BlueprintNotFound` in another. The test walks the directory
rather than a list, so it fails for a module that has not been added yet.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import pathlib
import re
import sys
import unittest

import astral
from astral import querystring
from astral.api import apphost as apphost_module
from astral.api.apphost import (
    OP_BIND,
    OP_CANCEL,
    OP_CREATE_TOKEN,
    OP_HOLD_OBJECT,
    OP_LIST_HELD_OBJECTS,
    OP_LIST_TOKENS,
    OP_REGISTER,
    OP_REGISTER_HANDLER,
    OP_UNHOLD_OBJECT,
    OP_WHOAMI,
    AccessToken,
    APPHOST_TYPES,
    Apphost,
    HostedAppAction,
    RegisterRequest,
    _duration,
    _object_id,
    apphost_types,
)
from astral.api import auth as auth_module
from astral.api.auth import Permit
from astral.api.services import DiscoveryRule, DiscoveryScope, ServiceDiscoveryAction
from astral.blueprint import of as blueprint_of
from astral.blueprint import spec_of
from astral.client import Client, connect
from astral.codec import decode, encode, jsoncodec
from astral.codec.binary import object_reader, payload_bytes
from astral.codec.text import decode as text_decode
from astral.codec.text import encode as text_encode
from astral.errors import (
    BadArgument,
    BadArgumentType,
    ParseError,
    ProtocolError,
    QueryTimeout,
    RemoteError,
)
from astral.object import Ack, Bundle
from astral.objectid import object_id
from astral.registry import default_blueprints
from astral.session import Session, flush_cancels
from astral.spec import Primitive, Ptr
from astral.transport import Transport
from astral.types import Duration, Identity, Nonce, ObjectID, Time, Zone
from astral.wire import Reader, Writer

import api_walk
import live_support
import reference
from mock_apphost import (
    ACK,
    Accept,
    FURRY_BOLT,
    MockApphost,
    bounded,
    frame,
    socket_fds,
    until,
)

# The identity every fixture below uses. The live node's own, so a captured
# frame and a constructed one are comparable.
ID_HEX = "03b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"
TOKEN = "R6mLmR21IajGVMhcXvbPtjfNiXKuJpsO"
# 2027-07-26T19:42:23.112712094Z, as read off the live node.
EXPIRES = Time(1816630943112712094)
# The secp256k1 base point: a valid identity by construction, and one no node has
# ever issued a token to. The node refuses an identity parameter that is not a
# point on the curve, so an arbitrary 33 bytes will not serve.
GENERATOR = Identity.parse(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)

ACK_FRAME = (ACK, b"")
IDENTITY_FRAME = ("identity", FURRY_BOLT.key)


def access_token_payload(
    identity: Identity | None = FURRY_BOLT, token: str = TOKEN, expires: int = EXPIRES
) -> bytes:
    """`apphost.access_token`, framed by hand rather than by the codec.

    The point of the duplication: a wrong layout in the SDK cannot agree with a
    wrong layout here.
    """
    w = Writer()
    if identity is None:
        w.uint8(0)
    else:
        w.uint8(1)
        w.raw(identity.key)
    w.string8(token)
    w.uint64(expires)
    return w.getvalue()


TOKEN_FRAME = ("apphost.access_token", access_token_payload())

# The permits `tests/test_api_sys.py` asks for in its manager request.
CONTRACT_PERMIT = Permit(action="mod.auth.see_objects_action", delegation=1)
DISCOVERY_PERMIT = Permit(
    action=ServiceDiscoveryAction.ASTRAL_TYPE,
    constraints=Bundle([DiscoveryScope(rules=[DiscoveryRule(services=["inference"])])]),
)

# The astral-go revision the register request is read at, ahead of the pins.
REGISTER_GO_REV = "8bfa2352"

# The revisions the hosted_app contract is read at, ahead of the pins: astral-go
# pull request #236 and astrald pull request #815, which requires it; neither
# is merged yet.
HOSTED_APP_GO_REV = "9fb021e"
HOSTED_APP_ASTRALD_REV = "63c94b69"

# `HostedAppAction` as astral-go `9fb021e` writes it: `WriteTo` and
# `json.Marshal` of the zero action and of one whose actor is the key of seed 2
# (32 bytes of 0x02), whose host is the key of seed 1 and whose nonce is
# 0x0102030405060708, from a program linked against that revision.
HOSTED_APP_GO_VECTORS = (
    (
        HostedAppAction(),
        "00000000000000000000",
        {"Nonce": "0", "ActorID": None, "Host": None},
    ),
    (
        HostedAppAction(
            nonce=Nonce(0x0102030405060708),
            actor_id=Identity.parse(
                "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766"
            ),
            host=Identity.parse(
                "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"
            ),
        ),
        "0102030405060708"
        "01024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766"
        "01031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
        {
            "Nonce": "102030405060708",
            "ActorID": "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
            "Host": "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
        },
    ),
)

# Name -> (value, payload hex, JSON, text line, ObjectID), each string astral-go
# `8bfa2352`'s output for the Go struct literal the value mirrors. Each `Vfs` and
# `Evaluator` pair is nil, both set, both false or one of each, so the nil
# flag `00` and the set form `01 <bool>` are pinned on both fields.
# `register_request_golden` is the second value of astral-go's own
# `TestRegisterRequestEncodingGolden`, and `register_request_zero` its first.
REGISTER_GO_VECTORS: dict[str, tuple[object, str, str, str, str]] = {
    "register_request_zero": (
        RegisterRequest(),
        "000000",
        '{"Evaluator":null,"Name":"","Vfs":null}',
        "#[mod.apphost.register_request]:AAAA",
        "data1nenm1xue3g94drut66jjtp4y6txwf359rnho99cebthdd9z5zjo34",
    ),
    "register_request_named": (
        RegisterRequest(name="smithd"),
        "06736d697468640000",
        '{"Evaluator":null,"Name":"smithd","Vfs":null}',
        "#[mod.apphost.register_request]:BnNtaXRoZAAA",
        "data1niwgqxwejr3xk5qw8z7gtwz9f86hqpmep3149gy9d96ttozrfnniq",
    ),
    "register_request_switches_off": (
        RegisterRequest(name="smithd", vfs=False, evaluator=False),
        "06736d6974686401000100",
        '{"Evaluator":false,"Name":"smithd","Vfs":false}',
        "#[mod.apphost.register_request]:BnNtaXRoZAEAAQA=",
        "data1n3hxwe9xtz5s6zqfg5doxq3pd1bpyu5adxexc9k1xedwzrzgct8mb",
    ),
    "register_request_switches_on": (
        RegisterRequest(vfs=True, evaluator=True),
        "0001010101",
        '{"Evaluator":true,"Name":"","Vfs":true}',
        "#[mod.apphost.register_request]:AAEBAQE=",
        "data1nc9crnw7gktugkx8mhsfw9w77qx6sfn743znexq3ehzbyq7su4rrh",
    ),
    "register_request_vfs_without_evaluator": (
        RegisterRequest(vfs=True, evaluator=False),
        "0001010100",
        '{"Evaluator":false,"Name":"","Vfs":true}',
        "#[mod.apphost.register_request]:AAEBAQA=",
        "data1npiw5joyjyg84bbzzfxz6rie99szdmiizkgg15aw5y67go957e559",
    ),
    "register_request_golden": (
        RegisterRequest(name="notes", vfs=True, evaluator=False),
        "056e6f74657301010100",
        '{"Evaluator":false,"Name":"notes","Vfs":true}',
        "#[mod.apphost.register_request]:BW5vdGVzAQEBAA==",
        "data1ns8sjq99uzc8rtc1n6k7qdq9pxyiijp6z98sudda4p9diwqrmjf1g",
    ),
}

# `astral.BlueprintOf` at astral-go `8bfa2352`, the function a node's
# `objects.get_blueprint` answers with (`mod/objects/src/module.go:238-256` at
# astrald `84f6ad75`), decoded.
REGISTER_BLUEPRINTS = {
    "mod.apphost.register_request": [
        ("Name", Primitive("string8")),
        ("Vfs", Ptr("bool")),
        ("Evaluator", Ptr("bool")),
    ],
}

# `mod.apphost.register_request` as astral-go `8bfa2352` writes it, an
# `astral.blueprint` payload in hex, for decoding rather than for trusting the
# table above.
REGISTER_BLUEPRINT_PAYLOADS = {
    "mod.apphost.register_request": (
        "001c6d6f642e617070686f73742e72656769737465725f72657175657374000000030100"
        "044e616d651f61737472616c2e626c75657072696e742e7072696d69746976655f737065"
        "630007737472696e67380100035666731961737472616c2e626c75657072696e742e7074"
        "725f737065630004626f6f6c0100094576616c7561746f721961737472616c2e626c7565"
        "7072696e742e7074725f737065630004626f6f6c0000"
    ),
}


def error_frame(message: str) -> tuple[str, bytes]:
    w = Writer()
    w.string16(message)
    return ("error_message", w.getvalue())


def frames_of(body: bytes) -> list[tuple[str, bytes]]:
    """Split a captured response body into its `(type, payload)` frames."""
    reader = Reader(body)
    out: list[tuple[str, bytes]] = []
    while reader.remaining:
        type_name = reader.string8()
        out.append((type_name, reader.raw(reader.uint32())))
    return out


def object_id_frame(oid: ObjectID) -> tuple[str, bytes]:
    w = Writer()
    oid.write(w)
    return ("object_id.sha256", w.getvalue())


# --- Tier A: the wire ----------------------------------------------------


class AccessTokenTest(unittest.TestCase):
    """The one type this module contributes to the wire, pinned."""

    def test_the_type_name_carries_no_mod_prefix(self):
        """Every other apphost type is `mod.apphost.*`; this one is not.

        astral-go's `AccessToken.ObjectType()` returns `apphost.access_token`,
        and the registry name is what the frame carries, so a `mod.` here would
        make every token the node sends undecodable.
        """
        self.assertEqual(AccessToken.ASTRAL_TYPE, "apphost.access_token")
        self.assertTrue(default_blueprints().has("apphost.access_token"))
        self.assertFalse(default_blueprints().has("mod.apphost.access_token"))

    def test_the_payload_is_a_nil_flag_an_identity_a_string8_and_a_time(self):
        token = AccessToken(identity=FURRY_BOLT, token=TOKEN, expires_at=EXPIRES)
        payload = encode(token)[len("apphost.access_token") + 1 :]
        self.assertEqual(payload, access_token_payload())
        # 1 flag + 33 identity + 1 length + 32 token + 8 time
        self.assertEqual(len(payload), 75)

    def test_a_captured_payload_round_trips_byte_for_byte(self):
        payload = access_token_payload()
        frame = bytes([len("apphost.access_token")]) + b"apphost.access_token" + payload
        token = decode(frame)
        self.assertIsInstance(token, AccessToken)
        self.assertEqual(token.identity, FURRY_BOLT)
        self.assertEqual(token.token, TOKEN)
        self.assertEqual(token.expires_at, EXPIRES)
        self.assertEqual(encode(token), frame)

    def test_a_nil_identity_is_one_byte(self):
        """`Identity` is a `*astral.Identity` field: absent is `0x00` alone, not
        33 zero bytes."""
        token = AccessToken(identity=None, token="", expires_at=Time(0))
        payload = encode(token)[len("apphost.access_token") + 1 :]
        self.assertEqual(payload, b"\x00" + b"\x00" + bytes(8))

    def test_expired_reads_the_expiry_the_node_never_reads(self):
        """The property exists because astrald's `AuthenticateToken` looks a
        token up and returns its identity without comparing `ExpiresAt`, so an
        expired token still authenticates. Checking it is the caller's job."""
        past = AccessToken(identity=FURRY_BOLT, token="x", expires_at=Time(1))
        future = AccessToken(
            identity=FURRY_BOLT, token="x", expires_at=Time(Time.now() + 10**12)
        )
        self.assertTrue(past.expired)
        self.assertFalse(future.expired)


class RegisterRequestTypesTest(unittest.TestCase):
    """`mod.apphost.register_request` against astral-go `8bfa2352`."""

    def test_every_value_encodes_to_the_go_bytes(self):
        for name, (value, payload, _, _, _) in REGISTER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(payload_bytes(value).hex(), payload)

    def test_the_go_bytes_decode_to_every_value(self):
        for name, (value, payload, _, _, _) in REGISTER_GO_VECTORS.items():
            with self.subTest(vector=name):
                got = type(value).read_payload(object_reader(bytes.fromhex(payload)))
                self.assertEqual(got, value)

    def test_the_go_json_decodes_to_every_value(self):
        for name, (value, _, go_json, _, _) in REGISTER_GO_VECTORS.items():
            with self.subTest(vector=name):
                got = jsoncodec.unmarshal(value.ASTRAL_TYPE, json.loads(go_json))
                self.assertEqual(got, value)

    def test_every_value_marshals_to_the_go_json(self):
        """With the permit lists gone the request holds no list, so the SDK's
        JSON is Go's key for key: no empty list marshals to `null` here."""
        for name, (value, _, go_json, _, _) in REGISTER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(jsoncodec.marshal(value), json.loads(go_json))

    def test_the_text_line_is_the_go_line_both_ways(self):
        for name, (value, _, _, line, _) in REGISTER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(text_encode(value), line)
                self.assertEqual(text_decode(line), value)

    def test_every_object_id_is_the_go_object_id(self):
        for name, (value, _, _, _, oid) in REGISTER_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(str(object_id(value)), oid)

    def test_every_field_declaration_matches_the_go_blueprint(self):
        expected = REGISTER_BLUEPRINTS[RegisterRequest.ASTRAL_TYPE]
        self.assertEqual([(f.wire_name, f.spec) for f in RegisterRequest.FIELDS], expected)
        got = blueprint_of(RegisterRequest)
        self.assertEqual([(f.name, spec_of(f.spec)) for f in got.fields], expected)
        name = b"astral.blueprint"
        go = decode(
            bytes([len(name)]) + name
            + bytes.fromhex(REGISTER_BLUEPRINT_PAYLOADS[RegisterRequest.ASTRAL_TYPE])
        )
        self.assertEqual(str(go.type), RegisterRequest.ASTRAL_TYPE)
        self.assertEqual([(str(f.name), spec_of(f.spec)) for f in go.fields], expected)

    def test_register_request_has_no_permit_fields(self):
        """Registration asks for no permits, so the request is the name and
        the two switches, as astral-go `8bfa2352`'s
        `TestRegisterRequestHasNoPermitFields` pins it, and a permit list is a
        `TypeError` at construction rather than a field that travels."""
        self.assertEqual(
            [f.wire_name for f in RegisterRequest.FIELDS], ["Name", "Vfs", "Evaluator"]
        )
        for key in ("grant_permits", "contract_permits"):
            with self.subTest(key=key):
                with self.assertRaises(TypeError):
                    RegisterRequest(**{key: []})  # type: ignore[call-arg]
        self.assertNotIn("Permits", json.dumps(jsoncodec.marshal(RegisterRequest())))

    def test_register_request_matches_go_golden_hex(self):
        """astral-go `8bfa2352`'s `TestRegisterRequestEncodingGolden` pins two
        payloads, which this SDK encodes and decodes too: the empty request and
        a named one with a VFS the app does not evaluate."""
        goldens = {
            "register_request_zero": "00" "00" "00",
            "register_request_golden": "05" "6e6f746573" "0101" "0100",
        }
        for name, golden in goldens.items():
            with self.subTest(vector=name):
                value = REGISTER_GO_VECTORS[name][0]
                self.assertEqual(payload_bytes(value).hex(), golden)
                got = RegisterRequest.read_payload(object_reader(bytes.fromhex(golden)))
                self.assertEqual(got, value)
        try:
            source = reference.read(
                reference.ASTRAL_GO, "api/apphost/register_request_test.go", REGISTER_GO_REV
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        # Go spells each golden as a sum of quoted pieces after `hex:`.
        go = [
            "".join(re.findall(r'"([0-9a-f]*)"', line))
            for line in source.splitlines()
            if line.strip().startswith("hex:")
        ]
        self.assertEqual(go, list(goldens.values()))

    def test_every_anchor_lands_on_its_claim(self):
        """The `path:line` citations of the register request and its prose:
        the request's at astral-go `8bfa2352`, the rest at the pins."""
        go = REGISTER_GO_REV
        cites = (
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 9,
             "RegisterRequest is the registration an app sends"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 13,
             "Name is the name the app gives itself"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 14,
             "request asks for no permits"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 16,
             "apphost.request_contract"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 23,
             "type RegisterRequest struct {"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 24,
             "Name      astral.String8"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 27, "}"),
            (reference.ASTRAL_GO, None, "api/apphost/register_request.go", 24,
             "type RegisterRequest struct {"),
            (reference.ASTRAL_GO, None, "api/apphost/register_request.go", 26,
             "GrantPermits    []*auth.Permit"),
            (reference.ASTRAL_GO, None, "api/apphost/register_request.go", 27,
             "ContractPermits []*auth.Permit"),
            (reference.ASTRAL_GO, None, "api/apphost/register_request.go", 30, "}"),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 32,
             "presents the client's registrant nonce as the"),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 36,
             "takes a client each."),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 48,
             "The query carries the nonce argument alone; req travels on the"),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 49,
             "channel as one object, even when it is empty"),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 56,
             'query.Args{"nonce": client.registrant}'),
            (reference.ASTRALD, None, "mod/objects/src/module.go", 238,
             "func (mod *Module) GetBlueprint(typeName string)"),
            (reference.ASTRALD, None, "mod/objects/src/module.go", 255,
             "astral.BlueprintOf(proto)"),
            (reference.ASTRALD, None, "mod/apphost/src/op_register.go", 486,
             'refuseRemovedArgs(queryString, "name", "grant_permits", "contract_permits")'),
            (reference.ASTRALD, None, "mod/apphost/src/op_register.go", 490,
             "var req *apphostapi.RegisterRequest"),
            (reference.ASTRALD, None, "mod/apphost/src/op_register.go", 493, "}"),
            (reference.ASTRALD, None, "mod/apphost/src/op_register.go", 106,
             "identities minted over a link"),
            (reference.ASTRALD, None, "mod/apphost/src/op_register.go", 108,
             "NewErrOriginNotAllowed"),
            (reference.ASTRALD, None, "mod/apphost/src/op_register.go", 109, "}"),
            (reference.ASTRALD, None, "mod/apphost/src/refuse_removed_args.go", 9,
             "refuseRemovedArgs returns an error"),
            (reference.ASTRALD, None, "mod/apphost/src/refuse_removed_args.go", 15,
             "func refuseRemovedArgs"),
        )
        for repo, rev, path, number, fragment in cites:
            with self.subTest(citation=f"{path}:{number}@{rev or 'pin'}"):
                try:
                    line = reference.cited_line(repo, path, number, rev)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)


class HostedAppActionTest(unittest.TestCase):
    """`mod.apphost.hosted_app_action`, the permit of the contract a host
    issues its app, as astral-go `9fb021e` declares it."""

    def test_the_action_fields_come_first_then_host(self):
        """An `auth.Action` embed is a value embed: `Nonce` and `ActorID` come
        first and flatten under their own names, then `Host`
        (`api/apphost/hosted_app_action.go:28-31`)."""
        self.assertEqual(
            [f.wire_name for f in HostedAppAction.FIELDS], ["Nonce", "ActorID", "Host"]
        )

    def test_go_s_bytes_and_json_round_trip(self):
        for value, payload, as_json in HOSTED_APP_GO_VECTORS:
            with self.subTest(payload=payload):
                self.assertEqual(payload_bytes(value).hex(), payload)
                back = HostedAppAction.read_payload(object_reader(bytes.fromhex(payload)))
                self.assertEqual(back, value)
                self.assertEqual(jsoncodec.marshal(value), as_json)
                self.assertEqual(
                    jsoncodec.unmarshal(HostedAppAction.ASTRAL_TYPE, as_json), value
                )

    def test_a_constrained_permit_is_refused(self):
        """`ApplyConstraints` refuses any constraint, so a permit that carries
        one allows nothing (`hosted_app_action.go:26-27,44`)."""
        action = HostedAppAction()
        self.assertTrue(Permit(action=HostedAppAction.ASTRAL_TYPE).allows(action))
        self.assertTrue(action.apply_constraints(None))
        self.assertTrue(action.apply_constraints(Bundle([])))
        self.assertFalse(action.apply_constraints(DISCOVERY_PERMIT.constraints))
        self.assertFalse(DISCOVERY_PERMIT.allows(action))

    def test_the_contract_text_names_it_hosted_app(self):
        """The word `Contract.signable_text` shows for the permit is the
        `PermitWord` astral-go declares (`hosted_app_action.go:36`)."""
        self.assertEqual(auth_module._action_word(HostedAppAction.ASTRAL_TYPE), "hosted_app")

    def test_the_cited_lines_land(self):
        """`HostedAppAction`'s citations at astral-go `9fb021e`, and the
        withdrawal's at astrald `63c94b69`."""
        path = "api/apphost/hosted_app_action.go"
        withdraw = "mod/apphost/src/op_withdraw_hosted_app.go"
        for repo, rev, source, number, fragment in (
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 10,
             "// HostedAppAction asks whether Host hosts Actor, an app"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 14,
             '"<node> grants <app> hosted_app depth 0 until <t>"'),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 16,
             "A peer asks it before it admits a query the node relays"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 21, "of the node's power."),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 23,
             "No contract request may ask for the permit"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 24, "mints or registers the app."),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 26,
             "The action evaluates no constraints"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 27, "refused."),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 28, "type HostedAppAction struct {"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 29, "auth.Action"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 30, "Host        *astral.Identity"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 31, "}"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, path, 44,
             "ApplyConstraints(cs *astral.Bundle) bool { return noConstraints(cs) }"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 18,
             "OpWithdrawHostedApp takes back, on this node, every hosted_app contract"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 22, "queries."),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 35,
             "if q.Origin() == astral.OriginNetwork {"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 39, "AdminManageAppsAction"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 40,
             "return ch.Send(auth.ErrNotPermitted)"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 48,
             "mod.Auth.WithdrawContractsTo(identity, &apphost.HostedAppAction{})"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 54,
             'astral.NewError("hosted_app contract not found")'),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, withdraw, 55, "}"),
            (reference.ASTRALD, HOSTED_APP_ASTRALD_REV, "mod/apphost/src/op_hosts.go", 54,
             "an app may hold several active hosted_app contracts from one node"),
        ):
            with self.subTest(citation=f"{source}:{number}@{rev}"):
                try:
                    line = reference.cited_line(repo, source, number, rev)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)


class RegistryTest(unittest.TestCase):
    """What is registered, and the one thing that must not be."""

    def test_every_apphost_type_is_registered_under_its_own_name(self):
        registry = default_blueprints()
        for kind in apphost_types():
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assertTrue(registry.has(kind.ASTRAL_TYPE))
                self.assertIsInstance(registry.new(kind.ASTRAL_TYPE), kind)

    def test_register_handler_msg_is_not_declared_anywhere(self):
        """astrald registers the type and has an `onRegisterHandlerMsg` method,
        but `Guest.Serve`'s dispatch switch never routes to it, so nothing can
        reach that method (bug G-16). Declaring the type would advertise a
        message that is dead on the wire; registering a handler is the
        `apphost.register_handler` op."""
        self.assertFalse(default_blueprints().has("mod.apphost.register_handler_msg"))
        self.assertNotIn(
            "mod.apphost.register_handler_msg",
            {kind.ASTRAL_TYPE for kind in apphost_types()},
        )

    def test_ping_msg_is_registered_and_is_not_a_keepalive(self):
        """The other half of the same rule: `ping_msg` decodes, because the type
        exists, and is never sent, because the node has no handler for it and
        answers `error_msg{protocol_error}` (bug G-17). There is no keepalive."""
        self.assertTrue(default_blueprints().has("mod.apphost.ping_msg"))
        self.assertNotIn("ping", dir(Apphost))

    def test_the_control_messages_are_the_session_s_own_classes(self):
        """Re-exported, not redeclared: two `route_query_msg` classes in one
        process would put two entries in the registry and the second `@record`
        would fail on the duplicate name."""
        from astral import session

        self.assertIs(apphost_module.RouteQueryMsg, session.RouteQueryMsg)
        self.assertIs(apphost_module.BindMsg, session.BindMsg)


class EagerImportTest(unittest.TestCase):
    """The guarantee `astral.api` exists to make."""

    def test_importing_astral_api_imports_every_module_in_the_package(self):
        """Walked from the directory, not from a list, so a module added without
        a line in `__init__.py` fails here rather than failing a decode in
        production. Registration is a side effect of import; leaving it to first
        attribute access makes decodability depend on which property a caller
        happened to touch."""
        import astral.api

        directory = pathlib.Path(astral.api.__file__).parent
        modules = {
            path.stem
            for path in directory.glob("*.py")
            if path.stem != "__init__" and not path.stem.startswith("_")
        }
        self.assertTrue(modules, "astral.api has no modules to import")
        missing = {
            name for name in modules if f"astral.api.{name}" not in sys.modules
        }
        self.assertEqual(
            missing,
            set(),
            f"astral.api.__init__ does not import {sorted(missing)}: importing "
            "astral.api must register every wire type",
        )


class CoercionTest(unittest.TestCase):
    """What a caller naturally holds, and what must be refused rather than read."""

    def test_an_int_duration_is_nanoseconds(self):
        self.assertEqual(_duration(5), Duration(5))
        self.assertEqual(_duration(Duration(5)), Duration(5))

    def test_a_timedelta_is_exact_to_the_microsecond(self):
        self.assertEqual(_duration(dt.timedelta(seconds=1)), Duration(1_000_000_000))
        self.assertEqual(_duration(dt.timedelta(microseconds=1)), Duration(1_000))

    def test_a_float_duration_is_refused_with_the_conversion_named(self):
        """`duration=1.5` always means seconds and would be sent as 1.5
        nanoseconds -- a token that expires before the reply arrives."""
        with self.assertRaises(TypeError) as caught:
            _duration(1.5)
        self.assertIn("1e9", str(caught.exception))

    def test_an_absent_duration_is_absent_rather_than_zero(self):
        """Zero is a value the node reads as "use the default" for tokens and as
        a permanent hold for objects; absence is not the same key."""
        self.assertIsNone(_duration(None))

    def test_an_object_id_parses_from_its_text_form(self):
        oid = ObjectID(size=5, hash=bytes(range(32)))
        self.assertEqual(_object_id(str(oid), OP_HOLD_OBJECT), oid)
        self.assertEqual(_object_id(oid, OP_HOLD_OBJECT), oid)

    def test_a_duration_renders_as_a_go_duration_string(self):
        """The node parses this parameter with Go's `time.ParseDuration`."""
        self.assertEqual(Duration(365 * 24 * 3600 * 10**9).text(), "8760h0m0s")


# --- Tier B: the mock ----------------------------------------------------


class ApphostCase(unittest.IsolatedAsyncioTestCase):
    """One client per test over a `MemTransport`, closed by the teardown."""

    async def asyncSetUp(self) -> None:
        self.clients: list[Client] = []
        self.sockets_before = socket_fds()

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.aclose()
        await flush_cancels(5.0)

    def connector(self, mock: MockApphost):  # type: ignore[no-untyped-def]
        async def open_session() -> Session:
            raw: Transport = await mock.open()
            return await Session.over(raw, endpoint="mem:mock", connector=open_session)

        return open_session

    async def client(self, mock: MockApphost, **kw: object) -> Client:
        client = await connect(connector=self.connector(mock), **kw)  # type: ignore[arg-type]
        self.clients.append(client)
        return client

    async def apphost(self, mock: MockApphost, **kw: object) -> Apphost:
        return Apphost(await self.client(mock, **kw))


class WhoamiTest(ApphostCase):
    @bounded()
    async def test_whoami_reads_one_identity_off_a_stream_that_never_sends_eos(self):
        """astral-docs bug D-23 as a client assertion: an SDK that waited for an
        `eos` here would hold one of the node's 32 workers until it closed."""
        async with MockApphost(
            routes={OP_WHOAMI: Accept(objects=(IDENTITY_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            who = await api.whoami()
        self.assertEqual(who, FURRY_BOLT)
        self.assertEqual(mock.queries[-1].query, OP_WHOAMI)

    @bounded()
    async def test_whoami_reports_an_answer_of_the_wrong_type_as_a_protocol_error(self):
        """The op declared `identity`. Returning whatever arrived would push the
        fault into the caller's next line, where it reads as their bug."""
        async with MockApphost(
            routes={OP_WHOAMI: Accept(objects=(("uint8", b"\x07"),))}
        ) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(ProtocolError) as caught:
                await api.whoami()
        self.assertIn("identity", str(caught.exception))

    @bounded()
    async def test_an_error_message_in_the_stream_is_a_remote_error(self):
        """An `error_message` object is the op failing, and is a different
        channel from an apphost `error_msg`. The two are never merged."""
        async with MockApphost(
            routes={OP_WHOAMI: Accept(objects=(error_frame("nope"),))}
        ) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(RemoteError):
                await api.whoami()


class ListTokensTest(ApphostCase):
    @bounded()
    async def test_no_identity_sends_no_parameter_at_all(self):
        """An empty `identity=` and an absent `identity` are different query
        strings, though the node filters nothing for either, and a parameter the
        caller did not set must never be invented."""
        async with MockApphost(routes={OP_LIST_TOKENS: Accept(eos=True)}) as mock:
            api = await self.apphost(mock)
            self.assertEqual(await api.list_tokens(), [])
        self.assertEqual(mock.queries[-1].query, OP_LIST_TOKENS)

    @bounded()
    async def test_an_identity_travels_as_66_lowercase_hex_under_a_lowercase_key(self):
        """Parameter matching on the node is case-sensitive and an unknown key is
        silently dropped, so a capitalised key does nothing at all -- which is
        the bug astral-go ships in this very module (G-9)."""
        async with MockApphost(routes={OP_LIST_TOKENS: Accept(eos=True)}) as mock:
            api = await self.apphost(mock)
            await api.list_tokens(ID_HEX)
        self.assertEqual(mock.queries[-1].query, f"{OP_LIST_TOKENS}?identity={ID_HEX}")

    @bounded()
    async def test_the_tokens_decode_and_the_stream_ends_at_an_eos(self):
        """The other termination shape, next to `whoami`'s: same module, same
        run, and nothing infers which is which."""
        frames = (
            ("apphost.access_token", access_token_payload()),
            ("apphost.access_token", access_token_payload(token="second")),
        )
        async with MockApphost(
            routes={OP_LIST_TOKENS: Accept(objects=frames, eos=True)}
        ) as mock:
            api = await self.apphost(mock)
            tokens = await api.list_tokens()
        self.assertEqual([t.token for t in tokens], [TOKEN, "second"])
        self.assertEqual(tokens[0].identity, FURRY_BOLT)
        self.assertEqual(tokens[0].expires_at, EXPIRES)

    @bounded()
    async def test_a_wrong_object_in_the_stream_is_a_protocol_error(self):
        async with MockApphost(
            routes={OP_LIST_TOKENS: Accept(objects=(("uint8", b"\x01"),), eos=True)}
        ) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(ProtocolError):
                await api.list_tokens()


class ListHeldObjectsTest(ApphostCase):
    @bounded()
    async def test_the_ids_decode_and_the_op_takes_no_arguments(self):
        oid = ObjectID(size=5, hash=bytes(range(32)))
        async with MockApphost(
            routes={OP_LIST_HELD_OBJECTS: Accept(objects=(object_id_frame(oid),), eos=True)}
        ) as mock:
            api = await self.apphost(mock)
            held = await api.list_held_objects()
        self.assertEqual(held, [oid])
        self.assertEqual(mock.queries[-1].query, OP_LIST_HELD_OBJECTS)


def read_one_then(*replies: tuple[str, bytes]):  # type: ignore[no-untyped-def]
    """astrald's WA apphost ops: accept, read the one request object, answer,
    then read to EOF so every frame the client sent is recorded.

    A canned `Accept` answers and closes before the client writes its object,
    and the input is dropped.
    """

    async def handler(conn, query) -> None:  # type: ignore[no-untyped-def]
        conn.send_raw(frame("mod.apphost.query_accepted_msg"))
        await conn.flush()
        await conn.recv_frame_or_none()
        for reply in replies:
            conn.send_frame(*reply)
        await conn.flush()
        if replies:
            while await conn.recv_frame_or_none() is not None:
                pass
        await conn.aclose()

    return handler


def in_turn(*handlers):  # type: ignore[no-untyped-def]
    """One handler per query, in the order the queries arrive, for a test
    that makes several calls of one op."""
    pending = iter(handlers)

    async def handler(conn, query) -> None:  # type: ignore[no-untyped-def]
        await next(pending)(conn, query)

    return handler


def go_payload(name: str) -> bytes:
    """A `REGISTER_GO_VECTORS` payload: astral-go's bytes, not the SDK's."""
    return bytes.fromhex(REGISTER_GO_VECTORS[name][1])


def body(mock: MockApphost) -> list[tuple[str, bytes]]:
    """The frames the mock received after the session handshake."""
    received = mock.connections[-1].received
    for index, (type_name, _) in enumerate(received):
        if type_name == "mod.apphost.route_query_msg":
            return received[index + 1 :]
    return []


class TokenAndContractTest(ApphostCase):
    @bounded()
    async def test_create_token_sends_sorted_keys_and_a_go_duration(self):
        """Sorted keys match Go's `url.Values.Encode()`, so a query string is
        reproducible byte for byte against the reference client."""
        token_frame = ("apphost.access_token", access_token_payload())
        async with MockApphost(
            routes={OP_CREATE_TOKEN: Accept(objects=(token_frame,))}
        ) as mock:
            api = await self.apphost(mock)
            token = await api.create_token(ID_HEX, duration=dt.timedelta(days=365))
        self.assertEqual(token.token, TOKEN)
        self.assertEqual(
            mock.queries[-1].query,
            f"{OP_CREATE_TOKEN}?duration=8760h0m0s&identity={ID_HEX}",
        )

    @bounded()
    async def test_create_token_omits_the_duration_it_was_not_given(self):
        """Omitted leaves the node's one-year default standing; sending zero
        would be a different statement."""
        token_frame = ("apphost.access_token", access_token_payload())
        async with MockApphost(
            routes={OP_CREATE_TOKEN: Accept(objects=(token_frame,))}
        ) as mock:
            api = await self.apphost(mock)
            await api.create_token(ID_HEX)
        self.assertEqual(mock.queries[-1].query, f"{OP_CREATE_TOKEN}?identity={ID_HEX}")

    @bounded()
    async def test_an_argument_error_reaches_the_caller_as_a_remote_error(self):
        """An unparseable parameter fails astral-go's argument binding before
        the op runs, and an op that takes `out` accepts and answers the error
        as an `error_message` (`lib/routing/op.go` `Op.invoke`), so this
        arrives as `RemoteError`, not as `query_rejected_msg`."""
        async with MockApphost(
            routes={
                OP_CREATE_TOKEN: Accept(
                    objects=(error_frame("invalid argument: duration: bad"),)
                )
            }
        ) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(RemoteError):
                await api.create_token(ID_HEX)

    @bounded()
    async def test_a_refused_token_op_is_a_remote_error(self):
        """Both token ops accept, then answer a caller off a link and a caller
        without the action inside the stream (`op_list_tokens.go:24-32`,
        `op_create_token.go:21-27`)."""
        for op, answer in (
            (OP_LIST_TOKENS, "not permitted"),
            (OP_CREATE_TOKEN, "not permitted"),
            (OP_LIST_TOKENS, "origin not allowed: network"),
            (OP_CREATE_TOKEN, "origin not allowed: network"),
        ):
            with self.subTest(op=op, answer=answer):
                async with MockApphost(
                    routes={op: Accept(objects=(error_frame(answer),))}
                ) as mock:
                    api = await self.apphost(mock)
                    with self.assertRaises(RemoteError) as caught:
                        if op == OP_LIST_TOKENS:
                            await api.list_tokens()
                        else:
                            await api.create_token(ID_HEX)
                self.assertEqual(caught.exception.message, answer)


class RegisterTest(ApphostCase):
    """`apphost.register`: WA, one `mod.apphost.register_request` in, one
    `apphost.access_token` out, and a refusal that is an `error_message`
    rather than a reject. The query carries the registrant nonce alone."""

    async def register(self, **kw: object) -> tuple[AccessToken, MockApphost]:
        async with MockApphost(
            routes={OP_REGISTER: read_one_then(TOKEN_FRAME)}
        ) as mock:
            api = await self.apphost(mock)
            token = await api.register(**kw)
        return token, mock

    def registrant_nonce(self, query: str) -> str:
        """The query is `apphost.register` with the `nonce` argument alone, as
        astral-go `8bfa2352`'s client sends it, and the nonce is 128 bits."""
        op, params = querystring.parse(query)
        self.assertEqual(op, OP_REGISTER)
        self.assertEqual(list(params), ["nonce"])
        self.assertRegex(params["nonce"], r"\A[0-9a-f]{32}\Z")
        return params["nonce"]

    @bounded()
    async def test_no_arguments_send_one_zero_request_and_answer_a_token(self):
        """The bootstrap an app with no credentials starts from. The object
        travels even when empty, as astral-go's client sends it."""
        token, mock = await self.register()
        self.assertEqual(token.token, TOKEN)
        self.registrant_nonce(mock.queries[-1].query)
        self.assertEqual(
            body(mock), [("mod.apphost.register_request", go_payload("register_request_zero"))]
        )

    @bounded()
    async def test_the_name_travels_in_the_object(self):
        """Byte for byte astral-go's request."""
        for name, kw in (
            ("register_request_named", {"name": "smithd"}),
            ("register_request_golden", {"name": "notes", "vfs": True, "evaluator": False}),
        ):
            with self.subTest(vector=name):
                _, mock = await self.register(**kw)
                self.registrant_nonce(mock.queries[-1].query)
                self.assertEqual(
                    body(mock), [("mod.apphost.register_request", go_payload(name))]
                )

    @bounded()
    async def test_the_vfs_switches_travel_in_the_object(self):
        """Byte for byte astral-go's request with each switch pair: set to
        false, set to true, and one of each. Omitted, both travel nil, which
        `test_no_arguments_send_one_zero_request_and_answer_a_token` pins."""
        for name, kw in (
            ("register_request_switches_off", {"name": "smithd", "vfs": False, "evaluator": False}),
            ("register_request_switches_on", {"vfs": True, "evaluator": True}),
            ("register_request_vfs_without_evaluator", {"vfs": True, "evaluator": False}),
        ):
            with self.subTest(vector=name):
                _, mock = await self.register(**kw)
                self.assertEqual(
                    body(mock), [("mod.apphost.register_request", go_payload(name))]
                )

    @bounded()
    async def test_an_omitted_switch_is_nil_not_false(self):
        """Nil means true on the node, so `None` must never encode as false."""
        _, mock = await self.register(vfs=False)
        request = RegisterRequest.read_payload(object_reader(body(mock)[0][1]))
        self.assertIs(request.vfs, False)
        self.assertIsNone(request.evaluator)

    @bounded()
    async def test_a_switch_that_is_not_a_bool_never_reaches_the_node(self):
        """`0` and `"false"` are refused rather than read as false."""
        async with MockApphost(routes={OP_REGISTER: read_one_then()}) as mock:
            api = await self.apphost(mock)
            for key in ("vfs", "evaluator"):
                for value in (0, 1, "false", b"\x00"):
                    with self.subTest(key=key, value=value):
                        with self.assertRaises(BadArgumentType) as caught:
                            await api.register(**{key: value})
                        self.assertIn(key, str(caught.exception))
            self.assertEqual(mock.queries, [])

    @bounded()
    async def test_the_longest_name_is_sent_and_one_byte_more_is_not(self):
        name = "é" * 127 + "x"  # 255 UTF-8 bytes
        _, mock = await self.register(name=name)
        request = RegisterRequest.read_payload(object_reader(body(mock)[0][1]))
        self.assertEqual(request.name, name)
        with self.assertRaises(BadArgument):
            await self.register(name="n" * 256)

    @bounded()
    async def test_a_malformed_argument_never_reaches_the_node(self):
        """The arguments are keyword-only, so a positional one is refused."""
        async with MockApphost(routes={OP_REGISTER: read_one_then()}) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(BadArgumentType):
                await api.register(name=b"chat")  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                await api.register("chat")  # type: ignore[misc]
            self.assertEqual(mock.queries, [])

    @bounded()
    async def test_register_refuses_removed_arguments(self):
        """`grant_permits` and `contract_permits` left with the permit lists.
        Either falls through to the query keywords, which refuse it, so a
        caller still passing one learns it before a query leaves rather than
        losing the permits it asked for unseen."""
        async with MockApphost(routes={OP_REGISTER: read_one_then(TOKEN_FRAME)}) as mock:
            api = await self.apphost(mock)
            for key in ("grant_permits", "contract_permits"):
                with self.subTest(key=key):
                    with self.assertRaises(TypeError) as caught:
                        await api.register(**{key: ["mod.user.see_swarm_action"]})
                    self.assertIn(key, str(caught.exception))
            self.assertEqual(mock.queries, [])

    @bounded()
    async def test_register_sends_a_fresh_nonce_per_client_and_resends_it_on_reattach(self):
        """A call after a dropped or refused one re-attaches only when it
        presents the nonce that call presented, so one module client presents
        one nonce until a token arrives, and no other module client presents
        it. The first call is dropped: the host reads the request and closes.
        A second module client of the same `Client` registers in between, and
        the third call is refused before the fourth is answered."""
        route = in_turn(
            read_one_then(),
            read_one_then(TOKEN_FRAME),
            read_one_then(error_frame("registration declined")),
            read_one_then(TOKEN_FRAME),
            read_one_then(TOKEN_FRAME),
        )
        async with MockApphost(routes={OP_REGISTER: route}) as mock:
            client = await self.client(mock)
            with self.assertRaises(ProtocolError):
                await client.apphost.register(name="app")
            await Apphost(client).register(name="other")
            with self.assertRaises(RemoteError):
                await client.apphost.register(name="app")
            token = await client.apphost.register(name="app")
            self.assertEqual(token.token, TOKEN)
            await (await self.client(mock)).apphost.register(name="app")
            dropped, own, refused, answered, elsewhere = (
                self.registrant_nonce(q.query) for q in mock.queries
            )
        self.assertEqual(refused, dropped)
        self.assertEqual(answered, dropped)
        self.assertEqual(len({dropped, own, elsewhere}), 3)

    @bounded()
    async def test_register_draws_a_new_nonce_once_a_token_arrives(self):
        """Apps registered one after another on one module client are a
        registration each: a token ends its nonce, so the next call files its
        own registration rather than re-attaching to the one that delivered,
        as astrald's E2E scripts `hold-isolation` and `indexer-cursor`
        register theirs. A dropped call keeps the nonce it drew for its
        retry."""
        route = in_turn(
            read_one_then(TOKEN_FRAME),
            read_one_then(TOKEN_FRAME),
            read_one_then(),
            read_one_then(TOKEN_FRAME),
            read_one_then(TOKEN_FRAME),
        )
        async with MockApphost(routes={OP_REGISTER: route}) as mock:
            api = (await self.client(mock)).apphost
            await api.register(name="a")
            await api.register(name="b")
            with self.assertRaises(ProtocolError):
                await api.register(name="c")
            await api.register(name="c")
            await api.register(name="d")
            a, b, c, c_again, d = (self.registrant_nonce(q.query) for q in mock.queries)
        self.assertEqual(c_again, c)
        self.assertEqual(len({a, b, c, d}), 4)

    @bounded()
    async def test_a_token_retires_only_the_nonce_its_call_presented(self):
        """Two calls in flight present one nonce. The first token draws a new
        nonce, and a call made then presents it and is refused, so it keeps
        it. The second token arrives after that and leaves it, so the next
        call re-attaches to the refused call's registration. astral-go's
        `retireNonce` keeps a nonce drawn since the same way
        (`api/apphost/client/client.go:64-76` at `91d12dae`)."""
        first, second = asyncio.Event(), asyncio.Event()

        def token_once(event: asyncio.Event):  # type: ignore[no-untyped-def]
            async def handler(conn, query) -> None:  # type: ignore[no-untyped-def]
                await event.wait()
                await read_one_then(TOKEN_FRAME)(conn, query)

            return handler

        route = in_turn(
            token_once(first),
            token_once(second),
            read_one_then(error_frame("registration declined")),
            read_one_then(TOKEN_FRAME),
        )
        async with MockApphost(routes={OP_REGISTER: route}) as mock:
            api = (await self.client(mock)).apphost
            in_flight = [asyncio.create_task(api.register(name=n)) for n in ("a", "b")]
            self.assertTrue(await until(lambda: len(mock.queries) == 2))
            first.set()
            await asyncio.wait(in_flight, return_when=asyncio.FIRST_COMPLETED)
            with self.assertRaises(RemoteError):
                await api.register(name="c")
            second.set()
            await asyncio.gather(*in_flight)
            await api.register(name="c")
            a, b, c, c_again = (self.registrant_nonce(q.query) for q in mock.queries)
        self.assertEqual(a, b)
        self.assertNotEqual(c, a)
        self.assertEqual(c_again, c)

    @bounded()
    async def test_a_refused_registration_is_a_remote_error(self):
        """The node accepts before it refuses, so a refusal is an
        `error_message` in the stream, not `query_rejected_msg`."""
        async with MockApphost(
            routes={OP_REGISTER: read_one_then(error_frame("registration declined"))}
        ) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(RemoteError) as caught:
                await api.register(name="app")
        self.assertEqual(caught.exception.message, "registration declined")

    @bounded()
    async def test_an_answer_of_the_wrong_type_or_none_is_a_protocol_error(self):
        for route in (read_one_then(ACK_FRAME), read_one_then()):
            with self.subTest(route=route):
                async with MockApphost(routes={OP_REGISTER: route}) as mock:
                    api = await self.apphost(mock)
                    with self.assertRaises(ProtocolError):
                        await api.register()


class GateCitationTest(unittest.TestCase):
    """Every `path:line` the gate, setter and node-state prose cites at the
    pins that no other test here reads. The manager appointment's own anchors
    and the node state left with mod/sys; `tests/test_api_sys.py` reads them."""

    SRC = "mod/apphost/src"

    def test_every_anchor_lands_on_its_claim(self):
        cites = (
            (reference.ASTRALD, "mod/user/src/op_bootstrap.go", 298,
             "isNodeOrManager reports whether caller is this node or its manager"),
            (reference.ASTRALD, "mod/user/src/op_bootstrap.go", 303, "}"),
        )
        for repo, path, number, fragment in cites:
            with self.subTest(citation=f"{path}:{number}"):
                try:
                    line = reference.cited_line(repo, path, number)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)


class HoldTest(ApphostCase):
    @bounded()
    async def test_hold_object_with_no_duration_is_a_permanent_hold(self):
        """astrald stores a null expiry for an absent duration, so the absence is
        the request rather than an omission to be filled in."""
        oid = ObjectID(size=5, hash=bytes(range(32)))
        async with MockApphost(
            routes={OP_HOLD_OBJECT: Accept(objects=(ACK_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            self.assertIsNone(await api.hold_object(oid))
        self.assertEqual(mock.queries[-1].query, f"{OP_HOLD_OBJECT}?id={oid}")

    @bounded()
    async def test_hold_object_sends_a_duration_when_given_one(self):
        oid = ObjectID(size=5, hash=bytes(range(32)))
        async with MockApphost(
            routes={OP_HOLD_OBJECT: Accept(objects=(ACK_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            await api.hold_object(oid, duration=Duration(60 * 10**9))
        self.assertEqual(
            mock.queries[-1].query, f"{OP_HOLD_OBJECT}?duration=1m0s&id={oid}"
        )

    @bounded()
    async def test_unhold_object_takes_the_id_alone(self):
        oid = ObjectID(size=5, hash=bytes(range(32)))
        async with MockApphost(
            routes={OP_UNHOLD_OBJECT: Accept(objects=(ACK_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            await api.unhold_object(str(oid))
        self.assertEqual(mock.queries[-1].query, f"{OP_UNHOLD_OBJECT}?id={oid}")

    @bounded()
    async def test_an_ack_op_that_answers_otherwise_is_a_protocol_error(self):
        oid = ObjectID(size=5, hash=bytes(range(32)))
        async with MockApphost(
            routes={OP_UNHOLD_OBJECT: Accept(objects=(IDENTITY_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            with self.assertRaises(ProtocolError):
                await api.unhold_object(oid)


class RegisterHandlerTest(ApphostCase):
    @bounded()
    async def test_the_token_travels_as_sixteen_hex_digits(self):
        """A `nonce64` parameter is `%016x`, zero-padded. The node parses it back
        into the value the dial-back's `IPCToken` must equal, so a short form
        that round-trips through Go's parser is still a different token from the
        one the listener will check."""
        async with MockApphost(
            routes={OP_REGISTER_HANDLER: Accept(objects=(ACK_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            await api.register_handler("unix:/tmp/app.sock", Nonce(0x0011223344556677))
        self.assertEqual(
            mock.queries[-1].query,
            f"{OP_REGISTER_HANDLER}?endpoint=unix%3A%2Ftmp%2Fapp.sock"
            "&token=0011223344556677",
        )


class BindTest(ApphostCase):
    @bounded()
    async def test_bind_reads_the_ack_and_then_sends_one_message_per_token(self):
        """The tokens are what the node forgets when this stream closes. Sending
        them before the `ack` would race the op's own setup."""
        async with MockApphost(
            routes={OP_BIND: Accept(objects=(ACK_FRAME,), read=True)}
        ) as mock:
            api = await self.apphost(mock)
            stream = await api.bind(Nonce(1), 2)
            self.assertTrue(await until(lambda: len(mock.bind_tokens) == 2))
            self.assertEqual(mock.bind_tokens, [Nonce(1), Nonce(2)])
            await stream.aclose()

    @bounded()
    async def test_bind_spends_no_connection_permit(self):
        """A permit held for the process's lifetime is a permit the client can
        never reuse; eight of them is a client that has deadlocked itself."""
        async with MockApphost(
            routes={OP_BIND: Accept(objects=(ACK_FRAME,), read=True)}
        ) as mock:
            client = await self.client(mock, max_concurrency=2)
            api = Apphost(client)
            stream = await api.bind()
            self.assertEqual(client.available, 2)
            self.assertEqual(client.live_streams, 1)
            await stream.aclose()
            self.assertEqual(client.live_streams, 0)

    @bounded()
    async def test_the_client_closes_a_bind_stream_it_was_never_given_back(self):
        """Why this is not `Session.bind()`: a bind stream is held for as long as
        the registrations should live, and one no client knows about outlives its
        client holding a node worker."""
        async with MockApphost(
            routes={OP_BIND: Accept(objects=(ACK_FRAME,), read=True)}
        ) as mock:
            client = await self.client(mock)
            stream = await Apphost(client).bind()
            await client.aclose()
            self.assertTrue(stream.closed)

    @bounded()
    async def test_a_bind_that_is_not_acked_closes_rather_than_leaking(self):
        async with MockApphost(
            routes={OP_BIND: Accept(objects=(IDENTITY_FRAME,), read=True)}
        ) as mock:
            client = await self.client(mock)
            with self.assertRaises(ProtocolError):
                await Apphost(client).bind()
            self.assertEqual(client.live_streams, 0)

    @bounded()
    async def test_a_bind_stream_that_closes_before_the_ack_is_a_protocol_error(self):
        async with MockApphost(routes={OP_BIND: Accept()}) as mock:
            client = await self.client(mock)
            with self.assertRaises(ProtocolError):
                await Apphost(client).bind()
            self.assertEqual(client.live_streams, 0)

    @bounded()
    async def test_a_bind_accepted_and_then_silent_is_bounded(self):
        """astrald accepts before it acks -- `op_bind.go` does `ch :=
        q.Accept(...)` and only then `ch.Send(&astral.Ack{})` -- so
        accepted-and-silent is a state the wire reaches whenever the op goroutine
        stalls between those two statements. `Session.bind()` bounded that wait
        and this, the entry point the docs point at, did not: measured at no
        exception within 12 s, on the persistent lane where the client's own
        budget cannot rescue it."""
        async with MockApphost(routes={OP_BIND: Accept(hold=True)}) as mock:
            client = await self.client(mock)
            loop = asyncio.get_running_loop()
            started = loop.time()
            with self.assertRaises(QueryTimeout) as caught:
                await Apphost(client).bind(ack_timeout=0.2)
            self.assertLess(loop.time() - started, 1.5)
            self.assertIn(OP_BIND, str(caught.exception))
            self.assertEqual(client.live_streams, 0)
            self.assertEqual(client.available_persistent, client.max_persistent)

    @bounded()
    async def test_a_bind_whose_token_send_stalls_is_bounded_too(self):
        """The ack arrives and the node then stops reading. The tokens are
        unregistered either way; the difference is whether the caller is told."""
        async with MockApphost(
            routes={OP_BIND: Accept(objects=(ACK_FRAME,), hold=True)}
        ) as mock:
            client = await self.client(mock)
            stream = await Apphost(client).bind(Nonce(1), ack_timeout=0.5)
            await stream.aclose()


class CancelTest(ApphostCase):
    @bounded()
    async def test_a_cancel_is_acked_and_never_leaves_the_machine(self):
        """`zone=device`, matching astral-go: cancelling is a local act, and a
        cancel that left the machine would be routed as a query of its own."""
        async with MockApphost(
            routes={OP_CANCEL: Accept(objects=(ACK_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            self.assertTrue(await api.cancel(Nonce(0x1122334455667788)))
        self.assertEqual(
            mock.queries[-1].query, f"{OP_CANCEL}?query_id=1122334455667788"
        )
        self.assertEqual(mock.queries[-1].zone, int(Zone.DEVICE))

    @bounded()
    async def test_a_query_the_node_never_had_is_false_rather_than_an_error(self):
        """"query not found" is the ordinary outcome for a query that has already
        been answered, and it is the only `error_message` this op sends."""
        async with MockApphost(
            routes={OP_CANCEL: Accept(objects=(error_frame("query not found"),))}
        ) as mock:
            api = await self.apphost(mock)
            self.assertFalse(await api.cancel(1))

    @bounded()
    async def test_a_cause_is_sent_only_when_given(self):
        async with MockApphost(
            routes={OP_CANCEL: Accept(objects=(ACK_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            await api.cancel(1, cause="user quit")
        self.assertEqual(
            mock.queries[-1].query,
            f"{OP_CANCEL}?cause=user+quit&query_id=0000000000000001",
        )


class PassthroughTest(ApphostCase):
    @bounded()
    async def test_query_keywords_reach_the_query_rather_than_being_dropped(self):
        """A misspelled keyword must fail in `query()` rather than be discarded:
        silently dropping arguments is exactly the defect astral-go ships in this
        module."""
        async with MockApphost(
            routes={OP_WHOAMI: Accept(objects=(IDENTITY_FRAME,))}
        ) as mock:
            api = await self.apphost(mock)
            await api.whoami(zone=Zone.DEVICE, filters=("a",))
            self.assertEqual(mock.queries[-1].zone, int(Zone.DEVICE))
            self.assertEqual(mock.queries[-1].filters, ("a",))
            with self.assertRaises(TypeError):
                await api.whoami(timeoutt=1.0)


# --- Tier C: the node ----------------------------------------------------

class LiveApphostTest(live_support.LiveCase):
    """The three read-only ops, against a real node, as the node's own token.

    Nothing here mutates: no `create_token`, no `hold_object`, no
    `register_handler`, no `bind`, no `cancel`.

    The precheck, the client factory and the descriptor assertion come from
    `live_support.LiveCase`, which dials the node **once per process**. The copy
    that used to live here dialed it a second time, on a pool of 32 shared with
    every app on the machine, and it had drifted: a node that accepts and never
    greets raised `TimeoutError` out of the copied `setUpModule` and errored the
    whole module where the shared one skips it with a reason.
    """

    @bounded(30.0)
    async def test_whoami_answers_the_identity_the_router_substituted(self):
        """An authenticated session's nil `Caller` is its guest identity
        (`mod/apphost/src/guest.go:153-157`), and a token-less client's nil
        caller is the node's identity (`core/router.go:45-46`), on the ops
        `gate.tokenless` admits. So the answer is the guest identity for an
        authenticated client and the greeting's identity otherwise, and the
        assertion follows whichever this client is."""
        async with await self.client() as client:
            who = await Apphost(client).whoami()
            self.assertIsInstance(who, Identity)
            expected = client.guest_id if client.authenticated else client.host_id
            self.assertEqual(who, expected)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_list_tokens_decodes_every_token_the_node_holds(self):
        """The record against the node's own bytes. Also the live confirmation
        that the node's own token reads the whole table, token strings
        included, which is why an `AccessToken` that arrives here is a
        secret."""
        async with await self.client() as client:
            tokens = await Apphost(client).list_tokens()
        for token in tokens:
            with self.subTest(identity=str(token.identity)):
                self.assertIsInstance(token, AccessToken)
                self.assertIsInstance(token.identity, Identity)
                self.assertTrue(token.token)
                self.assertGreater(int(token.expires_at), 0)
                # The record's own bytes are the node's bytes: encode what was
                # decoded and the frame comes back identical.
                self.assertEqual(decode(encode(token)), token)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_list_tokens_filtered_by_an_identity_is_a_subset(self):
        """The `identity` parameter reaches the node and filters server-side.

        `GENERATOR` is the secp256k1 base point: a valid identity by
        construction, and one no node has ever issued a token to.
        """
        async with await self.client() as client:
            api = Apphost(client)
            everything = await api.list_tokens()
            self.assertEqual(await api.list_tokens(GENERATOR), [])
            if everything:
                mine = await api.list_tokens(everything[0].identity)
                self.assertTrue(mine)
                self.assertTrue(
                    all(t.identity == everything[0].identity for t in mine)
                )
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_the_node_validates_that_an_identity_is_a_point_on_the_curve(self):
        """The consequence of design section 5.2, live.

        This SDK treats an identity as 33 opaque bytes and does **not** check
        that they are a point on the curve: doing so would make the single most
        common decode in the protocol depend on a curve library. astral-go's
        `Identity.UnmarshalText` does check. So off-curve bytes are accepted
        locally and travel. astrald declares the argument `string8` and resolves
        it (`opListTokensArgs.Identity`): an off-curve key fails
        `astral.ParseIdentity`, names no alias, and answers `unknown identity`
        as an `error_message` in the accepted stream -- `RemoteError`, not an
        empty result.
        """
        off_curve = Identity.parse("02" + "11" * 32)  # accepted here, refused there
        async with await self.client() as client:
            with self.assertRaises(RemoteError):
                await Apphost(client).list_tokens(off_curve)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_list_held_objects_is_a_list_of_object_ids_ended_by_an_eos(self):
        async with await self.client() as client:
            held = await Apphost(client).list_held_objects()
        self.assertIsInstance(held, list)
        for oid in held:
            self.assertIsInstance(oid, ObjectID)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_whoami_ends_at_a_bare_eof_and_list_tokens_at_an_eos(self):
        """Both shapes, from one node in one run. Which one an op uses is a
        per-op contract and is not on the wire (design section 4.7)."""
        async with await self.client() as client:
            async with client.stream(OP_WHOAMI) as s:
                self.assertEqual(len([obj async for obj in s]), 1)
                self.assertEqual(s.terminated_by, "eof")
                self.assertFalse(s.saw_eos)
            async with client.stream(OP_LIST_TOKENS) as s:
                async for _ in s:
                    pass
                self.assertEqual(s.terminated_by, "eos")
                self.assertTrue(s.saw_eos)
        await self.assert_no_open_sockets()


# --- the review's findings ------------------------------------------------


class NameResolutionTest(ApphostCase):
    """The documented directory-name argument, on the four ops that take one.

    Every existing test passed hex or an `Identity`, so the two-query sequence
    those four docstrings promise -- `dir.resolve`, then the op with the resolved
    hex -- was asserted nowhere through a module client.
    """

    @bounded()
    async def test_a_directory_name_costs_one_resolve_then_the_op(self):
        cases = {
            OP_LIST_TOKENS: lambda a: a.list_tokens("furry-bolt"),
            OP_CREATE_TOKEN: lambda a: a.create_token("furry-bolt"),
        }
        answer = {
            OP_LIST_TOKENS: Accept(objects=(TOKEN_FRAME,), eos=True),
            OP_CREATE_TOKEN: Accept(objects=(TOKEN_FRAME,)),
        }
        for op, run in cases.items():
            with self.subTest(op=op):
                async with MockApphost(
                    routes={
                        "dir.resolve?identity=furry-bolt": Accept(
                            objects=(IDENTITY_FRAME,)
                        ),
                        op: answer[op],
                    }
                ) as mock:
                    api = await self.apphost(mock)
                    await run(api)
                self.assertEqual(
                    [q.query for q in mock.queries],
                    ["dir.resolve?identity=furry-bolt", f"{op}?identity={ID_HEX}"],
                )

    @bounded()
    async def test_the_resolve_leg_runs_inside_the_callers_timeout(self):
        """`timeout` sat unused in `**kw` and was applied only to the second
        query, so the leg the caller cannot see was bounded by the client's own
        60 s default."""
        async with MockApphost(
            routes={"dir.resolve?identity=furry-bolt": Accept(hold=True)}
        ) as mock:
            api = await self.apphost(mock, query_timeout=30.0)
            loop = asyncio.get_running_loop()
            started = loop.time()
            with self.assertRaises(QueryTimeout):
                await api.list_tokens("furry-bolt", timeout=0.2)
            self.assertLess(loop.time() - started, 1.0)


class SecurityNoteTest(unittest.TestCase):
    """The census this module's docstring states, counted at the pin.

    The note began by saying `list_tokens` was "alone among its neighbours" in
    carrying no network-origin guard, which understated the exposure. It was
    then corrected to a census of thirteen ops, and **that** went stale the
    other way: astrald guarded the token ops and the docstring kept telling a
    caller they were open. A census is a claim with a shelf life, so it names
    its revision and is read there: the pin, so moving the pin re-counts it.
    """

    SRC = "mod/apphost/src"

    # At the pin. The ops that ask an action before they touch what they guard.
    TOKEN = {"create_token", "delete_token", "list_tokens"}
    # `withdraw_hosted_app` takes back an app's hosted_app contracts and has no
    # client here; astrald `63c94b69` renamed it from `withdraw_relay`.
    ADMIN_MANAGE_APPS = TOKEN | {"withdraw_hosted_app"}
    SERVE_APPS = {"register_handler"}
    # The ops with a client here.
    CLIENTS = {
        "whoami",
        "list_tokens",
        "list_held_objects",
        "create_token",
        "register",
        "hold_object",
        "unhold_object",
        "register_handler",
        "bind",
        "cancel",
    }

    def ops(self) -> dict[str, str]:
        """Every `op_*.go` at the pin, name to source.

        `_test.go` is excluded, and that is not cosmetic: `op_*_test.go` files
        sit beside the ops at the pin, and counting them makes the census
        larger than the op set.
        """
        try:
            names = reference.listdir(reference.ASTRALD, self.SRC)
            return {
                name[len("op_") : -len(".go")]: reference.read(
                    reference.ASTRALD, f"{self.SRC}/{name}"
                )
                for name in names
                if name.startswith("op_")
                and name.endswith(".go")
                and not name.endswith("_test.go")
            }
        except reference.Unavailable as exc:  # pragma: no cover -- may be absent
            self.skipTest(str(exc))

    def test_the_current_census_matches_the_pin(self):
        """The census the docstring states at the pin, recounted from the source.

        Recounted rather than compared against a number in the prose: the prose
        is what goes stale, and a test that read its numbers out of the prose
        would agree with it whatever it said.
        """
        ops = self.ops()
        self.assertLessEqual(self.CLIENTS, set(ops))
        guarded = {name for name in self.CLIENTS if "OriginNetwork" in ops[name]}
        self.assertEqual(self.CLIENTS - guarded, {"whoami"})

        # Unwrapped, because a line break inside a sentence is a formatting
        # choice and the claim is the sentence.
        doc = " ".join((apphost_module.__doc__ or "").split())
        self.assertNotIn("alone among its neighbours", doc)
        self.assertIn(f"read at `{reference.PINS[reference.ASTRALD][1]}`", doc)
        self.assertIn(
            "Of the ops with a client here, `whoami` alone refuses no network origin.",
            doc,
        )

    def test_the_token_ops_ask_admin_manage_apps_before_they_answer(self):
        """The action guard, per op.

        Every op accepts first and answers a refusal inside the channel, so the
        order that matters is the guards' among themselves and against the
        work: the origin before the action, and the action before the op
        resolves an identity, reads its request object or touches a store.
        """
        ops = self.ops()
        admin_action = "AdminManageAppsAction"
        asked = {name for name in self.ADMIN_MANAGE_APPS if admin_action in ops[name]}
        self.assertEqual(asked, self.ADMIN_MANAGE_APPS)
        self.assertIn("ServeAppsAction", ops["register_handler"])

        for name in sorted(self.ADMIN_MANAGE_APPS):
            with self.subTest(op=name):
                src = ops[name]
                self.assertLess(src.index("q.Accept"), src.index(admin_action))
                self.assertIn("return ch.Send(auth.ErrNotPermitted)", src)
                action = src.index(admin_action)
                self.assertLess(src.index("OriginNetwork"), action)
                work = [
                    src.index(marker, action)
                    for marker in ("mod.Dir.ResolveIdentity", "AccessToken", "ch.Switch(")
                    if marker in src[action:]
                ]
                self.assertTrue(work, "the op does no work the guard precedes")
                self.assertLess(action, min(i for i in work if i > action))

        doc = apphost_module.__doc__ or ""
        self.assertIn("mod.auth.admin_manage_apps_action", doc)
        self.assertIn("mod.auth.serve_apps_action", doc)
        for name in ("list_tokens", "create_token", "delete_token"):
            with self.subTest(op=name):
                self.assertIn(name, doc)

    def test_a_tokenless_session_reaches_no_token_op(self):
        """Why the action guard is the whole story for the token ops.

        The user module allows the node's own identity, the core router hands
        that identity to a caller who sent none, and apphost's gate denies a
        token-less session every op outside `gate.tokenless` before it is
        routed. None of the admin-action ops is on the default list, so the
        identity that passes is the one a token names.
        """
        try:
            user_auth = reference.read(
                reference.ASTRALD, "mod/user/src/authorize_user_or_node.go"
            )
            router = reference.read(reference.ASTRALD, "core/router.go")
            gate = reference.read(reference.ASTRALD, f"{self.SRC}/gate.go")
            config = reference.read(reference.ASTRALD, f"{self.SRC}/config.go")
        except reference.Unavailable as exc:  # pragma: no cover -- may be absent
            self.skipTest(str(exc))

        self.assertIn("mod.node.Identity()", user_auth)
        self.assertIn("q.Caller = r.node.identity", router)
        self.assertIn("gateLists(mod.config.Gate.Tokenless, op)", gate)
        tokenless = config.split("Tokenless: []string{")[1].split("},")[0]
        self.assertEqual(
            sorted(tokenless.replace('"', " ").replace(",", " ").split()),
            [".spec", "apphost.register", "sys.register_manager", "user.info"],
        )
        for name in sorted(self.ADMIN_MANAGE_APPS | self.SERVE_APPS):
            with self.subTest(op=name):
                self.assertNotIn(f'"apphost.{name}"', tokenless)

        doc = " ".join((apphost_module.__doc__ or "").split())
        self.assertIn("The gate decides which queries a session may send at all.", doc)
        self.assertIn("Whoever holds the node's token reads every access token", doc)

    def test_the_gate_s_default_lists_are_the_ones_the_docstring_names(self):
        """Read out of `defaultConfig` at the pin, list by list.

        """
        try:
            config = reference.read(reference.ASTRALD, f"{self.SRC}/config.go")
        except reference.Unavailable as exc:  # pragma: no cover -- may be absent
            self.skipTest(str(exc))
        defaults = config.split("func defaultConfig() Config {")[1]

        def listed(key: str) -> list[str]:
            body = defaults.split(f"{key}: []string{{")[1].split("}")[0]
            return [item.strip().strip('"') for item in body.split(",") if item.strip()]

        self.assertEqual(
            listed("Tokenless"),
            [".spec", "apphost.register", "sys.register_manager", "user.info"],
        )
        self.assertEqual(listed("Fresh"), [".spec", "sys.register_manager", "user.info"])
        self.assertEqual(
            listed("Unclaimed"),
            [
                ".spec",
                "user.info",
                "user.derive_identity",
                "user.bootstrap",
                "user.join",
                "apphost.register",
                "apphost.bind",
                "apphost.register_handler",
                "apphost.cancel",
                "nodes.resolve_endpoints",
                "crypto.register_signer",
            ],
        )
        self.assertIn("Claimed: []string{gateAny}", defaults)
        doc = " ".join((apphost_module.__doc__ or "").split())
        self.assertIn(
            "The defaults are `.spec`, `apphost.register`, `sys.register_manager` "
            "and `user.info` without a token; `.spec`, `sys.register_manager` and "
            "`user.info` on a fresh node;",
            doc,
        )
        self.assertNotIn("AnonymousAllowlist", config)
        self.assertNotIn("AllowAnonymous", config)

    def test_every_astrald_line_the_authorization_section_cites_lands(self):
        """`path:line` at the pin, each one read and matched against its claim.

        A citation that names the wrong line is a reader sent to the wrong
        place, which is the failure this whole file exists to make loud.
        """
        admin = "AdminManageAppsAction"
        cites = (
            (f"{self.SRC}/op_list_tokens.go", 25, "OriginNetwork"),
            (f"{self.SRC}/op_list_tokens.go", 31, admin),
            (f"{self.SRC}/op_create_token.go", 22, "OriginNetwork"),
            (f"{self.SRC}/op_create_token.go", 26, admin),
            (f"{self.SRC}/op_delete_token.go", 24, "OriginNetwork"),
            (f"{self.SRC}/op_delete_token.go", 28, admin),
            (f"{self.SRC}/op_cancel.go", 35, "OriginNetwork"),
            (f"{self.SRC}/op_cancel.go", 37, "}"),
            (f"{self.SRC}/op_cancel.go", 41, "answers as a missing one"),
            (f"{self.SRC}/op_cancel.go", 45, "}"),
            (f"{self.SRC}/op_cancel.go", 63, "func (mod *Module) mayCancel"),
            (f"{self.SRC}/op_cancel.go", 69, "}"),
            (f"{self.SRC}/op_register_handler.go", 33, "ServeAppsAction"),
            (f"{self.SRC}/authorize_admin_manage_apps.go", 23, "func (mod *Module) mayManageApps"),
            (f"{self.SRC}/authorize_admin_manage_apps.go", 24, "if principal.IsZero() {"),
            (f"{self.SRC}/authorize_admin_manage_apps.go", 26, "}"),
            (f"{self.SRC}/authorize_admin_manage_apps.go", 28, "AdminManageAppsAction"),
            (f"{self.SRC}/authorize_admin_manage_apps.go", 31, "}"),
            (f"{self.SRC}/guest.go", 148, "The gate admits the query"),
            (f"{self.SRC}/guest.go", 149, "guest.mod.gateAdmits(ctx, q, !guest.isAuthenticated())"),
            (f"{self.SRC}/guest.go", 150, "ErrCodeDenied"),
            (f"{self.SRC}/guest.go", 151, "}"),
            (f"{self.SRC}/guest.go", 153, "core.Router names an empty caller the node"),
            (f"{self.SRC}/guest.go", 155, "q.Caller.IsZero() && guest.isAuthenticated()"),
            (f"{self.SRC}/guest.go", 156, "q.Caller = guest.guestID"),
            (f"{self.SRC}/guest.go", 157, "}"),
            (f"{self.SRC}/guest.go", 270, "isAuthenticated()"),
            (f"{self.SRC}/guest.go", 272, "}"),
            (f"{self.SRC}/http_query_handler.go", 81, "q := launchHTTPQuery(request, query.New("),
            (f"{self.SRC}/http_query_handler.go", 85, "srv.gateAdmits(ctx, q.Query, false)"),
            (f"{self.SRC}/http_query_handler.go", 86, "http.StatusForbidden"),
            (f"{self.SRC}/http_query_handler.go", 88, "}"),
            (f"{self.SRC}/gate.go", 20, "func (mod *Module) gateAdmits("),
            (f"{self.SRC}/gate.go", 24, "if tokenless && (!toNode"),
            (f"{self.SRC}/gate.go", 30, "mod.config.Gate.States.forState(mod.Sys.NodeState(ctx))"),
            (f"{self.SRC}/gate.go", 31, "}"),
            (f"{self.SRC}/config.go", 37, "Gate lists the ops a session may call"),
            (f"{self.SRC}/config.go", 52, "}"),
            (f"{self.SRC}/config.go", 94, "Gate: Gate{"),
            (f"{self.SRC}/config.go", 117, '"nodes.resolve_endpoints",'),
            (f"{self.SRC}/config.go", 118, '"crypto.register_signer",'),
            (f"{self.SRC}/config.go", 122, "},"),
            ("mod/user/src/authorize_user_or_node.go", 14, "within apphost's gate"),
            ("mod/user/src/authorize_user_or_node.go", 15, "a signed contract"),
            ("mod/user/src/authorize_user_or_node.go", 26, "authorizeUserOrNode"),
            ("mod/user/src/authorize_user_or_node.go", 30, "mod.node.Identity()"),
            ("mod/user/src/authorize_user_or_node.go", 31, "}"),
            ("mod/user/src/authorize_serve_apps.go", 16, "AuthorizeServeApps"),
            ("core/router.go", 47, "q.Caller == nil"),
            ("core/router.go", 48, "q.Caller = r.node.identity"),
            ("core/router.go", 49, "}"),
            (f"{self.SRC}/op_hosts.go", 32, "OriginNetwork"),
            (f"{self.SRC}/op_hosts.go", 38, "SeeSwarmAction"),
            (f"{self.SRC}/op_register.go", 192, "func (mod *Module) selfApprovedApp("),
            (f"{self.SRC}/op_register.go", 194, "if !mod.Auth.Authorize(ctx, approve) {"),
            (f"{self.SRC}/op_register.go", 196, "}"),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 18,
             "OpWithdrawHostedApp takes back, on this node, every hosted_app contract"),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 19, "issued to an app or a mailbox"),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 22, "queries."),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 35, "OriginNetwork"),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 39, admin),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 41, "}"),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 48,
             "mod.Auth.WithdrawContractsTo(identity, &apphost.HostedAppAction{})"),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 54, '"hosted_app contract not found"'),
            (f"{self.SRC}/op_withdraw_hosted_app.go", 55, "}"),
            (f"{self.SRC}/op_hold_object.go", 36, "StoreObjectsAction"),
            (f"{self.SRC}/op_hold_object.go", 37, "auth.ErrNotPermitted"),
        )
        for path, number, fragment in cites:
            with self.subTest(citation=f"{path}:{number}"):
                try:
                    line = reference.cited_line(reference.ASTRALD, path, number)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)


class RegisterCitationTest(unittest.TestCase):
    """Every `path:line` the register prose cites: astral-go's at `8bfa2352`,
    where the register request is read, and astrald's at the pin."""

    SRC = "mod/apphost/src"

    def test_every_anchor_lands_on_its_claim(self):
        go = REGISTER_GO_REV
        cites = (
            (reference.ASTRAL_GO, None, "astral/string_types.go", 25, "if len(s) > 1<<8-1"),
            # What a registration gives the app, and the nonce it presents.
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 22,
             "Register provisions a fresh guest identity end to end: once the"),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 24,
             "identity's RelayFor contract to the node"),
            # What a registration gives the app from astral-go `9fb021e` on.
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, "api/apphost/client/register.go", 22,
             "Register provisions a fresh guest identity end to end: once the"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, "api/apphost/client/register.go", 24,
             "identity its hosted_app contract, which both sign"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, "api/apphost/register_request.go", 14,
             "request asks for no permits: registration gives the app the host's"),
            (reference.ASTRAL_GO, HOSTED_APP_GO_REV, "api/apphost/register_request.go", 15,
             "hosted_app contract alone"),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 29,
             "Register asks for no permits; an app asks for them with RequestContract."),
            (reference.ASTRAL_GO, go, "api/apphost/client/register.go", 33,
             "nonce argument, so a call after a dropped one re-attaches to the"),
            (reference.ASTRAL_GO, go, "api/apphost/client/client.go", 18,
             "registrant is the nonce every Register and RegisterWith of this client"),
            (reference.ASTRAL_GO, go, "api/apphost/client/client.go", 23,
             "nonce, and an app calls again with the client it called with."),
            (reference.ASTRAL_GO, go, "api/apphost/client/client.go", 38,
             "registrant: rand.Text()"),
            # astral-go main draws a new nonce once a token arrives, and keeps
            # one drawn since.
            (reference.ASTRAL_GO, "91d12dae", "api/apphost/client/register.go", 38,
             "Once a token arrives the client draws a new nonce, so one client"),
            (reference.ASTRAL_GO, "91d12dae", "api/apphost/client/register.go", 41,
             "registering apps at the same time takes a client each."),
            (reference.ASTRAL_GO, "91d12dae", "api/apphost/client/register.go", 76,
             "client.retireNonce(nonce)"),
            (reference.ASTRAL_GO, "91d12dae", "api/apphost/client/client.go", 64,
             "// retireNonce draws a new registrant nonce once the registration that nonce"),
            (reference.ASTRAL_GO, "91d12dae", "api/apphost/client/client.go", 73,
             "if client.registrant == nonce {"),
            (reference.ASTRAL_GO, "91d12dae", "api/apphost/client/client.go", 76, "}"),
            (reference.ASTRALD, None, "core/query_log.go", 14,
             'var secretArgs = map[string]bool{"token": true, "passphrase": true, "nonce": true}'),
            # The VFS switches: astral-go's declaration and what astrald does with them.
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 18,
             "Vfs asks the node to create a VFS for the app"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 20,
             "A nil field means true"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 22, "when Vfs is false."),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 25,
             "Vfs       *astral.Bool"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 26,
             "Evaluator *astral.Bool"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 30,
             "return r.Vfs == nil || bool(*r.Vfs)"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 36,
             "r.RequestsVFS() && (r.Evaluator == nil || bool(*r.Evaluator))"),
            (reference.ASTRAL_GO, go, "api/apphost/register_request.go", 37, "}"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 140,
             "mod.provisionAppVFS(filed, app)"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 142, "}"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 497,
             "provisionAppVFS creates the VFS of a new app when the request r asks for"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 504,
             "why the request and not the call: the approver approved the asks of the"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 512, "if !r.RequestsVFS {"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 518,
             "if !r.RequestsEvaluator {"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 522,
             "mod.VFS.SetEvaluator(app, appEvaluatorEndpoint(app))"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 523, "}"),
            # A node no user has claimed files no request.
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 87,
             "On a node no user has claimed, the op files no request: it mints the app"),
            (reference.ASTRALD, None, f"{self.SRC}/op_register.go", 90,
             "contract to SwarmState."),

        )
        for repo, rev, path, number, fragment in cites:
            with self.subTest(citation=f"{path}:{number}@{rev or 'pin'}"):
                try:
                    line = reference.cited_line(repo, path, number, rev)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(fragment, line)


class ModulePatternTest(ApphostCase):
    """One base class, one shape-violation message, one type sweep."""

    @bounded()
    async def test_the_two_module_clients_share_one_expect(self):
        from astral.api.base import ModuleClient
        from astral.api.dir import Dir

        self.assertIs(Apphost._expect, Dir._expect)
        self.assertIs(Apphost._expect, ModuleClient._expect)
        self.assertTrue(issubclass(Apphost, ModuleClient))
        self.assertTrue(issubclass(Dir, ModuleClient))

        async with MockApphost() as mock:
            client = await self.client(mock)
            for api in (Apphost(client), Dir(client)):
                with self.subTest(module=type(api).__name__):
                    self.assertIs(api.client, client)
                    self.assertIn(type(api).__name__, repr(api))
                    with self.assertRaises(ProtocolError) as caught:
                        api._expect(Ack(), Identity, "op")
                    self.assertEqual(
                        str(caught.exception), "op: expected 'identity', got 'ack'"
                    )

    @bounded()
    async def test_every_module_has_a_type_sweep_and_a_client_property(self):
        """Walked from the directory, not enumerated by hand. Enumerating it by
        hand is what let five modules land with no `Client` property while this
        test and `ModuleClientAttachmentTest` both passed: each named `apphost`
        and `dir` and neither looked at what else was in the package.

        The walk is over the modules that declare **ops**. Design section 0.1
        puts type-only modules in this package on purpose -- excluding a module
        excludes its ops and not its types -- so `exonet` and `endpoints` have
        no client and no property, and `api_walk` decides which is which by what
        a module declares rather than by name.
        """
        import astral.api
        from astral.api.base import ModuleClient

        self.assertEqual(tuple(Apphost.TYPES), tuple(APPHOST_TYPES))
        modules = api_walk.op_modules()
        self.assertGreaterEqual(len(modules), 7, "the walk found nothing to check")
        async with MockApphost() as mock:
            client = await self.client(mock)
            for name in modules:
                with self.subTest(module=name):
                    got = getattr(client, name)
                    self.assertIsInstance(got, ModuleClient)
                    self.assertIs(got, getattr(client, name))
                    # The sweep is the module's own tuple of declared types, and
                    # every name in it is registered by the eager import above.
                    self.assertEqual(
                        tuple(type(got).TYPES),
                        tuple(getattr(astral.api, name).__dict__[
                            f"{name.upper()}_TYPES"
                        ]),
                    )

    @bounded()
    async def test_every_parameter_goes_through_its_declared_spec(self):
        """Design section 5.1 rule 2 names `encode_param(spec, value)` the single
        implementation, and a spec is what makes it one: without one the encoder
        dispatches on the *value*, so `param_text(b'ab')` silently sends `YWI=`
        where `encode_param(Primitive('string8'), b'ab')` raises. `dir.py` used
        it and `apphost.py` never called it once."""
        from astral.api import apphost as mod
        from astral.querystring import param_text

        self.assertEqual(mod._IDENTITY["identity"], Primitive("string8"))
        self.assertEqual(mod._OBJECT_ID["id"], Primitive("object_id.sha256"))
        self.assertEqual(mod._CANCEL["query_id"], Primitive("nonce64"))
        self.assertEqual(mod._REGISTRANT["nonce"], Primitive("string8"))
        # The comma-list encoding is gone.
        for name in ("_REGISTER", "_permits"):
            self.assertFalse(hasattr(mod, name), name)

        # The declaration is what refuses a wrong-typed value. Without it the
        # encoder dispatches on the value and sends base64 for bytes.
        with self.assertRaises(astral.AstralError):
            mod._encode(mod._IDENTITY, {"identity": b"not an identity"})
        self.assertEqual(param_text(b"not an identity"), "bm90IGFuIGlkZW50aXR5")

        # And what the ops actually send is an identity's hex, byte for byte.
        self.assertEqual(
            mod._encode(
                mod._IDENTITY,
                {"identity": FURRY_BOLT.text(), "duration": Duration(5)},
            ),
            {"identity": ID_HEX, "duration": param_text(Duration(5))},
        )

    @bounded()
    async def test_a_float_duration_is_refused_inside_the_hierarchy(self):
        """Every caller who writes `duration=1.5` means seconds, and 1.5
        nanoseconds is a token that expires before the reply arrives."""
        with self.assertRaises(BadArgumentType):
            _duration(1.5)
        with self.assertRaises(TypeError):
            _duration(1.5)
        with self.assertRaises(astral.AstralError):
            _duration(1.5)


if __name__ == "__main__":
    unittest.main()
