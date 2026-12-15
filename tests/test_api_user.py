"""The `user` module client: eleven ops, eight types.

Three tiers in one file, because the same claim is made at each and the three
must agree:

- **Tier A** pins the wire on bytes nodes sent, captured through
  `Client.call_raw` or `Stream.read_bytes`, which hand back the response body
  unframed and so record exactly what the node wrote. From `furry-bolt`: a
  `mod.users.swarm_member` followed by an `eos`. From an unclaimed node at astrald `26bb51d5`: `user.new_node_contract`
  answering the three-permit contract that replaced the four-permit one; the
  op is gone, and the capture stays as the wire evidence of `mod.auth.contract`. From
  an unclaimed isolated astrald built from `5f17900d`: `user.derive_identity`
  and `user.bootstrap` answering the user the BIP-39 test words derive, read
  raw after hand-framed words. From an isolated astrald built from `5b4dde12`
  with the default gate: `user.info` in each of the three node states, and
  `user.bootstrap` called by the manager; they predate `Info.User`, and the
  tests decode them with it appended. `mod.user.info` is also pinned against
  astral-go `9fb021e`'s own output in `INFO_GO_VECTORS`.
- **Tier B** pins the eleven ops against `MockApphost`: the query string each
  one builds, the answer each one accepts, the two body-input ops' frame order
  and their absent terminator, and the guards that keep an empty target from
  reaching a node that would read it as `anyone`.
- **Tier C** runs the read-only ops against a real node. Nothing here mutates:
  `expel`, `introduce`, `bootstrap`, `join` and `adopt` are exercised against the mock alone,
  and so is `derive_identity`.

A node under the live tier is fresh, unclaimed or claimed, and which one is not
this SDK's to choose, so the live tier reads `Info.state` from `user.info`,
which answers in every state, and asserts the refusal an unclaimed node gives
or the decoded object a claimed one does. The unclaimed refusals were verified
on an isolated astrald built from `5f17900d`; the claimed path was last
verified on `furry-bolt`, before astrald `f0f162d0` put an authorizer in front
of every swarm read.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import re
import unittest
from typing import Any, Final

import astral
from astral.api.auth import Contract, Permit, SignedContract
from astral.api.user import (
    AdminSwarmAction,
    BootstrapResult,
    DEFAULT_CONTRACT_VALIDITY,
    DeriveIdentityResult,
    ERR_ALREADY_CLAIMED,
    ERR_INTRODUCE_SELF,
    ERR_JOIN_SELF,
    ERR_NO_ACTIVE_CONTRACT,
    Expulsion,
    Info,
    OP_ADOPT,
    OP_BOOTSTRAP,
    OP_CONTRACT,
    OP_DERIVE_IDENTITY,
    OP_EXPEL,
    OP_INFO,
    OP_INTRODUCE,
    OP_JOIN,
    OP_LIST_EXPELLED,
    OP_LIST_SIBLINGS,
    OP_SWARM_STATUS,
    SeeSwarmAction,
    SignedExpulsion,
    SwarmMember,
    STATE_CLAIMED,
    STATE_FRESH,
    STATE_UNCLAIMED,
    USER_TYPES,
    User,
)
from astral.client import connect
from astral.blueprint import of as blueprint_of
from astral.blueprint import spec_of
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
    ShortRead,
)
from astral.object import Bundle
from astral.objectid import object_id, object_id_of_bytes, preimage
from astral.primitives import Uint64
from astral.querystring import parse
from astral.registry import default_blueprints
from astral.session import Session, flush_cancels
from astral.types import Identity, ObjectID, Time, Zone
from astral.wire import Reader

import live_support
import reference
from astral.api import user as user_module
from mock_apphost import (
    ACK,
    Accept,
    EOS,
    ERROR_MSG,
    FURRY_BOLT,
    FURRY_BOLT_ALIAS,
    MockApphost,
    MockConn,
    QUERY_ACCEPTED,
    RouteQuery,
    bounded,
    error_msg_payload,
    frame,
    socket_fds,
)

# --- what the node sent, captured this session ---------------------------
#
# `Client.call_raw` declares RAW mode client-side and changes no byte of the
# query, so the body it returns is the frame stream exactly as `furry-bolt`
# wrote it: `string8(type) ++ bytes32(payload)` per frame.

LIVE_INFO_FRESH_BODY = bytes.fromhex(
    "0d6d6f642e757365722e696e666f0000000b"          # frame: mod.user.info, 11 B
    "00" "00" "00" "00"                             # NodeAlias, UserAlias, ContractID, Contract
    "056672657368"                                  # State string8 "fresh"
    "00"                                            # Manager absent
)
"""`user.info` from a token-less session on a fresh isolated astrald built from
`5b4dde12`, default gate. One frame, then EOF."""

LIVE_MANAGER = Identity.parse(
    "03831c1b8085669f85e01bc90bc278d718c9b279ec75d0a5aa44c4b06953e19d2f"
)
"""The App identity `apphost.register_manager`, the op `sys.register_manager`
replaces, appointed on that node."""

LIVE_NODE = Identity.parse(
    "032290da2f2f63da5f7a1d320cf0e9cb95185ec5fe8958d39999f55206bdf28192"
)
"""That node's identity, the subject of its claim contract (alias `posh-whack`)."""

LIVE_INFO_UNCLAIMED_BODY = bytes.fromhex(
    "0d6d6f642e757365722e696e666f00000030"          # frame: mod.user.info, 48 B
    "00" "00" "00" "00"
    "09756e636c61696d6564"                          # State "unclaimed"
    "01" "03831c1b8085669f85e01bc90bc278d718c9b279ec75d0a5aa44c4b06953e19d2f"
)
"""`user.info` from a token-less session on the same node after
`apphost.register_manager` appointed `LIVE_MANAGER`."""

LIVE_INFO_CLAIMED_BODY = bytes.fromhex(
    "0d6d6f642e757365722e696e666f000001c0"          # frame: mod.user.info, 448 B
    "0a706f73682d776861636b"                        # NodeAlias "posh-whack"
    "1130326561363238363a3838333266636432"          # UserAlias "02ea6286:8832fcd2"
    "01" "000000000000016c"                         # ContractID present, size 364
    "c790b521dc65108ba308204c24cdd79457b653706615ec2f316f05916c290f77"
    "01"                                            # Contract present
    "01"                                            # SignedContract.Contract present
    "0102ea6286d75732e42ec1204efbb772ecb9016b962e6c0195ba7dd19bd78832fcd2"
    "01032290da2f2f63da5f7a1d320cf0e9cb95185ec5fe8958d39999f55206bdf28192"
    "00000003"                                      # three permits
    "01206d6f642e757365722e737761726d5f6d656d626572736869705f616374696f6e0000"
    "011b6d6f642e757365722e61646d696e5f737761726d5f616374696f6e0001"
    "01196d6f642e757365722e7365655f737761726d5f616374696f6e0001"
    "19549323c0d33653"                              # ExpiresAt
    "010461736e31004830460221008a16824a78bd06a05ad9b316e8ebcb30a98b001caa92"
    "71fdbe4905bebef9ff44022100933f1c53a39b75c361bca3dc31b8222e18b360fdb784"
    "e363825ecd3198fc71b5"                          # IssuerSig, asn1, 72 B
    "010461736e31004630440220274c9dd1164e87ca8fe45c7c8249096698d6b1f9ae00ef"
    "983924ee827d721ef5022003f307862e14ca9817fc741d2d163d6ced7ea268b9fae378"
    "7663d8280aede694"                              # SubjectSig, asn1, 70 B
    "07636c61696d6564"                              # State "claimed"
    "01" "03831c1b8085669f85e01bc90bc278d718c9b279ec75d0a5aa44c4b06953e19d2f"
)
"""`user.info` from a token-less session on the same node after the manager
claimed it with `user.bootstrap` (`LIVE_MANAGER_BOOTSTRAP_BODY`). A token-less
caller is the node, which passes `mod.user.see_swarm_action`; the manager's own
token was answered `not permitted` there."""

LIVE_MANAGER_BOOTSTRAP_BODY = bytes.fromhex(
    "196d6f642e757365722e626f6f7473747261705f726573756c7400000045"  # frame, 69 B
    "01"                                                            # Identity present
    "02ea6286d75732e42ec1204efbb772ecb9016b962e6c0195ba7dd19bd78832fcd2"
    "0000"                                                          # Mnemonic, empty
    "20"                                                            # Token, 32 B
    "43346e33617639516a6a615a5267476c5a37545f4831614b396c386153523755"
)
"""`user.bootstrap` with `BOOTSTRAP_WORDS` on the body, sent with
`LIVE_MANAGER`'s App token on the unclaimed node at `5b4dde12` and read with
`Stream.read_bytes` after a hand-framed `string16`. The node admits the manager
as a claiming caller; the token in the answer is the user's, from a node that
is gone."""

LIVE_INFO_NODE_BLUEPRINT = (
    "000d6d6f642e757365722e696e666f000000060100094e6f6465416c6961731f61737472"
    "616c2e626c75657072696e742e7072696d69746976655f737065630007737472696e6738"
    "01000955736572416c6961731f61737472616c2e626c75657072696e742e7072696d6974"
    "6976655f737065630007737472696e673801000a436f6e747261637449441961737472616c"
    "2e626c75657072696e742e7074725f7370656300106f626a6563745f69642e7368613235"
    "36010008436f6e74726163741961737472616c2e626c75657072696e742e7074725f7370"
    "656300186d6f642e617574682e7369676e65645f636f6e74726163740100055374617465"
    "1f61737472616c2e626c75657072696e742e7072696d69746976655f7370656300077374"
    "72696e67380100074d616e616765721961737472616c2e626c75657072696e742e707472"
    "5f7370656300086964656e746974790000"
)
"""The `astral.blueprint` payload `objects.get_blueprint?type=mod.user.info`
answered on that node, identical to `astral.BlueprintOf` at astral-go
`2481dd7a`."""

# Name -> (value, payload hex, JSON, text line, ObjectID), each string astral-go
# `9fb021e`'s output for the Go struct literal the value mirrors, from a program
# linked against it printing `hex.EncodeToString` of what `WriteTo` wrote,
# `json.Marshal` of the value, the line `channel.TextSender` wrote, and
# `astral.ResolveObjectID`. The program read each payload of the earlier
# generation (astral-go `2481dd7a`'s output; `info_claimed` astral-go
# `12592999`'s, read back by `91639546`) into a struct of `Info`'s six older
# fields, wrote that struct's payload, text line and ObjectID back byte for
# byte, then wrote the four forms of a `user.Info` with the same six fields
# and `User`: nil, save `info_claimed`'s, which is its contract's issuer.
# `info_claimed`'s source was `furry-bolt`'s claimed `user.info` with the
# permits replaced by one neutral `mod.objects.read_object_action`, both
# signatures dropped and `ContractID` set to the edited contract's ID. The
# contract is unsigned, so it pins the codec, not an authorization; its manager
# is the secp256k1 base point.
INFO_GO_VECTORS: dict[str, tuple[str, str, str, str]] = {
    "info_fresh": (
        "000000000566726573680000",
        '{"NodeAlias":"","UserAlias":"","ContractID":null,"Contract":null,'
        '"State":"fresh","Manager":null,"User":null}',
        "#[mod.user.info]:AAAAAAVmcmVzaAAA",
        "data1b7ay943wnti6uhxghcndac5d1ouud6ftnwxqhggefkbqmnwbkd39e",
    ),
    "info_unclaimed": (
        "0000000009756e636c61696d6564010279be667ef9dcbbac55a06295ce870b07029bfc"
        "db2dce28d959f2815b16f8179800",
        '{"NodeAlias":"","UserAlias":"","ContractID":null,"Contract":null,'
        '"State":"unclaimed","Manager":"0279be667ef9dcbbac55a06295ce870b07029bf'
        'cdb2dce28d959f2815b16f81798","User":null}',
        "#[mod.user.info]:AAAAAAl1bmNsYWltZWQBAnm+Zn753LusVaBilc6HCwcCm/zbLc4o2Vny"
        "gVsW+BeYAA==",
        "data1rgzdnwkofxey68isjg1x36acx7hrttbgyoihwcxwm17m5mgfe8qw5",
    ),
    "info_claimed": (
        "0a66757272792d626f6c741130336134303239303a3833396639343164010000000000"
        "000093cdfed05f351ef8489e0cb26860667cc2f8baa643ef0450c155d861959b21ca02"
        "01010103a40290fa01b9127b06f3dd990219939274e2e61afab7445f608ad652839f94"
        "1d0103b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"
        "00000001011e6d6f642e6f626a656374732e726561645f6f626a6563745f616374696f"
        "6e00011935f826fb049d7400000007636c61696d6564010279be667ef9dcbbac55a062"
        "95ce870b07029bfcdb2dce28d959f2815b16f817980103a40290fa01b9127b06f3dd99"
        "0219939274e2e61afab7445f608ad652839f941d",
        '{"NodeAlias":"furry-bolt","UserAlias":"03a40290:839f941d","ContractID":"'
        'data1j8ux64bxuk8zajnxy3cuecbu83ozazkur85arkdyimsdb1sp1d1on","Contract":{'
        '"Contract":{"ExpiresAt":"2027-07-26T19:41:11.017692532Z","Issuer":"03a4'
        '0290fa01b9127b06f3dd990219939274e2e61afab7445f608ad652839f941d","Permits'
        '":[{"Action":"mod.objects.read_object_action","Constraints":null,"Delega'
        'tion":1}],"RequestID":null,"Subject":"03b2704948bb2e4603ccb1bcd5f01f5df9'
        'aa52cbf94b6b54a3978df81185bd7ae1"},"IssuerSig":null,"SubjectSig":null},"'
        'State":"claimed","Manager":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2d'
        'ce28d959f2815b16f81798","User":"03a40290fa01b9127b06f3dd990219939274e2e6'
        '1afab7445f608ad652839f941d"}',
        "#[mod.user.info]:CmZ1cnJ5LWJvbHQRMDNhNDAyOTA6ODM5Zjk0MWQBAAAAAAAAAJPN/tBfNR7"
        "4SJ4MsmhgZnzC+LqmQ+8EUMFV2GGVmyHKAgEBAQOkApD6AbkSewbz3ZkCGZOSdOLmGvq3RF9gitZ"
        "Sg5+UHQEDsnBJSLsuRgPMsbzV8B9d+apSy/lLa1Sjl434EYW9euEAAAABAR5tb2Qub2JqZWN0cy5"
        "yZWFkX29iamVjdF9hY3Rpb24AARk1+Cb7BJ10AAAAB2NsYWltZWQBAnm+Zn753LusVaBilc6HCwc"
        "Cm/zbLc4o2VnygVsW+BeYAQOkApD6AbkSewbz3ZkCGZOSdOLmGvq3RF9gitZSg5+UHQ==",
        "data1tsprkuwpooo4n5f68kxybzorrfjdr77potjz7hbdas64tokyg8qdg",
    ),
    "info_zero": (
        "00000000000000",
        '{"NodeAlias":"","UserAlias":"","ContractID":null,"Contract":null,'
        '"State":"","Manager":null,"User":null}',
        "#[mod.user.info]:AAAAAAAAAA==",
        "data1b1fn3o9xqzwcfywfo535apiqewdfes4jtkejx3hmka8q9519othp5",
    ),
}

GO_INFO_BLUEPRINT = (
    "000d6d6f642e757365722e696e666f000000070100094e6f6465416c6961731f61737472"
    "616c2e626c75657072696e742e7072696d69746976655f737065630007737472696e6738"
    "01000955736572416c6961731f61737472616c2e626c75657072696e742e7072696d6974"
    "6976655f737065630007737472696e673801000a436f6e747261637449441961737472616c"
    "2e626c75657072696e742e7074725f7370656300106f626a6563745f69642e7368613235"
    "36010008436f6e74726163741961737472616c2e626c75657072696e742e7074725f7370"
    "656300186d6f642e617574682e7369676e65645f636f6e74726163740100055374617465"
    "1f61737472616c2e626c75657072696e742e7072696d69746976655f7370656300077374"
    "72696e67380100074d616e616765721961737472616c2e626c75657072696e742e707472"
    "5f7370656300086964656e74697479010004557365721961737472616c2e626c75657072"
    "696e742e7074725f7370656300086964656e746974790000"
)
"""The payload of `astral.BlueprintOf(&user.Info{})` at astral-go `9fb021e`,
written by the same program: `LIVE_INFO_NODE_BLUEPRINT`'s six fields, then
`User`."""

LIVE_NEW_NODE_CONTRACT_BODY = bytes.fromhex(
    "116d6f642e617574682e636f6e7472616374000000b0"  # frame: mod.auth.contract, 176 B
    "0103e36d19acbf320a4ff82313521ce23f78334ad435e6a9bb64ab8cf309a76a675b"  # Issuer
    "0103e36d19acbf320a4ff82313521ce23f78334ad435e6a9bb64ab8cf309a76a675b"  # Subject
    "00000003"                                      # three permits
    "01206d6f642e757365722e737761726d5f6d656d626572736869705f616374696f6e0000"
    "011b6d6f642e757365722e61646d696e5f737761726d5f616374696f6e0001"
    "01196d6f642e757365722e7365655f737761726d5f616374696f6e0001"
    "1945d65912793c2a"                              # ExpiresAt
)
"""`user.new_node_contract?user=<node>` on an unclaimed node at astrald
`26bb51d5`, captured the same way. `user` is named because an unclaimed node has
no user to default to; the node named itself, so issuer and subject are one.
The op is gone from the chain's tip; the capture is kept as the wire evidence of
`mod.auth.contract`, which `LiveCaptureTest` decodes."""



LIVE_SWARM_STATUS_BODY = bytes.fromhex(
    "166d6f642e75736572732e737761726d5f6d656d6265720000002e"   # frame, 46 B
    "0103b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"
    "0a66757272792d626f6c74"                                    # Alias
    "00"                                                        # Linked = false
    "03656f7300000000"                                          # eos
)

BOOTSTRAP_WORDS = " ".join(["abandon"] * 11 + ["about"])
"""The first BIP-39 test vector's mnemonic: a valid checksum, and public."""

BOOTSTRAP_USER = Identity.parse(
    "02ea6286d75732e42ec1204efbb772ecb9016b962e6c0195ba7dd19bd78832fcd2"
)
"""The user `BOOTSTRAP_WORDS` derive along `m/1791'/0'/0'/0/0` with no
passphrase. Verified on an isolated astrald built from `5f17900d`:
`user.derive_identity` answered it, and `user.bootstrap` claimed an unclaimed
node for it (`LIVE_DERIVE_BODY`, `LIVE_BOOTSTRAP_BODY`)."""

LIVE_BOOTSTRAP_BODY = bytes.fromhex(
    "196d6f642e757365722e626f6f7473747261705f726573756c7400000045"  # frame, 69 B
    "01"                                                            # Identity present
    "02ea6286d75732e42ec1204efbb772ecb9016b962e6c0195ba7dd19bd78832fcd2"
    "0000"                                                          # Mnemonic, empty
    "20"                                                            # Token, 32 B
    "66464a4f574c4f746a4a656261464c54696c755039503331457451703965536f"
)
"""`user.bootstrap` with `BOOTSTRAP_WORDS` on the body, from a token-less
session on an unclaimed isolated astrald built from `5f17900d`, read with
`Stream.read_bytes` after a hand-framed `string16`. One frame, then EOF and no
`eos`; `Mnemonic` is empty because the caller sent the words, and `Token` is the
token that node issued for the user (the node is gone, and the token with it)."""

LIVE_BOOTSTRAP_TOKEN = "fFJOWLOtjJebaFLTiluP9P31EtQp9eSo"

LIVE_DERIVE_BODY = bytes.fromhex(
    "1f6d6f642e757365722e6465726976655f6964656e746974795f726573756c7400000024"
    "01"                                                            # Identity present
    "02ea6286d75732e42ec1204efbb772ecb9016b962e6c0195ba7dd19bd78832fcd2"
    "0000"                                                          # Mnemonic, empty
)
"""`user.derive_identity` with `BOOTSTRAP_WORDS` on the body, captured the same
way on the same node before the claim."""

USER_ID = Identity.parse(
    "03a40290fa01b9127b06f3dd990219939274e2e61afab7445f608ad652839f941d"
)
"""The user `furry-bolt` belongs to, read out of the captured contract."""

OTHER = Identity.parse(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)

ACK_FRAME = (ACK, b"")


def frames_of(body: bytes) -> list[tuple[str, bytes]]:
    """Split a captured response body into its `(type, payload)` frames."""
    reader = Reader(body)
    out: list[tuple[str, bytes]] = []
    while reader.remaining:
        type_name = reader.string8()
        out.append((type_name, reader.raw(reader.uint32())))
    return out


def with_nil_request_id(body: bytes, expires_at: str) -> bytes:
    """One captured frame as astral-go `91639546` writes the same value.

    The captures predate `RequestID`, which astral-go `91639546` appends to
    `auth.Contract` after `ExpiresAt` (`api/auth/contract.go:35` there), so
    they no longer decode. A nil pointer is one `0x00`, so the derived form is
    the capture with that byte after the contract's `ExpiresAt` and a frame
    length one greater. It is derived, not captured: the signatures and the
    node's `ContractID` still cover the bytes the node wrote.
    """
    (type_name, payload), = frames_of(body)
    stamp = bytes.fromhex(expires_at)
    if payload.count(stamp) != 1:  # pragma: no cover -- a fixture error
        raise ValueError("ExpiresAt is not unique in the payload")
    at = payload.index(stamp) + len(stamp)
    payload = payload[:at] + b"\x00" + payload[at:]
    name = type_name.encode()
    return bytes([len(name)]) + name + len(payload).to_bytes(4, "big") + payload


def with_user(body: bytes, user: Identity | None) -> bytes:
    """One captured `user.info` frame as astral-go `9fb021e` writes it.

    The captures predate `User`, which astral-go `9fb021e` appends to
    `user.Info` after `Manager` (`api/user/info.go:49` there), so they no
    longer decode. The derived form is the capture with `User`'s nil flag, or
    its presence byte and identity, after the payload and a frame length that
    much greater. It is derived, not captured.
    """
    (type_name, payload), = frames_of(body)
    payload += b"\x00" if user is None else b"\x01" + user.key
    name = type_name.encode()
    return bytes([len(name)]) + name + len(payload).to_bytes(4, "big") + payload


INFO_FRESH_BODY = with_user(LIVE_INFO_FRESH_BODY, None)
"""`LIVE_INFO_FRESH_BODY` with a nil `User`."""

INFO_UNCLAIMED_BODY = with_user(LIVE_INFO_UNCLAIMED_BODY, None)
"""`LIVE_INFO_UNCLAIMED_BODY` with a nil `User`."""

INFO_CLAIMED_BODY = with_user(
    with_nil_request_id(LIVE_INFO_CLAIMED_BODY, "19549323c0d33653"), BOOTSTRAP_USER
)
"""`LIVE_INFO_CLAIMED_BODY` with the contract's nil `RequestID` and with
`User`, the user the node's contract names as its issuer."""

NEW_NODE_CONTRACT_BODY = with_nil_request_id(
    LIVE_NEW_NODE_CONTRACT_BODY, "1945d65912793c2a"
)
"""`LIVE_NEW_NODE_CONTRACT_BODY` with its nil `RequestID`."""

MEMBER_ACTION = "mod.user.member_action"
"""The one permit of a Membership, which astral-go `9fb021e`'s `NewMembership`
writes (`api/user/membership.go:21` there). The tiers and their three permits
are gone there."""

GO_MEMBERSHIP_PAYLOAD = bytes.fromhex(
    "0103e36d19acbf320a4ff82313521ce23f78334ad435e6a9bb64ab8cf309a76a675b"  # Issuer
    "0103e36d19acbf320a4ff82313521ce23f78334ad435e6a9bb64ab8cf309a76a675b"  # Subject
    "00000001"                                      # one permit
    "01166d6f642e757365722e6d656d6265725f616374696f6e0000"
    "1945d65912793c2a"                              # ExpiresAt
    "00"                                            # RequestID nil
)
"""`mod.auth.contract` payload that astral-go `9fb021e` wrote for
`user.NewMembershipUntil(id, id, nil, e)`, with `e`
`LIVE_NEW_NODE_CONTRACT_BODY`'s `ExpiresAt`: the shape of the membership
astrald `9d90aaea`'s `user.new_node_contract` made
(`mod/user/src/op_new_node_contract.go`), with the Membership permit in place of
that revision's tier permit. astral-go `951d5dbd` wrote the same bytes but for
the permit `mod.user.privileged_action`."""


def frame_error(message: str) -> tuple[str, bytes]:
    """An in-stream `error_message`, which is a different channel from
    `mod.apphost.error_msg` and never merged with it."""
    return ("error_message", len(message).to_bytes(2, "big") + message.encode())


def an_expulsion() -> Expulsion:
    return Expulsion(
        issuer=USER_ID, subject=OTHER, expelled_at=Time.parse("2026-01-01T00:00:00Z")
    )


def a_signature(scheme: str = "asn1", data: bytes = b"\x30\x06") -> object:
    """One `mod.crypto.signature`, built through the registry by wire name.

    `astral.api.user` reaches the class by import, this file by name: the
    declaration's coupling is `Ptr("mod.crypto.signature")` through the
    registry, and addressing the fields by their wire names is what the codec
    does.
    """
    value = default_blueprints().new("mod.crypto.signature")
    attrs = {f.wire_name: f.attr for f in type(value).FIELDS}
    setattr(value, attrs["Scheme"], scheme)
    setattr(value, attrs["Data"], data)
    return value


def a_contract() -> Contract:
    return Contract(
        issuer=USER_ID,
        subject=FURRY_BOLT,
        permits=[Permit(action=MEMBER_ACTION, delegation=0)],
        expires_at=Time.parse("2030-01-01T00:00:00Z"),
    )


def a_signed_contract() -> SignedContract:
    return SignedContract(
        contract=a_contract(), issuer_sig=a_signature(), subject_sig=a_signature()
    )


# --- Tier A: the wire, on the bytes the node sent ------------------------


class LiveCaptureTest(unittest.TestCase):
    """The captures, decoded and re-encoded."""

    def test_the_bootstrap_frame_decodes_to_the_derived_user(self):
        (type_name, payload), = frames_of(LIVE_BOOTSTRAP_BODY)
        self.assertEqual(type_name, BootstrapResult.ASTRAL_TYPE)
        result = BootstrapResult.read_payload(object_reader(payload))
        self.assertEqual(result.identity, BOOTSTRAP_USER)
        self.assertEqual(result.mnemonic, "")
        self.assertEqual(result.token, LIVE_BOOTSTRAP_TOKEN)
        self.assertEqual(payload_bytes(result), payload)

    def test_the_derive_frame_decodes_to_the_same_user(self):
        (type_name, payload), = frames_of(LIVE_DERIVE_BODY)
        self.assertEqual(type_name, DeriveIdentityResult.ASTRAL_TYPE)
        result = DeriveIdentityResult.read_payload(object_reader(payload))
        self.assertEqual(result.identity, BOOTSTRAP_USER)
        self.assertEqual(result.mnemonic, "")
        self.assertEqual(payload_bytes(result), payload)

    def info(self, body: bytes) -> tuple[Info, bytes]:
        (type_name, payload), = frames_of(body)
        self.assertEqual(type_name, Info.ASTRAL_TYPE)
        return Info.read_payload(object_reader(payload)), payload

    def test_a_fresh_node_answers_its_state_and_nothing_else(self):
        info, payload = self.info(INFO_FRESH_BODY)
        self.assertEqual(info, Info(state=STATE_FRESH))
        self.assertIsNone(info.manager)
        self.assertIsNone(info.contract)
        self.assertIsNone(info.user)
        self.assertIsNone(info.user_id)
        self.assertEqual(payload_bytes(info), payload)
        self.assertEqual(payload.hex(), INFO_GO_VECTORS["info_fresh"][0])

    def test_an_unclaimed_node_answers_its_state_and_its_manager(self):
        info, payload = self.info(INFO_UNCLAIMED_BODY)
        self.assertEqual(info, Info(state=STATE_UNCLAIMED, manager=LIVE_MANAGER))
        self.assertEqual(payload_bytes(info), payload)

    def test_the_captures_without_user_are_refused(self):
        """Each capture stops where `User`'s presence byte belongs, so it does
        not decode, as astral-go `9fb021e` reads it as a truncated frame."""
        for body in (LIVE_INFO_FRESH_BODY, LIVE_INFO_UNCLAIMED_BODY):
            with self.subTest(body=body[-8:].hex()):
                (_, payload), = frames_of(body)
                with self.assertRaises(ShortRead):
                    Info.read_payload(object_reader(payload))

    def test_the_claimed_info_frame_decodes_to_a_typed_info(self):
        info, _ = self.info(INFO_CLAIMED_BODY)
        self.assertEqual(info.state, STATE_CLAIMED)
        self.assertEqual(info.manager, LIVE_MANAGER)
        self.assertEqual(info.node_alias, "posh-whack")
        # astrald's DisplayName falls back to a short form for an identity the
        # directory has no alias for, so the user's "alias" is not a name.
        self.assertEqual(info.user_alias, "02ea6286:8832fcd2")
        self.assertEqual(info.user, BOOTSTRAP_USER)
        self.assertEqual(info.user_id, BOOTSTRAP_USER)
        self.assertEqual(info.node_id, LIVE_NODE)

    def test_the_user_is_user_and_not_the_contract_s_issuer(self):
        """On a node a ManageSwarm holder brought in, the holder issued the
        Membership; `user_id` reads `User`, which names the swarm user."""
        info, _ = self.info(INFO_CLAIMED_BODY)
        held = dataclasses.replace(info, user=OTHER)
        self.assertEqual(held.contract.contract.issuer, BOOTSTRAP_USER)
        self.assertEqual(held.user_id, OTHER)
        self.assertIsNone(dataclasses.replace(info, user=None).user_id)

    def test_the_claimed_info_payload_re_encodes_to_the_bytes_it_arrived_as(self):
        """Decode then encode is the identity over the whole nested graph: an
        `Info`, a `SignedContract`, a `Contract`, three `Permit` elements each
        with its own presence byte, two `Signature` pointers, then `State`, the
        `Manager` pointer and the `User` pointer."""
        info, payload = self.info(INFO_CLAIMED_BODY)
        self.assertEqual(payload_bytes(info), payload)

    def test_the_node_s_contract_id_is_the_id_this_sdk_computes(self):
        """`ContractID` is `astral.ResolveObjectID(contract)` on the node, over
        the contract as it wrote it, without `RequestID`. The SDK hashing the
        same bytes gets the same 40, and the contract it encodes today, nil
        `RequestID` included, has another ID: the field is in the hash."""
        info, _ = self.info(INFO_CLAIMED_BODY)
        stamp = bytes.fromhex("19549323c0d33653")
        current = payload_bytes(info.contract)
        captured = current.replace(stamp + b"\x00", stamp, 1)
        self.assertEqual(
            object_id_of_bytes(preimage(SignedContract.ASTRAL_TYPE, captured)),
            info.contract_id,
        )
        self.assertNotEqual(object_id(info.contract), info.contract_id)

    def test_the_captured_contract_is_fully_signed(self):
        info, _ = self.info(INFO_CLAIMED_BODY)
        self.assertIsNone(info.contract.contract.request_id)
        self.assertTrue(info.contract.fully_signed)

    def test_the_manager_s_bootstrap_frame_decodes_to_the_derived_user(self):
        """The manager is a claiming caller at the pin: its App token claimed
        the node for the user the test words derive."""
        (type_name, payload), = frames_of(LIVE_MANAGER_BOOTSTRAP_BODY)
        self.assertEqual(type_name, BootstrapResult.ASTRAL_TYPE)
        result = BootstrapResult.read_payload(object_reader(payload))
        self.assertEqual(result.identity, BOOTSTRAP_USER)
        self.assertEqual(result.mnemonic, "")
        self.assertEqual(len(result.token), 32)
        self.assertEqual(payload_bytes(result), payload)

    def test_the_pre_request_id_contract_capture_is_refused(self):
        """The capture stops where `RequestID`'s nil flag belongs."""
        (_, payload), = frames_of(LIVE_NEW_NODE_CONTRACT_BODY)
        with self.assertRaises(ShortRead):
            Contract.read_payload(object_reader(payload))

    def test_the_captured_new_node_contract_frame_re_encodes(self):
        (type_name, payload), = frames_of(NEW_NODE_CONTRACT_BODY)
        self.assertEqual(type_name, Contract.ASTRAL_TYPE)
        contract = Contract.read_payload(object_reader(payload))
        self.assertEqual(contract.issuer, contract.subject)
        self.assertEqual(payload_bytes(contract), payload)

    def test_the_go_membership_is_one_member_permit(self):
        """The shape astrald `9d90aaea`'s `user.new_node_contract` answers:
        one permit, not delegable, no `RequestID`; the permit is the
        Membership's."""
        contract = Contract.read_payload(object_reader(GO_MEMBERSHIP_PAYLOAD))
        self.assertEqual(
            [(p.action, p.delegation) for p in contract.permits],
            [(MEMBER_ACTION, 0)],
        )
        self.assertIsNone(contract.request_id)
        self.assertEqual(payload_bytes(contract), GO_MEMBERSHIP_PAYLOAD)

    def test_the_swarm_status_capture_is_one_member_then_an_eos(self):
        got = frames_of(LIVE_SWARM_STATUS_BODY)
        self.assertEqual([name for name, _ in got], [SwarmMember.ASTRAL_TYPE, EOS])
        member = SwarmMember.read_payload(object_reader(got[0][1]))
        self.assertEqual(member.identity, FURRY_BOLT)
        self.assertEqual(member.alias, FURRY_BOLT_ALIAS)
        # A node is not linked to itself: `Nodes.IsLinked` is liveness of a
        # link, and there is no link to the local node.
        self.assertIs(member.linked, False)
        self.assertEqual(payload_bytes(member), got[0][1])


class RoundTripTest(unittest.TestCase):
    """The types no live op on this node populates, round-tripped synthetically.

    `furry-bolt` has expelled nobody, so `signed_expulsion` has no capture. Their field order is the node's own,
    read from `objects.get_blueprint` this session, and is asserted against the
    declaration in `BlueprintParityTest`.
    """

    def assert_round_trips(self, value: object) -> None:
        payload = payload_bytes(value)
        again = type(value).read_payload(object_reader(payload))
        self.assertEqual(again, value)
        self.assertEqual(payload_bytes(again), payload)

    def test_an_expulsion_round_trips(self):
        self.assert_round_trips(an_expulsion())

    def test_expulsion_request_id_roundtrips(self):
        """A set `request_id` reads back as itself, inside the signed form too,
        and costs its flag and 40 bytes over the nil one."""
        request = ObjectID(size=128, hash=hashlib.sha256(b"expel request").digest())
        expulsion = an_expulsion()
        expulsion.request_id = request
        self.assert_round_trips(expulsion)
        signed = SignedExpulsion(expulsion=expulsion, issuer_sig=a_signature())
        self.assert_round_trips(signed)
        again = SignedExpulsion.read_payload(object_reader(payload_bytes(signed)))
        self.assertEqual(again.expulsion.request_id, request)
        self.assertEqual(
            len(payload_bytes(expulsion)), len(payload_bytes(an_expulsion())) + 40
        )

    def test_a_signed_expulsion_round_trips(self):
        self.assert_round_trips(
            SignedExpulsion(expulsion=an_expulsion(), issuer_sig=a_signature())
        )

    def test_an_absent_expulsion_body_is_one_nil_byte(self):
        self.assertEqual(
            payload_bytes(SignedExpulsion(expulsion=None, issuer_sig=None)), b"\x00\x00"
        )

    def test_a_bootstrap_result_round_trips(self):
        self.assert_round_trips(
            BootstrapResult(
                identity=BOOTSTRAP_USER, mnemonic=BOOTSTRAP_WORDS, token=LIVE_BOOTSTRAP_TOKEN
            )
        )

    def test_a_bootstrap_result_s_zero_value_is_the_node_s(self):
        """`objects.new?type=mod.user.bootstrap_result` on an isolated astrald
        built from `5f17900d` answered `00000000`: one nil flag, an empty
        `string16` and an empty `string8`."""
        self.assertEqual(payload_bytes(BootstrapResult()).hex(), "00000000")
        self.assertEqual(
            jsoncodec.marshal(BootstrapResult()),
            json.loads('{"Identity":null,"Mnemonic":"","Token":""}'),
        )

    def test_a_bootstrap_result_s_repr_never_shows_the_words_or_the_token(self):
        result = BootstrapResult(
            identity=BOOTSTRAP_USER, mnemonic=BOOTSTRAP_WORDS, token=LIVE_BOOTSTRAP_TOKEN
        )
        self.assertNotIn("abandon", repr(result))
        self.assertNotIn(LIVE_BOOTSTRAP_TOKEN, repr(result))
        self.assertIn("<12 words>", repr(result))
        self.assertIn("token=<set>", repr(result))
        self.assertIn("<0 words>", repr(BootstrapResult()))
        self.assertIn("token=<empty>", repr(BootstrapResult()))

    def test_a_derive_identity_result_s_zero_value_is_the_node_s(self):
        """`objects.new?type=mod.user.derive_identity_result` on the same node
        answered `000000`: one nil flag and an empty `string16`."""
        self.assertEqual(payload_bytes(DeriveIdentityResult()).hex(), "000000")

    def test_a_derive_identity_result_s_repr_never_shows_the_words(self):
        result = DeriveIdentityResult(identity=BOOTSTRAP_USER, mnemonic=BOOTSTRAP_WORDS)
        self.assertNotIn("abandon", repr(result))
        self.assertIn("<12 words>", repr(result))

    def test_every_zero_value_round_trips(self):
        for kind in USER_TYPES:
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assert_round_trips(kind())


class InfoGoVectorTest(unittest.TestCase):
    """`mod.user.info` against astral-go `9fb021e`'s own output, every form."""

    def value(self, name: str) -> Info:
        payload = INFO_GO_VECTORS[name][0]
        return Info.read_payload(object_reader(bytes.fromhex(payload)))

    def test_the_go_bytes_decode_and_re_encode(self):
        for name, (payload, _, _, _) in INFO_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(payload_bytes(self.value(name)).hex(), payload)

    def test_the_decoded_values_are_the_go_struct_literals(self):
        manager = Identity.parse(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        )
        self.assertEqual(self.value("info_fresh"), Info(state=STATE_FRESH))
        self.assertEqual(
            self.value("info_unclaimed"), Info(state=STATE_UNCLAIMED, manager=manager)
        )
        self.assertEqual(self.value("info_zero"), Info())
        claimed = self.value("info_claimed")
        self.assertEqual((claimed.state, claimed.manager), (STATE_CLAIMED, manager))
        self.assertEqual(claimed.node_alias, FURRY_BOLT_ALIAS)
        self.assertIsNone(claimed.contract.contract.request_id)
        self.assertEqual(claimed.user, USER_ID)
        self.assertEqual(claimed.user_id, claimed.contract.contract.issuer)

    def test_state_manager_and_user_follow_the_four_older_fields(self):
        """Appended in Go field order: the claimed payload is the four older
        fields' bytes, then `string8(state)`, then the manager's presence byte
        and its 33 bytes, then the user's."""
        payload = bytes.fromhex(INFO_GO_VECTORS["info_claimed"][0])
        claimed = self.value("info_claimed")
        head = payload_bytes(
            Info(
                node_alias=claimed.node_alias,
                user_alias=claimed.user_alias,
                contract_id=claimed.contract_id,
                contract=claimed.contract,
            )
        )
        self.assertEqual(head[-3:], b"\x00\x00\x00", "zero State, nil Manager and User")
        tail = b"\x07claimed\x01" + claimed.manager.key + b"\x01" + claimed.user.key
        self.assertEqual(payload, head[:-3] + tail)

    def test_the_go_json_decodes_and_the_sdk_marshals_it(self):
        for name, (_, go_json, _, _) in INFO_GO_VECTORS.items():
            with self.subTest(vector=name):
                value = self.value(name)
                self.assertEqual(
                    jsoncodec.unmarshal(Info.ASTRAL_TYPE, json.loads(go_json)), value
                )
                self.assertEqual(jsoncodec.marshal(value), json.loads(go_json))

    def test_the_text_line_is_the_go_line_both_ways(self):
        for name, (_, _, line, _) in INFO_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(text_encode(self.value(name)), line)
                self.assertEqual(text_decode(line), self.value(name))

    def test_every_object_id_is_the_go_object_id(self):
        for name, (_, _, _, oid) in INFO_GO_VECTORS.items():
            with self.subTest(vector=name):
                self.assertEqual(str(object_id(self.value(name))), oid)

    def test_the_declaration_is_astral_go_s_blueprint(self):
        """`astral.BlueprintOf` at astral-go `9fb021e`, decoded: the
        declaration field for field, `User` last."""
        name = b"astral.blueprint"
        go = decode(bytes([len(name)]) + name + bytes.fromhex(GO_INFO_BLUEPRINT))
        self.assertEqual(str(go.type), Info.ASTRAL_TYPE)
        self.assertEqual(
            [(str(f.name), spec_of(f.spec)) for f in go.fields],
            [(f.wire_name, f.spec) for f in Info.FIELDS],
        )
        self.assertEqual(Info.FIELDS[-1].wire_name, "User")
        self.assertEqual(
            [(f.name, spec_of(f.spec)) for f in blueprint_of(Info).fields],
            [(f.wire_name, f.spec) for f in Info.FIELDS],
        )

    def test_the_node_s_blueprint_is_the_declaration_before_user(self):
        """`objects.get_blueprint` on the isolated `5b4dde12` node, decoded:
        every field but `User`, which that node predates."""
        name = b"astral.blueprint"
        node = decode(bytes([len(name)]) + name + bytes.fromhex(LIVE_INFO_NODE_BLUEPRINT))
        self.assertEqual(str(node.type), Info.ASTRAL_TYPE)
        self.assertEqual(
            [(str(f.name), spec_of(f.spec)) for f in node.fields],
            [(f.wire_name, f.spec) for f in Info.FIELDS[:-1]],
        )

    def test_the_state_constants_are_astral_go_s(self):
        try:
            source = reference.read(reference.ASTRAL_GO, "api/user/info.go")
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for name, value in (
            ("StateFresh", STATE_FRESH),
            ("StateUnclaimed", STATE_UNCLAIMED),
            ("StateClaimed", STATE_CLAIMED),
        ):
            with self.subTest(constant=name):
                self.assertIn(f'{name} = "{value}"', source)


class BlueprintParityTest(unittest.TestCase):
    """Every declaration equals the node's own blueprint for that type.

    The field orders below were read from `objects.get_blueprint?type=…` on
    `furry-bolt` this session, one query per type; `mod.user.info`'s on an
    isolated astrald built from `5b4dde12`; `mod.user.bootstrap_result`'s,
    `mod.user.derive_identity_result`'s on an isolated astrald built from
    `5f17900d`. The action types are
    absent: that op refuses them -- `BlueprintFromType …Action: type auth.Action
    does not implement Object and is not a supported container` -- which is the
    same refusal `mod.objects.*_action` gets and says nothing about their wire
    form.
    """

    NODE = {
        "mod.user.info": [
            ("NodeAlias", "primitive:string8"),
            ("UserAlias", "primitive:string8"),
            ("ContractID", "ptr:object_id.sha256"),
            ("Contract", "ptr:mod.auth.signed_contract"),
            ("State", "primitive:string8"),
            ("Manager", "ptr:identity"),
        ],
        "mod.user.expulsion": [
            ("Issuer", "ptr:identity"),
            ("Subject", "ptr:identity"),
            ("ExpelledAt", "primitive:time"),
        ],
        "mod.user.signed_expulsion": [
            ("Expulsion", "ptr:mod.user.expulsion"),
            ("IssuerSig", "ptr:mod.crypto.signature"),
        ],
        "mod.users.swarm_member": [
            ("Identity", "ptr:identity"),
            ("Alias", "primitive:string8"),
            ("Linked", "primitive:bool"),
        ],
        "mod.user.bootstrap_result": [
            ("Identity", "ptr:identity"),
            ("Mnemonic", "primitive:string16"),
            ("Token", "primitive:string8"),
        ],
        "mod.user.derive_identity_result": [
            ("Identity", "ptr:identity"),
            ("Mnemonic", "primitive:string16"),
        ],
    }

    APPENDED = {
        "mod.user.expulsion": [("RequestID", "ptr:object_id.sha256")],
        "mod.user.info": [("User", "ptr:identity")],
    }
    """Fields astral-go appends after the node's own, read ahead of the pins:
    `Expulsion.RequestID` at astral-go `a338ea87` and `Info.User` at astral-go
    `9fb021e`, which `furry-bolt` predates.
    `test_the_expulsion_declaration_equals_astral_go_s_blueprint` and
    `InfoGoVectorTest.test_the_declaration_is_astral_go_s_blueprint` read the
    whole schemas from Go's own blueprints."""

    GO_EXPULSION_BLUEPRINT = (
        "00126d6f642e757365722e657870756c73696f6e00000004010006497373756572"
        "1961737472616c2e626c75657072696e742e7074725f7370656300086964656e74"
        "6974790100075375626a6563741961737472616c2e626c75657072696e742e7074"
        "725f7370656300086964656e7469747901000a457870656c6c656441741f617374"
        "72616c2e626c75657072696e742e7072696d69746976655f73706563000474696d"
        "650100095265717565737449441961737472616c2e626c75657072696e742e7074"
        "725f7370656300106f626a6563745f69642e7368613235360000"
    )
    """The payload of `astral.BlueprintOf(&user.Expulsion{})` from a program
    linked against astral-go `a338ea87`."""

    @staticmethod
    def rendered(spec: object) -> str:
        name = type(spec).__name__.replace("Spec", "").lower()
        return f"{name}:{getattr(spec, 'name', None) or getattr(spec, 'type', '')}"

    def test_every_declaration_equals_the_node_s_blueprint(self):
        by_name = {kind.ASTRAL_TYPE: kind for kind in USER_TYPES}
        for type_name, expected in self.NODE.items():
            with self.subTest(type=type_name):
                kind = by_name[type_name]
                self.assertEqual(
                    [(f.wire_name, self.rendered(f.spec)) for f in kind.FIELDS],
                    expected + self.APPENDED.get(type_name, []),
                )

    def test_the_expulsion_declaration_equals_astral_go_s_blueprint(self):
        name = b"astral.blueprint"
        go = decode(bytes([len(name)]) + name + bytes.fromhex(self.GO_EXPULSION_BLUEPRINT))
        self.assertEqual(str(go.type), Expulsion.ASTRAL_TYPE)
        self.assertEqual(
            [(str(f.name), spec_of(f.spec)) for f in go.fields],
            [(f.wire_name, f.spec) for f in Expulsion.FIELDS],
        )

    def test_the_action_types_carry_the_embedded_fields_first(self):
        """Go promotes an embedded struct's fields, so `auth.Action`'s two come
        before the concrete type's own and the payload flattens."""
        for kind in (AdminSwarmAction, SeeSwarmAction):
            with self.subTest(type=kind.ASTRAL_TYPE):
                names = [f.wire_name for f in kind.FIELDS]
                self.assertEqual(names[:2], ["Nonce", "ActorID"])
        self.assertEqual([f.wire_name for f in AdminSwarmAction.FIELDS][2:], ["Subject"])
        self.assertEqual([f.wire_name for f in SeeSwarmAction.FIELDS][2:], [])

    ADMIN_SWARM_GO_REV = "9fb021e"
    """The astral-go revision astrald `84f6ad75` requires, where
    `AdminSwarmAction` carries `Subject` alone (astral-go `9cd8cc7` removed
    `ObjectID`)."""

    def test_admin_swarm_action_declares_astral_go_s_fields(self):
        """The own fields of `AdminSwarmAction` are the Go struct's at
        `ADMIN_SWARM_GO_REV`, after the embedded `auth.Action`."""
        try:
            source = reference.read(
                reference.ASTRAL_GO, "api/user/admin_swarm_action.go", self.ADMIN_SWARM_GO_REV
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        found = re.search(r"type AdminSwarmAction struct \{(.*?)\n\}", source, re.S)
        self.assertIsNotNone(found)
        go_fields = [
            line.split()[0]
            for line in found.group(1).splitlines()
            if line.strip() and not line.strip().startswith("//")
        ]
        self.assertEqual(go_fields[0], "auth.Action")
        self.assertEqual(go_fields[1:], [f.wire_name for f in AdminSwarmAction.FIELDS][2:])

    def test_the_swarm_action_zero_values_are_the_node_s_bytes(self):
        """A nonce and one nil flag per pointer, in binary, and the promoted
        keys in JSON. `SeeSwarmAction`'s are `objects.new` on astrald
        `26bb51d5`; `AdminSwarmAction`'s are astral-go `9fb021e`'s
        `astral.Objectify(&user.AdminSwarmAction{})` and `json.Marshal` of
        it, the struct astrald `84f6ad75` builds on."""
        node_binary = {
            AdminSwarmAction: "00000000000000000000",
            SeeSwarmAction: "000000000000000000",
        }
        node_json = {
            AdminSwarmAction: '{"Nonce":"0","ActorID":null,"Subject":null}',
            SeeSwarmAction: '{"Nonce":"0","ActorID":null}',
        }
        for kind, hex_payload in node_binary.items():
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assertEqual(payload_bytes(kind()).hex(), hex_payload)
                self.assertEqual(jsoncodec.marshal(kind()), json.loads(node_json[kind]))


class TypeRegistrationTest(unittest.TestCase):
    """Every type this module declares is registered under its wire name."""

    def test_every_declared_type_is_in_the_default_registry(self):
        registry = default_blueprints()
        for kind in USER_TYPES:
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assertTrue(registry.has(kind.ASTRAL_TYPE))
                self.assertIsInstance(registry.new(kind.ASTRAL_TYPE), kind)

    def test_user_types_names_every_record_the_module_declares(self):
        """The sweep list is walked from the module rather than trusted, because
        a type left out of it is a type a private registry cannot decode while
        the default one can -- a difference that only shows up in someone
        else's process."""
        declared = {
            value
            for value in vars(user_module).values()
            if isinstance(value, type)
            and getattr(value, "__module__", "") == user_module.__name__
            and getattr(value, "ASTRAL_TYPE", None)
        }
        self.assertEqual(declared, set(USER_TYPES))

    def test_the_plural_type_names_are_spelled_literally(self):
        """One type carries `mod.users` and every other carries `mod.user`.
        Design section 5.1 rule 6: the name is the node's, not a pattern."""
        self.assertEqual(SwarmMember.ASTRAL_TYPE, "mod.users.swarm_member")
        self.assertEqual(Info.ASTRAL_TYPE, "mod.user.info")
        for kind in USER_TYPES:
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assertTrue(kind.ASTRAL_TYPE.startswith(("mod.user.", "mod.users.")))

    def test_the_op_names_are_eight_the_registry_reports(self):
        """The `shell.spec` registry of an isolated astrald built from
        `5f17900d` answered each of these eight `user.*` names.
        `user.contract`, `user.introduce` and `user.adopt` arrived after that
        node; `user.introduce` and `user.adopt` are guarded by the method census
        and the shape table below."""
        names = sorted(
            value
            for name, value in vars(user_module).items()
            if name.startswith("OP_") and isinstance(value, str)
            and value not in ("user.contract", "user.introduce", "user.adopt")
        )
        self.assertEqual(len(names), 8)
        self.assertEqual(
            names,
            [
                "user.bootstrap",
                "user.derive_identity",
                "user.expel",
                "user.info",
                "user.join",
                "user.list_expelled",
                "user.list_siblings",
                "user.swarm_status",
            ],
        )

    def test_every_op_has_a_method_of_the_same_name(self):
        for name, value in sorted(vars(user_module).items()):
            if not name.startswith("OP_") or not isinstance(value, str):
                continue
            with self.subTest(op=value):
                method = value.split(".", 1)[1]
                self.assertTrue(
                    callable(getattr(User, method, None)),
                    f"{value} has no User.{method}",
                )


class ExpulsionSignableTest(unittest.TestCase):
    """The preimages a signature covers, reproduced from astral-go verbatim."""

    def test_signable_text_reproduces_the_go_format(self):
        self.assertEqual(
            an_expulsion().signable_text(),
            f"{USER_ID.text()} expels {OTHER.text()} from the swarm",
        )

    def test_signable_text_renders_an_absent_identity_as_sixty_six_zeros(self):
        text = Expulsion(issuer=None, subject=None).signable_text()
        self.assertEqual(text, f"{'0' * 66} expels {'0' * 66} from the swarm")

    def test_signable_hash_is_the_object_id_hash_of_the_body(self):
        expulsion = an_expulsion()
        self.assertEqual(expulsion.signable_hash(), object_id(expulsion).hash)

    def test_the_signature_covers_the_body_and_not_the_signed_wrapper(self):
        """`SignedExpulsion` has no signable form: a signature over an object
        that contains it cannot exist."""
        self.assertFalse(hasattr(SignedExpulsion, "signable_hash"))
        self.assertFalse(hasattr(SignedExpulsion, "signable_text"))

    def test_the_body_is_reached_through_the_field_and_not_forwarded(self):
        signed = SignedExpulsion(expulsion=an_expulsion(), issuer_sig=None)
        self.assertEqual(signed.expulsion.issuer, USER_ID)
        with self.assertRaises(AttributeError):
            signed.issuer  # noqa: B018 -- the assertion is that it raises


class ExpulsionGoVectorTest(unittest.TestCase):
    """`mod.user.expulsion` and `mod.user.signed_expulsion` as astral-go
    `a338ea87` writes them, with `RequestID` set and nil.

    The expulsion vectors of `vectors/request_id.json` are pure data: a
    program linked against astral-go `a338ea87` wrote `vectorExpulsion` of
    `api/user/expulsion_test.go` there with `WriteTo`, `astral.EncodeBytes`
    and `json.Marshal`, with its ObjectID and `SignableHash`; its `Source`
    names the values. `Payload` and `SignableHash` are the ones
    `TestExpulsionEncodingWithRequestIDGolden` asserts there.
    """

    GO_REV = "a338ea87"
    REQUEST_ID = ObjectID(size=128, hash=hashlib.sha256(b"expel request").digest())
    """`vectorRequestID` of `api/user/expulsion_test.go` at `a338ea87`."""

    @classmethod
    def setUpClass(cls) -> None:
        path = pathlib.Path(__file__).parent / "vectors" / "request_id.json"
        cls.vectors = {
            v["Name"]: v
            for v in json.loads(path.read_text())["Vectors"]
            if v["Type"].startswith("mod.user.")
        }

    def decoded(self, name: str):
        vector = self.vectors[name]
        cls = default_blueprints().find(vector["Type"])
        return cls.read_payload(object_reader(bytes.fromhex(vector["Payload"])))

    @staticmethod
    def vector_expulsion(request_id: ObjectID | None) -> Expulsion:
        """`vectorExpulsion`: the key of seed 1 expels the key of seed 2."""
        return Expulsion(
            issuer=Identity.parse(
                "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"
            ),
            subject=Identity.parse(
                "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766"
            ),
            expelled_at=Time.parse("2023-11-14T22:13:20.123456789Z"),
            request_id=request_id,
        )

    def test_the_three_vectors_are_present(self):
        self.assertEqual(
            sorted(self.vectors),
            [
                "expulsion_with_request_id",
                "expulsion_without_request_id",
                "signed_expulsion_with_request_id",
            ],
        )

    def test_every_payload_decodes_and_re_encodes_byte_for_byte(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                self.assertEqual(payload_bytes(self.decoded(name)).hex(), vector["Payload"])
                raw = bytes.fromhex(vector["Encoded"])
                self.assertEqual(encode(decode(raw)), raw)

    def test_every_object_id_is_go_s(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                self.assertEqual(str(object_id(self.decoded(name))), vector["ID"])

    def test_the_expulsion_built_here_is_go_s_and_reads_back(self):
        for name, request_id in (
            ("expulsion_without_request_id", None),
            ("expulsion_with_request_id", self.REQUEST_ID),
        ):
            with self.subTest(vector=name):
                payload = payload_bytes(self.vector_expulsion(request_id))
                self.assertEqual(payload.hex(), self.vectors[name]["Payload"])
                again = Expulsion.read_payload(object_reader(payload))
                self.assertEqual(again.request_id, request_id)

    def test_the_signable_hash_is_go_s_and_covers_the_request(self):
        """The hash a signature covers changes with `request_id`; the text a
        signer reads does not."""
        with_id = self.vector_expulsion(self.REQUEST_ID)
        without = self.vector_expulsion(None)
        self.assertEqual(
            with_id.signable_hash().hex(),
            self.vectors["expulsion_with_request_id"]["SignableHash"],
        )
        self.assertEqual(
            without.signable_hash().hex(),
            self.vectors["expulsion_without_request_id"]["SignableHash"],
        )
        self.assertEqual(with_id.signable_text(), without.signable_text())

    def test_decode_refuses_an_expulsion_missing_the_trailing_flag(self):
        """The layout before `RequestID` -- Go's nil vector without its last
        byte -- runs out of input, as astral-go `a338ea87`'s
        `TestExpulsionOldLayoutDoesNotDecode` does."""
        old = bytes.fromhex(self.vectors["expulsion_without_request_id"]["Payload"])[:-1]
        with self.assertRaises(ShortRead):
            Expulsion.read_payload(object_reader(old))

    def test_the_go_json_reads_back_to_the_go_payload_and_marshals_to_itself(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                value = jsoncodec.unmarshal(vector["Type"], vector["JSON"])
                self.assertEqual(payload_bytes(value).hex(), vector["Payload"])
                self.assertEqual(jsoncodec.marshal(self.decoded(name)), vector["JSON"])

    def test_the_signed_expulsion_carries_the_request(self):
        signed = self.decoded("signed_expulsion_with_request_id")
        self.assertEqual(signed.expulsion.request_id, self.REQUEST_ID)
        self.assertIsNotNone(signed.issuer_sig)

    def test_the_golden_hashes_are_astral_go_s_own(self):
        """The two `SignableHash` values are the strings astral-go `a338ea87`
        asserts in `TestExpulsionEncodingWithRequestIDGolden`."""
        try:
            source = reference.read(
                reference.ASTRAL_GO, "api/user/expulsion_test.go", self.GO_REV
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for name in ("expulsion_without_request_id", "expulsion_with_request_id"):
            with self.subTest(vector=name):
                self.assertIn(f'"{self.vectors[name]["SignableHash"]}"', source)


class ContractValidityTest(unittest.TestCase):
    """The validity constant."""

    def test_the_validity_constant_reads_as_a_go_duration(self):
        self.assertEqual(DEFAULT_CONTRACT_VALIDITY.text(), "8760h0m0s")

    def test_the_pin_declares_no_minimal_contract_length(self):
        """astrald `089386f2` deleted `MinimalContractLength`; the SDK names
        no constant the pin does not declare."""
        self.assertFalse(hasattr(user_module, "MINIMAL_CONTRACT_LENGTH"))
        try:
            module = reference.read(reference.ASTRALD, "mod/user/module.go")
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        self.assertNotIn("MinimalContractLength", module)


# Texts astral-go still declares in `api/user/errors.go` that this SDK does not
# bind, because no op answers them at the chain's tip. Two are dropped by
# astral-go's own legacy sweep; `request declined` is still declared at
# `cb72c2ce`, and the astral-go half of its removal belongs to another row.
TEXTS_THE_PIN_DECLARES_AND_THE_SDK_DROPS: Final = frozenset(
    {
        "invitation declined",
        "contract declined",
        "request declined",
    }
)

# Texts this SDK binds that astrald declares in `mod/user/errors.go` and
# astral-go does not, so the astral-go census leaves them out.
# `test_adopt_and_introduce_arguments_astrald_declares` reads
# `ERR_NODE_ALREADY_MEMBER` in astrald.
TEXTS_ONLY_ASTRALD_DECLARES: Final = frozenset({user_module.ERR_NODE_ALREADY_MEMBER})


class ErrorTextTest(unittest.TestCase):
    """The error texts, read back out of astral-go at the pin.

    They arrive as `error_message` objects, so `RemoteError.message` is the
    responder's text verbatim and matching on it is the only way to tell one
    refusal from another: the wire carries a string and no code.
    """

    def test_every_declared_text_is_one_astral_go_declares(self):
        try:
            source = reference.read(reference.ASTRAL_GO, "api/user/errors.go")
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for text in (
            user_module.ERR_NO_ACTIVE_CONTRACT,
            user_module.ERR_EXPELLED,
            user_module.ERR_ALREADY_CLAIMED,
            user_module.ERR_INTRODUCE_SELF,
            user_module.ERR_JOIN_SELF,
        ):
            with self.subTest(text=text):
                self.assertIn(f'astral.NewError("{text}")', source)

    def test_the_declared_set_is_the_whole_of_astral_go_s(self):
        try:
            source = reference.read(reference.ASTRAL_GO, "api/user/errors.go")
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        upstream = set(re.findall(r'astral\.NewError\("([^"]+)"\)', source))
        declared = {
            value
            for name, value in vars(user_module).items()
            if name.startswith("ERR_") and isinstance(value, str)
        }
        # The pin still declares three texts no op answers at the chain's tip:
        # the swarm invite and contract accept refusals astral-go's legacy
        # sweep drops, and the decline of a join request, which no op answers
        # (a decline does not end a join).
        self.assertEqual(
            upstream - TEXTS_THE_PIN_DECLARES_AND_THE_SDK_DROPS,
            declared - TEXTS_ONLY_ASTRALD_DECLARES,
        )


class ActionConstraintTest(unittest.TestCase):
    """`ApplyConstraints`, ported: any constraint at all refuses."""

    def test_an_absent_or_empty_bundle_permits(self):
        for kind in (AdminSwarmAction, SeeSwarmAction):
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assertTrue(kind().apply_constraints(None))
                self.assertTrue(kind().apply_constraints(Bundle()))

    def test_any_constraint_denies(self):
        bundle = Bundle([Uint64(1)])
        for kind in (AdminSwarmAction, SeeSwarmAction):
            with self.subTest(type=kind.ASTRAL_TYPE):
                self.assertFalse(kind().apply_constraints(bundle))

    def test_a_permit_allows_only_its_own_action_type(self):
        permit = Permit(action=AdminSwarmAction.ASTRAL_TYPE)
        self.assertTrue(permit.allows(AdminSwarmAction()))
        self.assertFalse(permit.allows(SeeSwarmAction()))


# --- Tier B: the eighteen ops against the mock ---------------------------


class BodyReadingNode:
    """A mock route that reads its input **before** answering, as the op does.

    `Accept(read=True)` cannot serve a write-and-answer op: it writes the
    answer first, and a client that has its answer closes the stream, which
    discards whatever the mock had not yet read. So the frames the client sent
    would be unobservable exactly when the exchange succeeded.
    """

    def __init__(
        self, *answers: tuple[str, bytes], expect: int = 2, hold: bool = False
    ) -> None:
        self.answers = answers
        self.expect = expect
        self.hold = hold
        self.received: list[tuple[str, bytes]] = []

    async def __call__(self, conn: MockConn, query: RouteQuery) -> None:
        conn.send_frame(QUERY_ACCEPTED)
        await conn.flush()
        for _ in range(self.expect):
            got = await conn.recv_frame_or_none()
            if got is None:
                break
            self.received.append(got)
        for answer in self.answers:
            conn.send_frame(*answer)
        await conn.flush()

    @property
    def types(self) -> list[str]:
        return [name for name, _ in self.received]


class UserCase(unittest.IsolatedAsyncioTestCase):
    """A `User` over a mock apphost, closed by the teardown whatever a test does."""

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

    async def user(self, mock: MockApphost, **kw: object) -> User:
        client = await connect(connector=self.connector(mock), **kw)  # type: ignore[arg-type]
        self.clients.append(client)
        return User(client)

    async def serving(self, routes: dict[str, object], **kw: object) -> User:
        mock = MockApphost(routes=routes)  # type: ignore[arg-type]
        await self.enterAsyncContext(mock)
        self.mock = mock
        return await self.user(mock, **kw)

    def sent(self) -> str:
        self.assertEqual(len(self.mock.queries), 1, f"queries: {self.mock.queries}")
        return self.mock.queries[0].query

    def params(self) -> tuple[str, dict[str, str]]:
        return parse(self.sent())

    def assert_no_faults(self) -> None:
        self.assertEqual(self.mock.errors, [])


class InfoOpTest(UserCase):
    """`user.info`: RR, one object, no `eos`."""

    def info_frame(self, body: bytes = INFO_CLAIMED_BODY) -> tuple[str, bytes]:
        return frames_of(body)[0]

    @bounded()
    async def test_it_sends_no_parameters_and_returns_a_typed_info(self):
        api = await self.serving({OP_INFO: Accept(objects=[self.info_frame()])})
        info = await api.info()
        self.assertIsInstance(info, Info)
        self.assertEqual(info.node_alias, "posh-whack")
        self.assertEqual(info.state, STATE_CLAIMED)
        self.assertEqual(self.sent(), OP_INFO)
        self.assert_no_faults()

    @bounded()
    async def test_an_unclaimed_node_answers_an_info_and_not_a_refusal(self):
        """At the pin `user.info` answers in every state, so the probe is
        `state` and not `no active contract`."""
        for body, state in (
            (INFO_FRESH_BODY, STATE_FRESH),
            (INFO_UNCLAIMED_BODY, STATE_UNCLAIMED),
        ):
            with self.subTest(state=state):
                api = await self.serving({OP_INFO: Accept(objects=[self.info_frame(body)])})
                info = await api.info()
                self.assertEqual(info.state, state)
                self.assertIsNone(info.contract)

    @bounded()
    async def test_it_does_not_wait_for_an_eos(self):
        api = await self.serving({OP_INFO: Accept(objects=[self.info_frame()])})
        await api.info()
        self.assert_no_faults()

    @bounded()
    async def test_a_claimed_node_refusing_the_caller_is_a_remote_error(self):
        """A claimed node answers a caller without `mod.user.see_swarm_action`
        with `not permitted`, as the isolated `5b4dde12` node answered the
        manager's token."""
        api = await self.serving({OP_INFO: Accept(objects=[frame_error("not permitted")])})
        with self.assertRaises(RemoteError) as caught:
            await api.info()
        self.assertEqual(caught.exception.message, "not permitted")

    @bounded()
    async def test_a_wrong_answer_type_is_a_protocol_error(self):
        api = await self.serving({OP_INFO: Accept(objects=[ACK_FRAME])})
        with self.assertRaises(ProtocolError) as caught:
            await api.info()
        self.assertIn(Info.ASTRAL_TYPE, str(caught.exception))


class ListSiblingsOpTest(UserCase):
    """`user.list_siblings`: ST, `eos`, and the one zone argument."""

    @bounded()
    async def test_it_returns_the_identities(self):
        api = await self.serving(
            {
                OP_LIST_SIBLINGS: Accept(
                    objects=[("identity", FURRY_BOLT.key)], eos=True
                )
            }
        )
        self.assertEqual(await api.list_siblings(), [FURRY_BOLT])
        self.assertEqual(self.sent(), OP_LIST_SIBLINGS)

    @bounded()
    async def test_no_zone_argument_is_sent_when_none_is_asked_for(self):
        api = await self.serving({OP_LIST_SIBLINGS: Accept(eos=True)})
        await api.list_siblings()
        self.assertEqual(self.sent(), OP_LIST_SIBLINGS)

    @bounded()
    async def test_a_zone_goes_to_the_op_argument_and_to_the_routing_zone(self):
        """One scope, two levers, as `Objects` does it. The op's own argument is
        inert on astrald `84f6ad75` -- the context it builds is never used --
        and the routing zone is not, so sending only one of them is wrong
        whichever one it is."""
        api = await self.serving(
            {f"{OP_LIST_SIBLINGS}?zone=dv": Accept(eos=True)}
        )
        await api.list_siblings(zone=Zone.DEVICE | Zone.VIRTUAL)
        self.assertEqual(self.params()[1], {"zone": "dv"})
        self.assertEqual(self.mock.queries[0].zone, int(Zone.DEVICE | Zone.VIRTUAL))

    @bounded()
    async def test_a_zone_is_accepted_as_letters_or_as_bits(self):
        for value in ("dv", int(Zone.DEVICE | Zone.VIRTUAL)):
            with self.subTest(zone=value):
                api = await self.serving(
                    {f"{OP_LIST_SIBLINGS}?zone=dv": Accept(eos=True)}
                )
                await api.list_siblings(zone=value)
                self.assertEqual(self.params()[1], {"zone": "dv"})


class SwarmStatusOpTest(UserCase):
    """`user.swarm_status`: ST, `eos`, membership with liveness."""

    @bounded()
    async def test_it_returns_typed_members(self):
        member, _ = frames_of(LIVE_SWARM_STATUS_BODY)
        api = await self.serving({OP_SWARM_STATUS: Accept(objects=[member], eos=True)})
        members = await api.swarm_status()
        self.assertEqual(len(members), 1)
        self.assertEqual(members[0].identity, FURRY_BOLT)
        self.assertIs(members[0].linked, False)
        self.assertEqual(self.sent(), OP_SWARM_STATUS)

    @bounded()
    async def test_no_active_contract_answers_the_text(self):
        api = await self.serving(
            {OP_SWARM_STATUS: Accept(objects=[frame_error(ERR_NO_ACTIVE_CONTRACT)])}
        )
        with self.assertRaises(RemoteError) as caught:
            await api.swarm_status()
        self.assertEqual(caught.exception.message, ERR_NO_ACTIVE_CONTRACT)


class ListExpelledOpTest(UserCase):
    """`user.list_expelled`: ST, `eos`, the swarm's ban list."""

    @bounded()
    async def test_it_returns_typed_expulsions(self):
        signed = SignedExpulsion(expulsion=an_expulsion(), issuer_sig=a_signature())
        api = await self.serving(
            {
                OP_LIST_EXPELLED: Accept(
                    objects=[(SignedExpulsion.ASTRAL_TYPE, payload_bytes(signed))],
                    eos=True,
                )
            }
        )
        got = await api.list_expelled()
        self.assertEqual(got, [signed])
        self.assertEqual(got[0].expulsion.subject, OTHER)

    @bounded()
    async def test_an_empty_ban_list_is_a_bare_eos(self):
        api = await self.serving({OP_LIST_EXPELLED: Accept(eos=True)})
        self.assertEqual(await api.list_expelled(), [])


class ExpelOpTest(UserCase):
    """`user.expel`: RR, one `identity=` argument."""

    def signed_frame(self) -> tuple[str, bytes]:
        return (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))

    def expulsion_frame(self) -> tuple[str, bytes]:
        signed = SignedExpulsion(expulsion=an_expulsion(), issuer_sig=a_signature())
        return (SignedExpulsion.ASTRAL_TYPE, payload_bytes(signed))

    @bounded()
    async def test_expel_sends_the_identity_and_returns_the_signed_expulsion(self):
        api = await self.serving(
            {f"{OP_EXPEL}?identity=somebody": Accept(objects=[self.expulsion_frame()])}
        )
        signed = await api.expel("somebody")
        self.assertIsInstance(signed, SignedExpulsion)
        self.assertEqual(signed.expulsion.subject, OTHER)
        self.assertEqual(self.sent(), f"{OP_EXPEL}?identity=somebody")

    @bounded()
    async def test_an_identity_travels_as_sixty_six_hex_characters(self):
        api = await self.serving(
            {
                f"{OP_EXPEL}?identity={OTHER.text()}": Accept(
                    objects=[self.expulsion_frame()]
                )
            }
        )
        await api.expel(OTHER)
        self.assertEqual(self.params()[1], {"identity": OTHER.text()})

    @bounded()
    async def test_the_routing_target_is_still_reachable_on_this_op(self):
        """The op's own target is `node`, so `target=` in the keywords keeps
        meaning the node this query is routed to. On this op those are
        genuinely different nodes."""
        api = await self.serving(
            {f"{OP_EXPEL}?identity=somebody": Accept(objects=[self.expulsion_frame()])}
        )
        await api.expel("somebody", target=OTHER, caller=FURRY_BOLT)
        query = self.mock.queries[0]
        self.assertEqual(query.target, OTHER)
        self.assertEqual(query.caller, FURRY_BOLT)
        self.assertEqual(parse(query.query)[1], {"identity": "somebody"})

    @bounded()
    async def test_an_empty_target_never_reaches_the_node(self):
        """astrald resolves the empty string to the zero identity rather than
        failing, so the op would sign an irreversible ban naming `anyone`."""
        api = await self.serving({OP_EXPEL: Accept()})
        with self.assertRaises(BadArgument) as caught:
            await api.expel("")
        self.assertIn("anyone", str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_unauthorized_caller_is_answered_not_permitted(self):
        api = await self.serving(
            {f"{OP_EXPEL}?identity=somebody": Accept(objects=[frame_error("not permitted")])}
        )
        with self.assertRaises(RemoteError) as caught:
            await api.expel("somebody")
        self.assertEqual(caught.exception.message, "not permitted")

    @bounded()
    async def test_a_wrong_answer_type_is_a_protocol_error(self):
        api = await self.serving(
            {f"{OP_EXPEL}?identity=somebody": Accept(objects=[self.signed_frame()])}
        )
        with self.assertRaises(ProtocolError) as caught:
            await api.expel("somebody")
        self.assertIn(SignedExpulsion.ASTRAL_TYPE, str(caught.exception))


class ContractOpTest(UserCase):
    """`user.contract`, RR with no argument and the signed contract."""

    @bounded()
    async def test_contract_sends_no_parameters_and_returns_the_signed_contract(self):
        api = await self.serving(
            {
                OP_CONTRACT: Accept(
                    objects=[(SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))]
                )
            }
        )
        self.assertIsInstance(await api.contract(target=OTHER), SignedContract)
        self.assertEqual(self.sent(), OP_CONTRACT)
        self.assertEqual(self.mock.queries[0].target, OTHER)

    @bounded()
    async def test_contract_without_a_link_is_answered_not_permitted(self):
        api = await self.serving({OP_CONTRACT: Accept(objects=[frame_error("not permitted")])})
        with self.assertRaises(RemoteError) as caught:
            await api.contract()
        self.assertEqual(caught.exception.message, "not permitted")

    @bounded()
    async def test_a_wrong_answer_type_is_a_protocol_error(self):
        api = await self.serving({OP_CONTRACT: Accept(objects=[ACK_FRAME])})
        with self.assertRaises(ProtocolError):
            await api.contract()


class AnswerThenRead:
    """A mock route that answers, ends its body, then records what the client sent.

    The generate form sends nothing, so a route that reads before answering
    would wait for a frame that never comes. The body ends with a half-close,
    as the op's return ends it, and frames a client wrote before it read the
    answer are already in this side's receive buffer when it reads.
    """

    def __init__(self, *answers: tuple[str, bytes]) -> None:
        self.answers = answers
        self.received: list[tuple[str, bytes]] = []

    async def __call__(self, conn: MockConn, query: RouteQuery) -> None:
        conn.send_frame(QUERY_ACCEPTED)
        for answer in self.answers:
            conn.send_frame(*answer)
        await conn.flush()
        conn.half_close()
        while (got := await conn.recv_frame_or_none()) is not None:
            self.received.append(got)


class BootstrapOpTest(UserCase):
    """`user.bootstrap`: WA, the words on the body or `generate=true`, one object."""

    GENERATED = " ".join(["zoo"] * 23 + ["vote"])

    def result_frame(self, mnemonic: str = "") -> tuple[str, bytes]:
        return (
            BootstrapResult.ASTRAL_TYPE,
            payload_bytes(BootstrapResult(identity=BOOTSTRAP_USER, mnemonic=mnemonic)),
        )

    async def node(
        self, *answers: tuple[str, bytes], expect: int = 1
    ) -> tuple[User, BodyReadingNode]:
        route = BodyReadingNode(*answers, expect=expect)
        mock = MockApphost(routes={OP_BOOTSTRAP: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        return await self.user(mock), route

    @bounded()
    async def test_no_words_sends_generate_and_nothing_on_the_body(self):
        route = AnswerThenRead(self.result_frame(self.GENERATED))
        mock = MockApphost(routes={OP_BOOTSTRAP: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        api = await self.user(mock)
        result = await api.bootstrap()
        self.assertEqual(self.sent(), "user.bootstrap?generate=true")
        self.assertEqual(route.received, [])
        self.assertEqual(result.identity, BOOTSTRAP_USER)
        self.assertEqual(result.mnemonic, self.GENERATED)

    @bounded()
    async def test_the_words_travel_on_the_body_and_never_in_the_query(self):
        api, route = await self.node(self.result_frame())
        result = await api.bootstrap(BOOTSTRAP_WORDS)
        self.assertEqual(self.sent(), OP_BOOTSTRAP)
        self.assertNotIn("abandon", self.sent())
        self.assertEqual(route.types, ["string16"])
        text = BOOTSTRAP_WORDS.encode()
        self.assertEqual(route.received[0][1], len(text).to_bytes(2, "big") + text)
        self.assertEqual(result, BootstrapResult(identity=BOOTSTRAP_USER))

    @bounded()
    async def test_a_sequence_of_words_travels_as_one_spaced_string(self):
        api, route = await self.node(self.result_frame())
        await api.bootstrap(["  abandon"] * 11 + ["about\n"])
        text = BOOTSTRAP_WORDS.encode()
        self.assertEqual(route.received[0][1], len(text).to_bytes(2, "big") + text)

    @bounded()
    async def test_the_passphrase_travels_as_its_argument_nfkd_normalised(self):
        api, route = await self.node(self.result_frame())
        await api.bootstrap(BOOTSTRAP_WORDS, passphrase="pass\u00e9")
        self.assertEqual(self.params(), (OP_BOOTSTRAP, {"passphrase": "passe\u0301"}))
        self.assertEqual(route.types, ["string16"])

    @bounded()
    async def test_generate_carries_the_passphrase_beside_it(self):
        api = await self.serving(
            {OP_BOOTSTRAP: Accept(objects=[self.result_frame(self.GENERATED)])}
        )
        await api.bootstrap(passphrase="secret")
        self.assertEqual(
            self.params(),
            (OP_BOOTSTRAP, {"generate": "true", "passphrase": "secret"}),
        )

    @bounded()
    async def test_empty_and_blank_words_raise_and_route_no_query(self):
        """Only an omitted `words` asks the node to generate. An empty form
        field must not claim a node for words its caller never sees."""
        api = await self.serving({OP_BOOTSTRAP: Accept(objects=[self.result_frame()])})
        for words in ("", "   ", "\n\t ", [], ["", " "]):
            with self.subTest(words=words):
                with self.assertRaises(BadArgument) as caught:
                    await api.bootstrap(words)
                self.assertIsInstance(caught.exception, ValueError)
                self.assertIn("words=None", str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_invalid_words_never_reach_the_node(self):
        api = await self.serving({OP_BOOTSTRAP: Accept(objects=[self.result_frame()])})
        for words in (
            " ".join(["abandon"] * 12),          # wrong checksum
            " ".join(["abandon"] * 11),          # not a mnemonic length
            BOOTSTRAP_WORDS.replace("about", "aboot"),  # not in the wordlist
        ):
            with self.subTest(words=words):
                with self.assertRaises(ParseError):
                    await api.bootstrap(words)
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_argument_of_the_wrong_type_is_refused(self):
        api = await self.serving({OP_BOOTSTRAP: Accept(objects=[self.result_frame()])})
        for words in (BOOTSTRAP_WORDS.encode(), 12):
            with self.subTest(words=words):
                with self.assertRaises(BadArgumentType):
                    await api.bootstrap(words)  # type: ignore[arg-type]
        with self.assertRaises(BadArgumentType):
            await api.bootstrap(BOOTSTRAP_WORDS, passphrase=b"x")  # type: ignore[arg-type]
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_no_terminator_follows_the_words(self):
        """The node reads a **second** frame that never comes, so the recorded
        frames are everything the client wrote."""
        api, route = await self.node(expect=2)
        with self.assertRaises(QueryTimeout):
            await api.bootstrap(BOOTSTRAP_WORDS, timeout=0.3)
        self.assertEqual(route.types, ["string16"])
        self.assertNotIn(EOS, route.types)

    @bounded()
    async def test_a_claimed_node_and_another_caller_are_answered_after_accepting(self):
        for message in (ERR_ALREADY_CLAIMED, "not permitted", "origin not allowed: network"):
            with self.subTest(message=message):
                api, _ = await self.node(frame_error(message))
                with self.assertRaises(RemoteError) as caught:
                    await api.bootstrap(BOOTSTRAP_WORDS)
                self.assertEqual(caught.exception.message, message)

    @bounded()
    async def test_a_refused_claim_surfaces_as_a_remote_error(self):
        message = "claim refused: the claim rule of auth.sign_contract refuses this user"
        api, _ = await self.node(frame_error(message))
        with self.assertRaises(RemoteError) as caught:
            await api.bootstrap(BOOTSTRAP_WORDS)
        self.assertEqual(caught.exception.message, message)

    @bounded()
    async def test_a_stream_that_answers_nothing_is_reported(self):
        api, _ = await self.node()
        with self.assertRaises(ProtocolError) as caught:
            await api.bootstrap(BOOTSTRAP_WORDS)
        self.assertIn("without an answer", str(caught.exception))

    @bounded()
    async def test_a_wrong_answer_type_is_a_protocol_error(self):
        api, _ = await self.node(ACK_FRAME)
        with self.assertRaises(ProtocolError) as caught:
            await api.bootstrap(BOOTSTRAP_WORDS)
        self.assertIn(BootstrapResult.ASTRAL_TYPE, str(caught.exception))


class DeriveIdentityOpTest(UserCase):
    """`user.derive_identity`: `bootstrap`'s exchange, answered with a
    `mod.user.derive_identity_result` and no state changed."""

    def result_frame(self, mnemonic: str = "") -> tuple[str, bytes]:
        return (
            DeriveIdentityResult.ASTRAL_TYPE,
            payload_bytes(DeriveIdentityResult(identity=BOOTSTRAP_USER, mnemonic=mnemonic)),
        )

    @bounded()
    async def test_the_words_travel_on_the_body_and_the_answer_names_the_user(self):
        route = BodyReadingNode(self.result_frame(), expect=1)
        mock = MockApphost(routes={OP_DERIVE_IDENTITY: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        api = await self.user(mock)
        result = await api.derive_identity(BOOTSTRAP_WORDS, passphrase="secret")
        self.assertEqual(self.params(), (OP_DERIVE_IDENTITY, {"passphrase": "secret"}))
        self.assertNotIn("abandon", self.sent())
        self.assertEqual(route.types, ["string16"])
        self.assertEqual(result, DeriveIdentityResult(identity=BOOTSTRAP_USER))

    @bounded()
    async def test_no_words_sends_generate_and_nothing_on_the_body(self):
        generated = " ".join(["zoo"] * 23 + ["vote"])
        route = AnswerThenRead(self.result_frame(generated))
        mock = MockApphost(routes={OP_DERIVE_IDENTITY: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        api = await self.user(mock)
        result = await api.derive_identity()
        self.assertEqual(self.sent(), "user.derive_identity?generate=true")
        self.assertEqual(route.received, [])
        self.assertEqual(result.mnemonic, generated)

    @bounded()
    async def test_empty_and_invalid_words_never_reach_the_node(self):
        api = await self.serving({OP_DERIVE_IDENTITY: Accept(objects=[self.result_frame()])})
        for words in ("", "  ", " ".join(["abandon"] * 12)):
            with self.subTest(words=words):
                with self.assertRaises((BadArgument, ParseError)):
                    await api.derive_identity(words)
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_bootstrap_result_is_the_wrong_answer(self):
        frame = (BootstrapResult.ASTRAL_TYPE, payload_bytes(BootstrapResult()))
        api = await self.serving({OP_DERIVE_IDENTITY: Accept(objects=[frame])})
        with self.assertRaises(ProtocolError):
            await api.derive_identity(BOOTSTRAP_WORDS)


class JoinOpTest(UserCase):
    """`user.join`: RR, one `mod.auth.signed_contract`, the swarm node as `node=`."""

    @bounded()
    async def test_the_swarm_node_travels_as_node(self):
        query = f"{OP_JOIN}?node={FURRY_BOLT_ALIAS}"
        frame = (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))
        api = await self.serving({query: Accept(objects=[frame])})
        signed = await api.join(FURRY_BOLT_ALIAS)
        self.assertEqual(self.sent(), query)
        self.assertEqual(signed, a_signed_contract())

    @bounded()
    async def test_an_identity_travels_as_its_hex(self):
        frame = (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))
        api = await self.serving({OP_JOIN: Accept(objects=[frame])})
        await api.join(FURRY_BOLT)
        self.assertEqual(self.params(), (OP_JOIN, {"node": FURRY_BOLT.text()}))

    @bounded()
    async def test_a_tier_is_no_argument(self):
        """The op takes no `tier`: a `tier` keyword reaches `Client.query`,
        which refuses it before anything is sent, and a second positional
        argument is refused by the signature."""
        api = await self.serving({OP_JOIN: Accept()})
        with self.assertRaises(TypeError):
            await api.join("somebody", tier="member")  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            await api.join("somebody", "member")  # type: ignore[misc]
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_empty_name_never_reaches_the_node(self):
        api = await self.serving({OP_JOIN: Accept()})
        with self.assertRaises(BadArgument):
            await api.join("")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_each_refusal_is_a_remote_error(self):
        for message in (ERR_ALREADY_CLAIMED, ERR_JOIN_SELF, "not permitted"):
            with self.subTest(message=message):
                api = await self.serving({OP_JOIN: Accept(objects=[frame_error(message)])})
                with self.assertRaises(RemoteError) as caught:
                    await api.join("somebody")
                self.assertEqual(caught.exception.message, message)


class IntroduceOpTest(UserCase):
    """`user.introduce`: RR, the node to meet as `identity=`, one `ack`."""

    @bounded()
    async def test_the_node_travels_as_identity_and_the_ack_ends_the_call(self):
        query = f"{OP_INTRODUCE}?identity={FURRY_BOLT_ALIAS}"
        api = await self.serving({query: Accept(objects=[ACK_FRAME])})
        self.assertIsNone(await api.introduce(FURRY_BOLT_ALIAS))
        self.assertEqual(self.sent(), query)

    @bounded()
    async def test_an_identity_travels_as_its_hex(self):
        """`node=` is the Python name, `identity` the wire key."""
        api = await self.serving({OP_INTRODUCE: Accept(objects=[ACK_FRAME])})
        await api.introduce(node=OTHER)
        self.assertEqual(self.params(), (OP_INTRODUCE, {"identity": OTHER.text()}))

    @bounded()
    async def test_the_routing_target_is_the_node_that_links(self):
        """`target=` keeps meaning the node the query is routed to, and the
        argument stays the node it is to meet."""
        api = await self.serving({OP_INTRODUCE: Accept(objects=[ACK_FRAME])})
        await api.introduce(OTHER, target=FURRY_BOLT)
        query = self.mock.queries[0]
        self.assertEqual(query.target, FURRY_BOLT)
        self.assertEqual(parse(query.query)[1], {"identity": OTHER.text()})

    @bounded()
    async def test_an_empty_name_never_reaches_the_node(self):
        api = await self.serving({OP_INTRODUCE: Accept()})
        with self.assertRaises(BadArgument):
            await api.introduce("")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_each_refusal_is_a_remote_error(self):
        for message in (ERR_INTRODUCE_SELF, ERR_NO_ACTIVE_CONTRACT, "not permitted"):
            with self.subTest(message=message):
                api = await self.serving(
                    {OP_INTRODUCE: Accept(objects=[frame_error(message)])}
                )
                with self.assertRaises(RemoteError) as caught:
                    await api.introduce("somebody")
                self.assertEqual(caught.exception.message, message)

    @bounded()
    async def test_a_wrong_answer_type_is_a_protocol_error(self):
        frame = (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))
        api = await self.serving({OP_INTRODUCE: Accept(objects=[frame])})
        with self.assertRaises(ProtocolError):
            await api.introduce("somebody")


class AdoptOpTest(UserCase):
    """`user.adopt`: `join`'s query from the inviting side, one
    `mod.auth.signed_contract`, the node brought in as `node=`."""

    @bounded()
    async def test_adopt_sends_node_alone(self):
        """`node` is the op's one argument: no `tier` travels."""
        query = f"{OP_ADOPT}?node={FURRY_BOLT_ALIAS}"
        frame = (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))
        api = await self.serving({query: Accept(objects=[frame])})
        signed = await api.adopt(FURRY_BOLT_ALIAS)
        self.assertEqual(self.sent(), query)
        self.assertEqual(signed, a_signed_contract())

    @bounded()
    async def test_an_identity_travels_as_its_hex(self):
        frame = (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))
        api = await self.serving({OP_ADOPT: Accept(objects=[frame])})
        await api.adopt(FURRY_BOLT)
        self.assertEqual(self.params(), (OP_ADOPT, {"node": FURRY_BOLT.text()}))

    @bounded()
    async def test_adopt_raises_the_refusal(self):
        """The mapping of an error frame to `RemoteError` with the node's own
        text, and nothing about which texts `adopt` emits: the mock supplies
        them."""
        for message in ("not permitted", "refused for this test"):
            with self.subTest(message=message):
                api = await self.serving({OP_ADOPT: Accept(objects=[frame_error(message)])})
                with self.assertRaises(RemoteError) as caught:
                    await api.adopt("somebody")
                self.assertEqual(caught.exception.message, message)

    @bounded()
    async def test_a_bad_argument_never_reaches_the_node(self):
        api = await self.serving({OP_ADOPT: Accept()})
        with self.assertRaises(BadArgument):
            await api.adopt("")
        with self.assertRaises(TypeError):
            await api.adopt("somebody", "member")  # type: ignore[misc]
        with self.assertRaises(TypeError):
            await api.adopt("somebody", tier="member")  # type: ignore[call-arg]
        self.assertEqual(self.mock.queries, [])


class UserPlumbingTest(UserCase):
    """What every op shares: the keyword set, routing, and closing the stream."""

    @bounded()
    async def test_query_keywords_reach_the_client(self):
        api = await self.serving({OP_LIST_SIBLINGS: Accept(eos=True)})
        await api.list_siblings(caller=FURRY_BOLT, target=OTHER, filters=["localnode"])
        query = self.mock.queries[0]
        self.assertEqual(query.caller, FURRY_BOLT)
        self.assertEqual(query.target, OTHER)
        self.assertEqual(query.filters, ("localnode",))

    @bounded()
    async def test_the_module_client_is_reachable_from_the_client(self):
        mock = MockApphost()
        await self.enterAsyncContext(mock)
        client = await connect(connector=self.connector(mock))
        self.clients.append(client)
        self.assertIsInstance(client.user, User)
        self.assertIs(client.user, client.user)
        self.assertIs(client.user.client, client)

    @bounded()
    async def test_every_op_closes_its_stream(self):
        api = await self.serving({OP_LIST_SIBLINGS: Accept(eos=True)})
        await api.list_siblings()
        self.assertEqual(api.client.live_streams, 0)

    @bounded()
    async def test_an_apphost_error_msg_is_not_an_in_stream_error(self):
        """`mod.apphost.error_msg` and an `error_message` object are different
        channels and are never merged."""
        mock = MockApphost(
            routes={
                OP_INFO: lambda conn, query: _send_error_msg(conn),
            }
        )
        await self.enterAsyncContext(mock)
        self.mock = mock
        api = await self.user(mock)
        with self.assertRaises(astral.errors.RouteNotFound):
            await api.info()


async def _send_error_msg(conn: MockConn) -> None:
    conn.send_frame(ERROR_MSG, error_msg_payload("route_not_found"))
    await conn.flush()


# --- Tier C: the live node ------------------------------------------------


class LiveUserTest(live_support.LiveCase):
    """`user` against a real node. Read-only: nothing here changes node state.

    Four of the eleven ops are safe to run: `list_siblings`,
    `list_expelled`, `swarm_status` and `info`. The other seven change who a
    node belongs to or who decides, or derive from secret words, or need a
    second node, and are exercised against the mock alone.

    Whether the node under test is claimed is not this SDK's to decide, so the
    tier asks: `Info.state` from `user.info`, which answers in every state, is
    the probe. On a node that is not claimed every swarm read is refused, and
    the assertions there are the refusals rather than the answers: the
    apphost gate denies a query to the node that the state's list does not
    name (`mod/apphost/src/gate.go:30` at astrald `84f6ad75`), which arrives as
    `Denied`, and a gate configured to admit the read leaves the refusal to
    astrald's swarm authorizers, which refuse without an active contract.
    """

    async def unclaimed(self, client: astral.Client) -> bool:
        """Whether the node holds no active contract, by `Info.state`.

        A claimed node answers a caller without `mod.user.see_swarm_action`
        `not permitted`, and only a claimed node does.
        """
        try:
            info = await client.user.info()
        except RemoteError as exc:
            if exc.message == "not permitted":
                return False
            raise
        return info.state != STATE_CLAIMED

    async def assert_refused(self, read: Any, message: str) -> None:
        """`read()` refused by the gate, or answered `message` past it."""
        try:
            await read()
        except astral.errors.Denied:
            return
        except RemoteError as exc:
            self.assertEqual(exc.message, message)
            return
        self.fail(f"{read.__name__}: answered on a node that is not claimed")

    async def require_claimed(self, client: astral.Client) -> None:
        """Skip unless the node is claimed: the default gate names none of the
        reads below for a fresh or unclaimed node
        (`mod/apphost/src/config.go:102-119` at astrald `84f6ad75`)."""
        if await self.unclaimed(client):
            self.skipTest("the node is not claimed, and the default gate denies this op")

    @bounded(30.0)
    async def test_the_empty_shapes_all_end_at_an_eos(self):
        async with await self.client() as client:
            api = client.user
            if await self.unclaimed(client):
                for read, message in (
                    (api.list_siblings, "not permitted"),
                    (api.list_expelled, ERR_NO_ACTIVE_CONTRACT),
                ):
                    with self.subTest(op=read.__name__):
                        await self.assert_refused(read, message)
            else:
                self.assertIsInstance(await api.list_siblings(), list)
                self.assertIsInstance(await api.list_expelled(), list)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_info_decodes_in_every_node_state(self):
        async with await self.client() as client:
            info = await client.user.info()
            self.assertIsInstance(info, Info)
            self.assertIn(info.state, (STATE_FRESH, STATE_UNCLAIMED, STATE_CLAIMED))
            if info.state != STATE_CLAIMED:
                self.assertIsNone(info.contract)
                return
            self.assertIsInstance(info.contract, SignedContract)
            self.assertTrue(info.contract.fully_signed)
            self.assertEqual(info.node_id, client.host_id)
            # The node computes ContractID with ResolveObjectID; recomputing it
            # locally proves the whole nested graph re-encoded byte-exactly.
            self.assertEqual(object_id(info.contract), info.contract_id)
            # The active contract is the Membership: exactly one permit, the
            # Membership's (astral-go `9fb021e`, `IsMembership`).
            permits = info.contract.contract.permits
            self.assertEqual(len(permits), 1)
            self.assertEqual(permits[0].action, MEMBER_ACTION)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_swarm_status_lists_the_node_itself_or_reports_no_contract(self):
        async with await self.client() as client:
            if await self.unclaimed(client):
                await self.assert_refused(client.user.swarm_status, ERR_NO_ACTIVE_CONTRACT)
                return
            members = await client.user.swarm_status()
            self.assertTrue(all(isinstance(m, SwarmMember) for m in members))
            self.assertIn(client.host_id, [m.identity for m in members])
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_the_node_s_own_types_are_the_ones_this_module_declares(self):
        """`objects.blueprints` names every type the node can decode. Every
        `mod.user*` name it reports must be one this module declares, or the
        SDK cannot decode an object the node can send."""
        async with await self.client() as client:
            await self.require_claimed(client)
            names = {
                name
                for name in await client.objects.blueprints()
                if name.startswith(("mod.user.", "mod.users."))
            }
        declared = {kind.ASTRAL_TYPE for kind in USER_TYPES}
        self.assertEqual(names - declared, set())
        await self.assert_no_open_sockets()


# --- the module's own claims ----------------------------------------------


class CitationTest(unittest.TestCase):
    """Every source anchor this module cites, read back at the pin.

    astrald and astral-go are moving targets and a drifted line number costs a
    reader more than an absent one: it makes them distrust the exact citations
    too. The anchors are read out of the module's own prose rather than
    restated here, so a citation that stops landing names itself. Every anchor
    resolves at the pin: the SDK documents the node it supports and no older
    one.
    """

    ASTRALD_LINES = {
        ("mod/user/src/op_list_siblings.go", 27): "IncludeZone(args.Zone)",
        ("mod/user/module.go", 19): "DefaultContractValidity is the validity of the claim contracts",
        ("mod/user/module.go", 21): "counted from its FiledAt.",
        ("mod/user/module.go", 22): "DefaultContractValidity = 365 * 24 * time.Hour",
        ("mod/user/module.go", 15): "why the Coldcard path",
        ("mod/user/module.go", 17): 'UserKeyPath = "m/1791\'/0\'/0\'/0/0"',
        ("mod/user/src/authorizers.go", 22): "AuthorizeSeeSwarm allows the swarm's user, this node and every",
        ("mod/user/src/authorizers.go", 25): "AuthorizeManagerSeeSwarm the appointed manager.",
        ("mod/user/src/authorizers.go", 39): "return mod.ActiveContract() != nil && mod.authorizeUserNodeOrSwarmManager(",
        ("mod/user/src/authorizers.go", 57): "return mod.IsSwarmMember(a.Actor())",
        ("mod/user/src/authorizers.go", 60): "AuthorizeAdminSwarm allows the swarm's user and every ManageSwarmAction",
        ("mod/user/src/authorizers.go", 62): "(authorizeUserOrSwarmManager).",
        ("mod/user/src/authorizers.go", 79): "return mod.ActiveContract() != nil && mod.authorizeUserOrSwarmManager(",
        ("mod/user/src/op_info.go", 29): "info := &user.Info{",
        ("mod/user/src/op_info.go", 34): "ac := mod.ActiveContract()",
        ("mod/user/src/op_info.go", 37): "}",
        ("mod/user/src/op_info.go", 39): "SeeSwarmAction",
        ("mod/user/src/op_info.go", 41): "}",
        ("mod/user/src/op_info.go", 48): "return ch.Send(info)",
        ("mod/user/src/op_derive_identity.go", 20): "OpDeriveIdentity answers",
        ("mod/user/src/op_derive_identity.go", 22): "and changes no state",
        ("mod/user/src/op_derive_identity.go", 48): "user.DeriveIdentityResult{",
        ("mod/user/src/op_derive_identity.go", 51): "}",
        ("mod/dir/src/module.go", 56): 'if s == "" || s == "anyone"',
        ("mod/dir/src/module.go", 105): "return identity.Fingerprint()",
        ("mod/user/src/op_bootstrap.go", 40): "OpBootstrap claims this unclaimed node",
        ("mod/user/src/op_bootstrap.go", 44): "and a signer of the key signs the claim (bootstrapKey).",
        ("mod/user/src/op_bootstrap.go", 54): "func (mod *Module) OpBootstrap(",
        ("mod/user/src/op_bootstrap.go", 68): "if !mod.isNodeOrManager(q.Caller())",
        ("mod/user/src/op_bootstrap.go", 70): "}",
        ("mod/user/src/op_bootstrap.go", 80): "mod.Apphost.CreateAccessToken(result.Identity",
        ("mod/user/src/op_bootstrap.go", 114): "if args.Generate {",
        ("mod/user/src/op_bootstrap.go", 116): "}",
        ("mod/user/src/op_bootstrap.go", 124): "bip137sig.NewEntropy(bip137sig.MaxEntropyBits)",
        ("mod/user/src/op_bootstrap.go", 132): "channel.Expect(&phrase), channel.FailOnEOF()",
        ("mod/user/src/op_bootstrap.go", 144): "why the words are kept: the user reads them back through user.mnemonic",
        ("mod/user/src/op_bootstrap.go", 146): "they never sync to sibling nodes.",
        ("mod/user/src/op_bootstrap.go", 151): "func (mod *Module) bootstrap(",
        ("mod/user/src/op_bootstrap.go", 186): "}",
        ("mod/user/src/op_bootstrap.go", 238): "signClaim builds the claim: a Membership, a ManageSwarmAction and a",
        ("mod/user/src/op_bootstrap.go", 243): "stores nothing; a Coldcard asks three presses.",
        ("mod/user/src/op_bootstrap.go", 245): "why not auth.sign_contract: its signer rule admits a caller that signs as",
        ("mod/user/src/op_bootstrap.go", 247): "claim of this node and asks no signer rule.",
        ("mod/user/src/op_bootstrap.go", 277): "claimContracts returns the unsigned claim of node for userID",
        ("mod/user/src/op_bootstrap.go", 296): "}",
        ("mod/user/src/op_bootstrap.go", 298): "isNodeOrManager reports whether caller is this node or its manager.",
        ("mod/user/src/op_bootstrap.go", 301): "func (mod *Module) isNodeOrManager(",
        ("mod/user/src/op_bootstrap.go", 303): "}",
        ("mod/apphost/src/config.go", 95): "Tokenless: []string{",
        ("mod/apphost/src/config.go", 100): "},",
        ("mod/apphost/src/config.go", 102): "Fresh: []string{",
        ("mod/apphost/src/config.go", 106): "},",
        ("mod/apphost/src/config.go", 110): '"user.derive_identity"',
        ("mod/apphost/src/config.go", 111): '"user.bootstrap"',
        ("mod/apphost/src/config.go", 120): "Claimed: []string{gateAny}",
        ("mod/user/src/op_contract.go", 24): "func (mod *Module) OpContract(",
        ("mod/user/src/op_contract.go", 28): "if !mod.Nodes.IsLinked(q.Caller()) {",
        ("mod/user/src/op_contract.go", 37): "return ch.Send(ac)",
        ("mod/sys/src/state.go", 39): "why ownership history closes fresh",
        ("mod/sys/src/state.go", 40): "reopen the appointment of a manager",
        ("mod/sys/src/state.go", 42): "func (mod *Module) NodeState(",
        ("mod/sys/src/state.go", 52): "if mod.User.WasOwned() {",
        ("mod/sys/src/state.go", 54): "}",
        ("mod/sys/src/state.go", 60): "}",

        ("mod/apphost/src/gate.go", 24): "if tokenless && (!toNode || !gateLists(mod.config.Gate.Tokenless, op))",
        ("mod/apphost/src/gate.go", 26): "}",
        ("mod/apphost/src/gate.go", 30): "gateLists(mod.config.Gate.States.forState(mod.Sys.NodeState(ctx)), op)",
        ("core/router.go", 47): "if q.Caller == nil {",
        ("core/router.go", 83): '"%v routed in %v", logged',
        ("core/query_log.go", 14): '"passphrase": true, "nonce": true',
    }

    ASTRAL_GO_LINES = {
        ("api/user/expulsion.go", 39): "expels %s from the swarm",
        ("api/user/bootstrap_result.go", 15): "Identity *astral.Identity",
        ("api/user/bootstrap_result.go", 17): "Token    astral.String8",
        ("api/user/derive_identity_result.go", 14): "Identity *astral.Identity",
        ("api/user/derive_identity_result.go", 15): "Mnemonic astral.String16",
        ("api/user/client/bootstrap.go", 20): 'if words == "" {',
        ("api/user/info.go", 12): "StateFresh is a node with no manager and no ownership history",
        ("api/user/info.go", 14): 'StateFresh = "fresh"',
        ("api/user/info.go", 15): "StateUnclaimed is a node without an active user contract",
        ("api/user/info.go", 17): 'StateUnclaimed = "unclaimed"',
        ("api/user/info.go", 18): "StateClaimed is a node with an active user contract",
        ("api/user/info.go", 19): 'StateClaimed = "claimed"',
        ("api/user/info.go", 22): "Info contains information",
        ("api/user/info.go", 27): "StateClaimed.",
        ("api/user/info.go", 35): "State   astral.String8",
        ("api/user/info.go", 36): "Manager *astral.Identity",
        ("api/user/info.go", 37): "}",
    }

    AHEAD_REV = "a338ea87"
    ASTRAL_GO_LINES_AHEAD = {
        ("api/user/expulsion.go", 17): "ExpelledAt astral.Time",
        ("api/user/expulsion.go", 31): "RequestID *astral.ObjectID",
        ("api/user/expulsion.go", 32): "}",
    }
    """The lines `Expulsion` cites at astral-go `a338ea87`, ahead of the pin:
    `RequestID` is the struct's last field, after `ExpelledAt`."""

    INFO_USER_REV = "9fb021e"
    ASTRAL_GO_LINES_INFO_USER = {
        ("api/user/info.go", 26): "NodeAlias, UserAlias, ContractID, Contract and User are empty",
        ("api/user/info.go", 27): "is StateClaimed.",
        ("api/user/info.go", 29): "User is the swarm user the node belongs to: the root issuer",
        ("api/user/info.go", 30): "Read the user from User, not from Contract.Issuer",
        ("api/user/info.go", 31): "node that a ManageSwarmAction holder brought in, the holder",
        ("api/user/info.go", 32): "Membership.",
        ("api/user/info.go", 45): "this decoder reads an older binary Info as a truncated",
        ("api/user/info.go", 46): "frame (io.EOF)",
        ("api/user/info.go", 48): "a nil User.",
        ("api/user/info.go", 49): "User *astral.Identity",
        ("api/user/info.go", 50): "}",
    }
    """The lines `Info.user` cites at astral-go `9fb021e`, ahead of the pin
    (astral-go pull request #236, not merged yet): `User` is the struct's last
    field, after `Manager`."""

    def assert_lands(self, repo: str, anchors: dict, rev: str | None = None) -> None:
        for (path, number), expected in anchors.items():
            with self.subTest(file=path, line=number):
                try:
                    line = reference.cited_line(repo, path, number, rev)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(expected, line)

    def test_every_astrald_anchor_lands_on_its_claim(self):
        self.assert_lands(reference.ASTRALD, self.ASTRALD_LINES)

    def test_every_astral_go_anchor_lands_on_its_claim(self):
        self.assert_lands(reference.ASTRAL_GO, self.ASTRAL_GO_LINES)

    def test_every_astral_go_anchor_ahead_of_the_pin_lands_on_its_claim(self):
        self.assert_lands(reference.ASTRAL_GO, self.ASTRAL_GO_LINES_AHEAD, self.AHEAD_REV)

    def test_every_info_user_anchor_lands_on_its_claim(self):
        self.assert_lands(
            reference.ASTRAL_GO, self.ASTRAL_GO_LINES_INFO_USER, self.INFO_USER_REV
        )

    def test_info_names_the_swarm_user_and_introduce_exchanges_memberships(self):
        """`Info.user` and `User.introduce` say what the pin does: `user.info`
        sets `User` to the module's user and names it in `UserAlias`, and
        `user.introduce` exchanges memberships through
        `user.exchange_membership` under one 30-second bound."""
        try:
            info = reference.read(reference.ASTRALD, "mod/user/src/op_info.go")
            introduce = reference.read(reference.ASTRALD, "mod/user/src/op_introduce.go")
            exchange = reference.read(
                reference.ASTRALD, "mod/user/src/op_exchange_membership.go"
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        self.assertIn("info.User = mod.Identity()", info)
        self.assertIn("mod.Dir.DisplayName(info.User)", info)
        self.assertIn("mod.Dir.DisplayName(ac.Subject)", info)
        for needle in (
            "func (mod *Module) exchangeMembership(",
            "func (mod *Module) awaitMember(",
            ").ExchangeMembership(",
            "introduceWait = 30 * time.Second",
            'errors.New("the peer answered no membership of its own")',
            '"wait for the membership of %v: %w"',
            "astral.NewErrOriginNotAllowed(q.Origin())",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, introduce)
        self.assertNotIn("presentMembership", introduce)
        self.assertIn("func (mod *Module) OpExchangeMembership(", exchange)
        self.assertIn("func (mod *Module) admitCallerMembership(", exchange)

    def test_join_and_adopt_say_what_the_pin_does(self):
        """`User.adopt` and `User.join` say what the pin does: `user.adopt`
        asks the NodeLocal `AdoptNodeAction`, which passes the user, this node
        and its manager, and a node or manager call on a ManageSwarm holder
        signs the Membership with the node key; the carrier no longer sends
        `caller is already a swarm member`, and the joiner checks the
        carrier's chain with the texts `User.join` names."""
        try:
            adopt = reference.read(reference.ASTRALD, "mod/user/src/op_adopt.go")
            authorizer = reference.read(
                reference.ASTRALD, "mod/user/src/authorize_adopt_node.go"
            )
            carry = reference.read(reference.ASTRALD, "mod/user/src/op_carry_join.go")
            verify = reference.read(reference.ASTRALD, "mod/user/src/join_verify.go")
            errors = reference.read(reference.ASTRALD, "mod/user/errors.go")
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for needle in (
            "&user.AdoptNodeAction{Action: auth.NewAction(q.Caller()), Subject: nodeID}",
            "mod.isNodeOrManager(caller) && mod.Holds(self, manageSwarmAction)",
            "mod.approveAsIssuer(ctx, target)",
            "mod.approveJoin(ctx, userID, target)",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, adopt)
        self.assertNotIn("AdminSwarmAction", adopt)
        self.assertIn("(mod.authorizeUser(actor) || mod.isNodeOrManager(actor))", authorizer)
        self.assertIn("authmod.NodeLocal(", authorizer)
        self.assertNotIn("ErrAlreadyMember", carry)
        self.assertNotIn("caller is already a swarm member", errors)
        for text in (
            "carrier shows no membership of its own",
            "membership does not match the join",
            "carrier ended the join without a membership",
            "too many open join requests",
            "request expired",
        ):
            with self.subTest(text=text):
                self.assertIn(f'errors.New("{text}")', errors)
        for needle in (
            '"%w: issued by %v, want %v or the carrier"',
            '"%w: not a Membership"',
            '"%w: the proposal answers no request the carrier sent"',
            "return user.ErrExpelled",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, verify)

        join_doc = User.join.__doc__ or ""
        adopt_doc = User.adopt.__doc__ or ""
        self.assertNotIn("caller is already a swarm member", join_doc)
        self.assertNotIn("84d76155", join_doc + adopt_doc)
        self.assertNotIn("admin_swarm_action", adopt_doc)
        self.assertIn("mod.user.adopt_node_action", adopt_doc)

    def test_the_module_cites_no_line_this_test_does_not_check(self):
        """A citation the suite does not read is a citation nobody re-reads."""
        source = pathlib.Path(user_module.__file__).read_text(encoding="utf-8")
        cited = set(re.findall(r"(mod/\w+/src/\w+\.go|api/user/\w+\.go):(\d+)", source))
        checked = {
            (path, str(number))
            for path, number in [
                *self.ASTRALD_LINES,
                *self.ASTRAL_GO_LINES,
                *self.ASTRAL_GO_LINES_AHEAD,
                *self.ASTRAL_GO_LINES_INFO_USER,
            ]
        }
        self.assertEqual(cited - checked, set())

    NO_TIER_REV = "63c94b69"
    """The astrald revision that drops the tiers (astrald pull request #815,
    not merged yet): `user.join` and `user.adopt` take `node` and no `tier`,
    and the tier refusal is gone. The pin carries it."""

    def test_join_and_adopt_take_no_tier(self):
        """`User.join` and `User.adopt` send `node` alone because the ops'
        argument structs at `NO_TIER_REV` declare no `tier`."""
        try:
            join = reference.read(reference.ASTRALD, "mod/user/src/op_join.go", self.NO_TIER_REV)
            adopt = reference.read(reference.ASTRALD, "mod/user/src/op_adopt.go", self.NO_TIER_REV)
            errors = reference.read(reference.ASTRALD, "mod/user/errors.go", self.NO_TIER_REV)
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        for source, struct in ((join, "opJoinArgs"), (adopt, "opAdoptArgs")):
            with self.subTest(struct=struct):
                found = re.search(rf"type {struct} struct \{{(.*?)\n\}}", source, re.S)
                self.assertIsNotNone(found)
                fields = re.sub(r"[ \t]+", " ", found.group(1))
                self.assertIn("Node string", fields)
                self.assertNotIn("Tier", fields)
        self.assertNotIn("invalid tier", errors)

    ADOPT_REV = "2a42b5ab"
    """The astrald revision whose `user.adopt` and `user.introduce` are the
    SwarmState ops `User.adopt` and `User.introduce` drive, with the
    arguments the pin's ops still declare."""

    ADOPT_GO_REV = "36f6ebef"
    """The astral-go revision astrald `ADOPT_REV` requires (`go.mod:7` there)."""

    def test_adopt_and_introduce_arguments_astrald_declares(self):
        """`User.adopt` sends `node`, and `User.introduce` sends `identity`,
        because the ops' argument structs declare those fields, and
        the refusal texts this module names for the two ops are the ones
        astrald and astral-go declare."""
        try:
            adopt = reference.read(
                reference.ASTRALD, "mod/user/src/op_adopt.go", self.ADOPT_REV
            )
            introduce = reference.read(
                reference.ASTRALD, "mod/user/src/op_introduce.go", self.ADOPT_REV
            )
            errors = reference.read(reference.ASTRALD, "mod/user/errors.go", self.ADOPT_REV)
            go_errors = reference.read(
                reference.ASTRAL_GO, "api/user/errors.go", self.ADOPT_GO_REV
            )
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))

        def fields(source: str, struct: str) -> str:
            found = re.search(rf"type {struct} struct \{{(.*?)\n\}}", source, re.S)
            self.assertIsNotNone(found, struct)
            return re.sub(r"[ \t]+", " ", found.group(1))

        self.assertIn("Node string", fields(adopt, "opAdoptArgs"))
        self.assertIn("Identity string", fields(introduce, "opIntroduceArgs"))
        self.assertIn(f'errors.New("{user_module.ERR_NODE_ALREADY_MEMBER}")', errors)
        self.assertIn(f'astral.NewError("{user_module.ERR_INTRODUCE_SELF}")', go_errors)

    def test_every_op_constant_here_is_an_op_astrald_carries(self):
        """A census rather than a list: an op constant the pin does not
        carry names an op that does not exist.

        A subset, not an equality: the pin carries ops this module declares
        no client for, `user.answer_request`, `user.carry_join` and
        `user.exchange_membership` among them.
        Counted by `Op` method, not by file: the router names an op after its
        method (`mod/user/src/loader.go`, `AddStructPrefix(mod, "Op")`).
        """
        try:
            names = reference.listdir(reference.ASTRALD, "mod/user/src")
            sources = [
                reference.read(reference.ASTRALD, f"mod/user/src/{name}")
                for name in names
                if name.startswith("op_") and not name.endswith("_test.go")
            ]
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        ops = {
            "user." + re.sub(r"(?<!^)([A-Z])", r"_\1", method).lower()
            for source in sources
            for method in re.findall(r"^func \(mod \*Module\) Op(\w+)\(", source, re.M)
        }
        declared = {
            value
            for name, value in vars(user_module).items()
            if name.startswith("OP_") and isinstance(value, str)
        }
        self.assertLessEqual(declared, ops)


class ShapeDeclarationTest(unittest.TestCase):
    """The module's docstring table declares a shape for every op."""

    def test_the_module_declares_a_shape_for_every_op_in_its_table(self):
        """The docstring table is the module's declaration of op shape, which
        design section 4.7 makes a per-op contract. Eleven rows,
        eleven ops."""
        table = [
            line
            for line in (user_module.__doc__ or "").splitlines()
            if line.startswith("| `user.")
        ]
        self.assertEqual(len(table), 11)
        named = {line.split("`")[1] for line in table}
        declared = {
            value
            for name, value in vars(user_module).items()
            if name.startswith("OP_") and isinstance(value, str)
        }
        self.assertEqual(named, declared)
