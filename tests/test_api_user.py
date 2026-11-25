"""The `user` module client: twenty-three ops, seventeen types, one non-`eos` stream.

Three tiers in one file, because the same claim is made at each and the three
must agree:

- **Tier A** pins the wire on bytes nodes sent, captured through
  `Client.call_raw` or `Stream.read_bytes`, which hand back the response body
  unframed and so record exactly what the node wrote. From `furry-bolt`: a
  `mod.users.swarm_member` followed by an `eos`, `user.assets`'s bare `eos`,
  and `user.sync_assets`'s single `uint64` frame with **no** `eos` after it.
  The last is the whole reason design section 3.10 names a third streaming
  shape. From an unclaimed node at astrald `26bb51d5`: `user.new_node_contract`
  answering the three-permit contract that replaced the four-permit one. From
  an unclaimed isolated astrald built from `5f17900d`: `user.derive_identity`
  and `user.bootstrap` answering the user the BIP-39 test words derive, read
  raw after hand-framed words. From an isolated astrald built from `5b4dde12`
  with the default gate: `user.info` in each of the three node states, and
  `user.bootstrap` called by the manager. `mod.user.info` is also pinned
  against astral-go `2481dd7a`'s own output in `INFO_GO_VECTORS`.
- **Tier B** pins the twenty-three ops against `MockApphost`: the query string each
  one builds, the answer each one accepts, the three body-input ops' frame order
  and their absent terminator, and the guards that keep an empty target from
  reaching a node that would read it as `anyone`.
- **Tier C** runs the read-only ops against a real node. Nothing here mutates:
  `adopt`, `expel`, `add_asset`, `remove_asset`, `sync_with`,
  `request_membership`, `accept_contract`, `accept_membership`, `bootstrap`,
  `join`, `set_swarm_join_policy`, `set_swarm_invite_policy` and
  `set_contract_accept_policy` are exercised against the mock alone, and so is
  `derive_identity`.

A node under the live tier is fresh, unclaimed or claimed, and which one is not
this SDK's to choose, so the live tier reads `Info.state` from `user.info`,
which answers in every state, and asserts the refusal an unclaimed node gives
or the decoded object a claimed one does. The unclaimed refusals were verified
on an isolated astrald built from `5f17900d`; the claimed path was last
verified on `furry-bolt`, before astrald `f0f162d0` put an authorizer in front
of every swarm read.
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest
from typing import Any

import astral
from astral.api.auth import Contract, Permit, SignedContract
from astral.api.user import (
    AdminSwarmAction,
    AssetSync,
    BootstrapResult,
    DEFAULT_CONTRACT_VALIDITY,
    DeriveIdentityResult,
    ERR_ALREADY_CLAIMED,
    ERR_CONTRACT_DECLINED,
    ERR_INTRODUCE_SELF,
    ERR_JOIN_SELF,
    ERR_NO_ACTIVE_CONTRACT,
    ERR_REQUEST_DECLINED,
    EVENT_ASSETS,
    Expulsion,
    Info,
    MINIMAL_CONTRACT_LENGTH,
    Notification,
    OP_ACCEPT_CONTRACT,
    OP_ACCEPT_MEMBERSHIP,
    OP_ADD_ASSET,
    OP_ADOPT,
    OP_ASSETS,
    OP_BOOTSTRAP,
    OP_CONTRACT,
    OP_DERIVE_IDENTITY,
    OP_EXPEL,
    OP_INFO,
    OP_INTRODUCE,
    OP_JOIN,
    OP_LIST_EXPELLED,
    OP_LIST_SIBLINGS,
    OP_NEW_NODE_CONTRACT,
    OP_REMOVE_ASSET,
    OP_REQUEST_MEMBERSHIP,
    OP_SET_CONTRACT_ACCEPT_POLICY,
    OP_SET_SWARM_INVITE_POLICY,
    OP_SET_SWARM_JOIN_POLICY,
    OP_SWARM_STATUS,
    OP_SYNC_ASSETS,
    OP_SYNC_WITH,
    OpUpdate,
    SeeSwarmAction,
    SignedExpulsion,
    SwarmInviteDecision,
    SwarmInviteRequest,
    SwarmJoinDecision,
    SwarmJoinRequest,
    SwarmMember,
    STATE_CLAIMED,
    STATE_FRESH,
    STATE_UNCLAIMED,
    SwarmMembershipAction,
    USER_TYPES,
    User,
    is_node_contract,
    new_node_contract_local,
)
from astral.client import connect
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
from astral.types import Duration, Identity, Nonce, ObjectID, Time, Zone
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
# `2481dd7a`'s output for the Go struct literal the value mirrors, from a program
# linked against it printing `hex.EncodeToString` of what `WriteTo` wrote,
# `json.Marshal` of the value, the line `channel.TextSender` wrote, and
# `astral.ResolveObjectID`. `info_claimed`'s contract is the one `furry-bolt`
# signed, which the program decoded from that node's capture of `user.info`
# before `State` and `Manager` existed; its manager is the secp256k1 base point.
# `info_claimed` is astral-go `12592999`'s output instead: the same program read
# `2481dd7a`'s JSON for it into `user.Info` and wrote the four forms, which adds
# the contract's nil `ApprovalID`. Its `ContractID` is still the node's, the ID
# of the contract as `furry-bolt` wrote it before `ApprovalID` existed.
INFO_GO_VECTORS: dict[str, tuple[str, str, str, str]] = {
    "info_fresh": (
        "0000000005667265736800",
        '{"NodeAlias":"","UserAlias":"","ContractID":null,"Contract":null,'
        '"State":"fresh","Manager":null}',
        "#[mod.user.info]:AAAAAAVmcmVzaAA=",
        "data1b5af5ka33nb65jte6b8tgxtgp5bg631g8djfyz4e6fic6hqaqhfms",
    ),
    "info_unclaimed": (
        "0000000009756e636c61696d6564010279be667ef9dcbbac55a06295ce870b07029bfc"
        "db2dce28d959f2815b16f81798",
        '{"NodeAlias":"","UserAlias":"","ContractID":null,"Contract":null,'
        '"State":"unclaimed","Manager":"0279be667ef9dcbbac55a06295ce870b07029bf'
        'cdb2dce28d959f2815b16f81798"}',
        "#[mod.user.info]:AAAAAAl1bmNsYWltZWQBAnm+Zn753LusVaBilc6HCwcCm/zbLc4o2Vny"
        "gVsW+BeY",
        "data1rrjr6e7kk3yfsa8o9coht8btgqaa47suqse9ynmndagph7ppwc7qu",
    ),
    "info_claimed": (
        "0a66757272792d626f6c741130336134303239303a3833396639343164010000000000"
        "00017b35f07d56df0b9da0dab570df28a74d453f3f36057072dba619797479f63dd0f7"
        "01010103a40290fa01b9127b06f3dd990219939274e2e61afab7445f608ad652839f94"
        "1d0103b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"
        "0000000401206d6f642e757365722e737761726d5f6d656d626572736869705f616374"
        "696f6e000001156d6f642e757365722e657870656c5f616374696f6e000101156d6f64"
        "2e757365722e61646f70745f616374696f6e000101146d6f642e757365722e696e666f"
        "5f616374696f6e00011935f826fb049d7400010461736e31004830460221008ff2ac7d"
        "ab887549f53049289582dbc9eeb0f35030bf3696e400588fc456e76d022100cacc8bfa"
        "2e5be25063543a69aebb12ad2e6b58ebf5f6e2121b0c7d437df28c00010461736e3100"
        "4730450220057543b8ad4c959f8df427b4023ee63c207830c9de78665ffb56d2db76cf"
        "0a240221008f061c31de5c022eac244054b76ccfbebf70ccc6ebf28cb9fd940e622f78"
        "93a907636c61696d6564010279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28"
        "d959f2815b16f81798",
        '{"NodeAlias":"furry-bolt","UserAlias":"03a40290:839f941d","ContractID":"'
        'data1zspxoximp6nh7wdpmkhg9fnuw4tj98h5ykhd15qub16mwx85d5w8z","Contract":{'
        '"Contract":{"ApprovalID":null,"ExpiresAt":"2027-07-26T19:41:11.017692532'
        'Z","Issuer":"03a40290fa01b9127b06f3dd990219939274e2e61afab7445f608ad6528'
        '39f941d","Permits":[{"Action":"mod.user.swarm_membership_action","Constr'
        'aints":null,"Delegation":0},{"Action":"mod.user.expel_action","Constrain'
        'ts":null,"Delegation":1},{"Action":"mod.user.adopt_action","Constraints"'
        ':null,"Delegation":1},{"Action":"mod.user.info_action","Constraints":nul'
        'l,"Delegation":1}],"Subject":"03b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf9'
        '4b6b54a3978df81185bd7ae1"},"IssuerSig":{"Data":"MEYCIQCP8qx9q4h1SfUwSSiV'
        'gtvJ7rDzUDC/NpbkAFiPxFbnbQIhAMrMi/ouW+JQY1Q6aa67Eq0ua1jr9fbiEhsMfUN98owA'
        '","Scheme":"asn1"},"SubjectSig":{"Data":"MEUCIAV1Q7itTJWfjfQntAI+5jwgeDD'
        'J3nhmX/tW0tt2zwokAiEAjwYcMd5cAi6sJEBUt2zPvr9wzMbr8oy5/ZQOYi94k6k=","Sche'
        'me":"asn1"}},"State":"claimed","Manager":"0279be667ef9dcbbac55a06295ce87'
        '0b07029bfcdb2dce28d959f2815b16f81798"}',
        "#[mod.user.info]:CmZ1cnJ5LWJvbHQRMDNhNDAyOTA6ODM5Zjk0MWQBAAAAAAAAAXs18H1W3"
        "wudoNq1cN8op01FPz82BXBy26YZeXR59j3Q9wEBAQOkApD6AbkSewbz3ZkCGZOSdOLmGvq3RF9"
        "gitZSg5+UHQEDsnBJSLsuRgPMsbzV8B9d+apSy/lLa1Sjl434EYW9euEAAAAEASBtb2QudXNlc"
        "i5zd2FybV9tZW1iZXJzaGlwX2FjdGlvbgAAARVtb2QudXNlci5leHBlbF9hY3Rpb24AAQEVbW9"
        "kLnVzZXIuYWRvcHRfYWN0aW9uAAEBFG1vZC51c2VyLmluZm9fYWN0aW9uAAEZNfgm+wSddAABB"
        "GFzbjEASDBGAiEAj/KsfauIdUn1MEkolYLbye6w81AwvzaW5ABYj8RW520CIQDKzIv6LlviUGN"
        "UOmmuuxKtLmtY6/X24hIbDH1DffKMAAEEYXNuMQBHMEUCIAV1Q7itTJWfjfQntAI+5jwgeDDJ3"
        "nhmX/tW0tt2zwokAiEAjwYcMd5cAi6sJEBUt2zPvr9wzMbr8oy5/ZQOYi94k6kHY2xhaW1lZAE"
        "Ceb5mfvncu6xVoGKVzocLBwKb/NstzijZWfKBWxb4F5g=",
        "data16f8r5s5kpisdxbugc4bw3tfoxkoci4fs383xbc8wfxch77s4t5jyp",
    ),
    "info_zero": (
        "000000000000",
        '{"NodeAlias":"","UserAlias":"","ContractID":null,"Contract":null,'
        '"State":"","Manager":null}',
        "#[mod.user.info]:AAAAAAAA",
        "data1boheqd85ns3wmowdhx7crka45ugnqsienmyfxfk6ar9p1aix9xa65",
    ),
}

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
no user to default to; the node named itself, so issuer and subject are one."""



LIVE_SWARM_STATUS_BODY = bytes.fromhex(
    "166d6f642e75736572732e737761726d5f6d656d6265720000002e"   # frame, 46 B
    "0103b2704948bb2e4603ccb1bcd5f01f5df9aa52cbf94b6b54a3978df81185bd7ae1"
    "0a66757272792d626f6c74"                                    # Alias
    "00"                                                        # Linked = false
    "03656f7300000000"                                          # eos
)

LIVE_ASSETS_BODY = bytes.fromhex("03656f7300000000")
"""`user.assets` on a node with no assets: one `eos` frame and nothing else."""

LIVE_SYNC_ASSETS_BODY = bytes.fromhex("0675696e743634000000080000000000000000")
"""`user.sync_assets` with no rows: one `uint64` frame, **and no `eos`**."""

LIVE_SYNC_ASSETS_FROM_7 = bytes.fromhex("0675696e743634000000080000000000000007")
"""`user.sync_assets?start=7`: the height echoed back, so re-polling is safe."""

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

OID = ObjectID.parse(
    "data19kygic9q9ibq4ibaikrw9ci76kj6fs1jitxk6wjbwnkrezt8q5jk"
)
"""The reference ObjectID of `uint32(42)` (design section 2.7)."""

ACK_FRAME = (ACK, b"")
EOS_FRAME = (EOS, b"")


def frames_of(body: bytes) -> list[tuple[str, bytes]]:
    """Split a captured response body into its `(type, payload)` frames."""
    reader = Reader(body)
    out: list[tuple[str, bytes]] = []
    while reader.remaining:
        type_name = reader.string8()
        out.append((type_name, reader.raw(reader.uint32())))
    return out


def with_nil_approval_id(body: bytes, expires_at: str) -> bytes:
    """One captured frame as astral-go `12592999` writes the same value.

    The captures predate `ApprovalID`, which astral-go `12592999` appends to
    `auth.Contract` after `ExpiresAt` (`api/auth/contract.go:30` there), so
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


INFO_CLAIMED_BODY = with_nil_approval_id(LIVE_INFO_CLAIMED_BODY, "19549323c0d33653")
"""`LIVE_INFO_CLAIMED_BODY` with the contract's nil `ApprovalID`."""

NEW_NODE_CONTRACT_BODY = with_nil_approval_id(
    LIVE_NEW_NODE_CONTRACT_BODY, "1945d65912793c2a"
)
"""`LIVE_NEW_NODE_CONTRACT_BODY` with its nil `ApprovalID`."""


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
        permits=[Permit(action=SwarmMembershipAction.ASTRAL_TYPE, delegation=0)],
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
        info, payload = self.info(LIVE_INFO_FRESH_BODY)
        self.assertEqual(info, Info(state=STATE_FRESH))
        self.assertIsNone(info.manager)
        self.assertIsNone(info.contract)
        self.assertIsNone(info.user_id)
        self.assertEqual(payload_bytes(info), payload)
        self.assertEqual(payload.hex(), INFO_GO_VECTORS["info_fresh"][0])

    def test_an_unclaimed_node_answers_its_state_and_its_manager(self):
        info, payload = self.info(LIVE_INFO_UNCLAIMED_BODY)
        self.assertEqual(info, Info(state=STATE_UNCLAIMED, manager=LIVE_MANAGER))
        self.assertEqual(payload_bytes(info), payload)

    def test_the_claimed_info_frame_decodes_to_a_typed_info(self):
        info, _ = self.info(INFO_CLAIMED_BODY)
        self.assertEqual(info.state, STATE_CLAIMED)
        self.assertEqual(info.manager, LIVE_MANAGER)
        self.assertEqual(info.node_alias, "posh-whack")
        # astrald's DisplayName falls back to a short form for an identity the
        # directory has no alias for, so the user's "alias" is not a name.
        self.assertEqual(info.user_alias, "02ea6286:8832fcd2")
        self.assertEqual(info.user_id, BOOTSTRAP_USER)
        self.assertEqual(info.node_id, LIVE_NODE)

    def test_the_claimed_info_payload_re_encodes_to_the_bytes_it_arrived_as(self):
        """Decode then encode is the identity over the whole nested graph: an
        `Info`, a `SignedContract`, a `Contract`, three `Permit` elements each
        with its own presence byte, two `Signature` pointers, then `State` and
        the `Manager` pointer."""
        info, payload = self.info(INFO_CLAIMED_BODY)
        self.assertEqual(payload_bytes(info), payload)

    def test_the_node_s_contract_id_is_the_id_this_sdk_computes(self):
        """`ContractID` is `astral.ResolveObjectID(contract)` on the node, over
        the contract as it wrote it, without `ApprovalID`. The SDK hashing the
        same bytes gets the same 40, and the contract it encodes today, nil
        `ApprovalID` included, has another ID: the field is in the hash."""
        info, _ = self.info(INFO_CLAIMED_BODY)
        stamp = bytes.fromhex("19549323c0d33653")
        current = payload_bytes(info.contract)
        captured = current.replace(stamp + b"\x00", stamp, 1)
        self.assertEqual(
            object_id_of_bytes(preimage(SignedContract.ASTRAL_TYPE, captured)),
            info.contract_id,
        )
        self.assertNotEqual(object_id(info.contract), info.contract_id)

    def test_the_captured_contract_is_a_fully_signed_management_contract(self):
        info, _ = self.info(INFO_CLAIMED_BODY)
        self.assertIsNone(info.contract.contract.approval_id)
        self.assertTrue(info.contract.fully_signed)
        self.assertTrue(is_node_contract(info.contract.contract))
        self.assertEqual(
            [(p.action, p.delegation) for p in info.contract.contract.permits],
            [
                (SwarmMembershipAction.ASTRAL_TYPE, 0),
                (AdminSwarmAction.ASTRAL_TYPE, 1),
                (SeeSwarmAction.ASTRAL_TYPE, 1),
            ],
        )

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

    def test_the_pre_approval_id_contract_capture_is_refused(self):
        """The capture stops where `ApprovalID`'s nil flag belongs."""
        (_, payload), = frames_of(LIVE_NEW_NODE_CONTRACT_BODY)
        with self.assertRaises(ShortRead):
            Contract.read_payload(object_reader(payload))

    def test_the_new_node_contract_frame_is_three_permits_and_re_encodes(self):
        (type_name, payload), = frames_of(NEW_NODE_CONTRACT_BODY)
        self.assertEqual(type_name, Contract.ASTRAL_TYPE)
        contract = Contract.read_payload(object_reader(payload))
        self.assertEqual(
            [(p.action, p.delegation) for p in contract.permits],
            [
                (SwarmMembershipAction.ASTRAL_TYPE, 0),
                (AdminSwarmAction.ASTRAL_TYPE, 1),
                (SeeSwarmAction.ASTRAL_TYPE, 1),
            ],
        )
        self.assertEqual(contract.issuer, contract.subject)
        self.assertEqual(payload_bytes(contract), payload)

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

    def test_assets_ends_at_an_eos_with_no_object_before_it(self):
        self.assertEqual(frames_of(LIVE_ASSETS_BODY), [EOS_FRAME])

    def test_sync_assets_answers_a_bare_uint64_and_never_an_eos(self):
        """The pin of design section 3.10's third shape. Every generic reader
        in this SDK stops at `eos` or EOF; this op sends neither until the
        responder closes, so a reader that waits for one waits for the close it
        is itself supposed to perform."""
        for body, expected in (
            (LIVE_SYNC_ASSETS_BODY, 0),
            (LIVE_SYNC_ASSETS_FROM_7, 7),
        ):
            with self.subTest(height=expected):
                got = frames_of(body)
                self.assertEqual([name for name, _ in got], ["uint64"])
                self.assertEqual(
                    int.from_bytes(got[0][1], "big"),
                    expected,
                    "the height is the next cursor; an empty answer echoes start",
                )
                self.assertNotIn(EOS, [name for name, _ in got])


class RoundTripTest(unittest.TestCase):
    """The types no live op on this node populates, round-tripped synthetically.

    `furry-bolt` holds no assets and has expelled nobody, so `op_update` and
    `signed_expulsion` have no capture. Their field order is the node's own,
    read from `objects.get_blueprint` this session, and is asserted against the
    declaration in `BlueprintParityTest`.
    """

    def assert_round_trips(self, value: object) -> None:
        payload = payload_bytes(value)
        again = type(value).read_payload(object_reader(payload))
        self.assertEqual(again, value)
        self.assertEqual(payload_bytes(again), payload)

    def test_an_op_update_round_trips(self):
        self.assert_round_trips(
            OpUpdate(nonce=Nonce(0x1122334455667788), object_id=OID, removed=True)
        )

    def test_an_op_update_carries_its_nonce_and_removal_flag_in_order(self):
        update = OpUpdate(nonce=Nonce(1), object_id=OID, removed=False)
        payload = payload_bytes(update)
        self.assertEqual(payload[:8], (1).to_bytes(8, "big"))
        self.assertEqual(payload[8], 1, "the ObjectID pointer's presence byte")
        self.assertEqual(payload[-1], 0, "Removed is the last byte")

    def test_a_removed_update_differs_from_an_added_one_in_one_byte(self):
        added = payload_bytes(OpUpdate(nonce=Nonce(1), object_id=OID, removed=False))
        removed = payload_bytes(OpUpdate(nonce=Nonce(1), object_id=OID, removed=True))
        self.assertEqual(len(added), len(removed))
        self.assertEqual(added[:-1], removed[:-1])

    def test_an_expulsion_round_trips(self):
        self.assert_round_trips(an_expulsion())

    def test_a_signed_expulsion_round_trips(self):
        self.assert_round_trips(
            SignedExpulsion(expulsion=an_expulsion(), issuer_sig=a_signature())
        )

    def test_an_absent_expulsion_body_is_one_nil_byte(self):
        self.assertEqual(
            payload_bytes(SignedExpulsion(expulsion=None, issuer_sig=None)), b"\x00\x00"
        )

    def test_a_notification_round_trips(self):
        self.assert_round_trips(Notification(event=EVENT_ASSETS))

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
    """`mod.user.info` against astral-go `2481dd7a`'s own output, every form."""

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
        self.assertIsNone(claimed.contract.contract.approval_id)

    def test_state_and_manager_follow_the_four_older_fields(self):
        """Appended in Go field order: the claimed payload is the four older
        fields' bytes, then `string8(state)`, then the manager's presence byte
        and its 33 bytes."""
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
        self.assertEqual(head[-2:], b"\x00\x00", "zero State, nil Manager")
        tail = b"\x07claimed\x01" + claimed.manager.key
        self.assertEqual(payload, head[:-2] + tail)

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

    def test_the_declaration_is_the_node_s_blueprint(self):
        """`objects.get_blueprint` on the isolated `5b4dde12` node, decoded."""
        name = b"astral.blueprint"
        node = decode(bytes([len(name)]) + name + bytes.fromhex(LIVE_INFO_NODE_BLUEPRINT))
        self.assertEqual(str(node.type), Info.ASTRAL_TYPE)
        self.assertEqual(
            [(str(f.name), spec_of(f.spec)) for f in node.fields],
            [(f.wire_name, f.spec) for f in Info.FIELDS],
        )
        self.assertEqual(
            [(f.name, spec_of(f.spec)) for f in blueprint_of(Info).fields],
            [(f.wire_name, f.spec) for f in Info.FIELDS],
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
    `mod.user.derive_identity_result`'s and the two contract accept types' on an
    isolated astrald built from `5f17900d`, and the swarm policy types' on one
    built from `1286a469`. The action types are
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
        "mod.user.op_update": [
            ("Nonce", "primitive:nonce64"),
            ("ObjectID", "ptr:object_id.sha256"),
            ("Removed", "primitive:bool"),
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
        "mod.user.notification": [("Event", "primitive:string8")],
        "mod.users.swarm_member": [
            ("Identity", "ptr:identity"),
            ("Alias", "primitive:string8"),
            ("Linked", "primitive:bool"),
        ],
        "mod.user.swarm_join_request": [("Requester", "ptr:identity")],
        "mod.user.swarm_join_decision": [("Allow", "primitive:bool")],
        "mod.user.swarm_invite_request": [
            ("Inviter", "ptr:identity"),
            ("Contract", "ptr:mod.auth.contract"),
        ],
        "mod.user.swarm_invite_decision": [("Allow", "primitive:bool")],
        "mod.user.bootstrap_result": [
            ("Identity", "ptr:identity"),
            ("Mnemonic", "primitive:string16"),
            ("Token", "primitive:string8"),
        ],
        "mod.user.derive_identity_result": [
            ("Identity", "ptr:identity"),
            ("Mnemonic", "primitive:string16"),
        ],
        "mod.user.contract_accept_request": [
            ("Caller", "ptr:identity"),
            ("Contract", "ptr:mod.auth.signed_contract"),
        ],
        "mod.user.contract_accept_decision": [("Allow", "primitive:bool")],
    }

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
                    expected,
                )

    def test_the_action_types_carry_the_embedded_fields_first(self):
        """Go promotes an embedded struct's fields, so `auth.Action`'s two come
        before the concrete type's own and the payload flattens."""
        for kind in (AdminSwarmAction, SeeSwarmAction, SwarmMembershipAction):
            with self.subTest(type=kind.ASTRAL_TYPE):
                names = [f.wire_name for f in kind.FIELDS]
                self.assertEqual(names[:2], ["Nonce", "ActorID"])
        self.assertEqual(
            [f.wire_name for f in AdminSwarmAction.FIELDS][2:], ["Subject", "ObjectID"]
        )
        self.assertEqual([f.wire_name for f in SeeSwarmAction.FIELDS][2:], [])

    def test_the_swarm_action_zero_values_are_the_node_s_bytes(self):
        """`objects.new` on astrald `26bb51d5`: a nonce and one nil flag per
        pointer, in binary, and the promoted keys in JSON."""
        node_binary = {
            AdminSwarmAction: "0000000000000000000000",
            SeeSwarmAction: "000000000000000000",
        }
        node_json = {
            AdminSwarmAction: '{"Nonce":"0","ActorID":null,"Subject":null,"ObjectID":null}',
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

    def test_the_op_names_are_the_twenty_one_the_registry_reports(self):
        """The `shell.spec` registry of an isolated astrald built from
        `5f17900d` answered exactly these twenty-one `user.*` names.
        `user.introduce` and `user.contract` arrived after that node; the
        census in `CitationTest` reads them at the pin."""
        names = sorted(
            value
            for name, value in vars(user_module).items()
            if name.startswith("OP_") and isinstance(value, str)
            and value not in ("user.introduce", "user.contract")
        )
        self.assertEqual(len(names), 21)
        self.assertEqual(
            names,
            [
                "user.accept_contract",
                "user.accept_membership",
                "user.add_asset",
                "user.adopt",
                "user.assets",
                "user.bootstrap",
                "user.derive_identity",
                "user.expel",
                "user.info",
                "user.join",
                "user.list_expelled",
                "user.list_siblings",
                "user.new_node_contract",
                "user.remove_asset",
                "user.request_membership",
                "user.set_contract_accept_policy",
                "user.set_swarm_invite_policy",
                "user.set_swarm_join_policy",
                "user.swarm_status",
                "user.sync_assets",
                "user.sync_with",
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


class NodeContractHelperTest(unittest.TestCase):
    """`new_node_contract_local` and `is_node_contract`, astral-go's two."""

    def test_an_ordinary_member_gets_one_permit(self):
        contract = new_node_contract_local(USER_ID, FURRY_BOLT)
        self.assertEqual(
            [p.action for p in contract.permits], [SwarmMembershipAction.ASTRAL_TYPE]
        )
        self.assertEqual(contract.permits[0].delegation, 0)

    def test_a_management_node_gets_three_permits_two_of_them_delegable(self):
        contract = new_node_contract_local(USER_ID, FURRY_BOLT, management_node=True)
        self.assertEqual(
            [(p.action, p.delegation) for p in contract.permits],
            [
                (SwarmMembershipAction.ASTRAL_TYPE, 0),
                (AdminSwarmAction.ASTRAL_TYPE, 1),
                (SeeSwarmAction.ASTRAL_TYPE, 1),
            ],
        )

    def test_the_management_shape_is_the_one_the_node_answered_with(self):
        """The op passes `managementNode=true` unconditionally, so its answer
        and this helper's three-permit form must be the same object but for
        the parties and the expiry. Compared against the contract astrald
        `26bb51d5` built."""
        (_, payload), = frames_of(NEW_NODE_CONTRACT_BODY)
        live = Contract.read_payload(object_reader(payload))
        local = new_node_contract_local(
            live.issuer, live.subject, management_node=True
        )
        self.assertEqual(
            [(p.action, p.delegation, p.constraints) for p in local.permits],
            [(p.action, p.delegation, p.constraints) for p in live.permits],
        )

    def test_the_default_validity_is_the_node_s_year(self):
        before = Time.now()
        contract = new_node_contract_local(USER_ID, FURRY_BOLT)
        self.assertGreaterEqual(
            int(contract.expires_at), int(before) + int(DEFAULT_CONTRACT_VALIDITY)
        )
        self.assertEqual(DEFAULT_CONTRACT_VALIDITY.text(), "8760h0m0s")
        self.assertEqual(MINIMAL_CONTRACT_LENGTH.text(), "1h0m0s")

    def test_a_duration_is_taken_as_nanoseconds_from_now(self):
        contract = new_node_contract_local(
            USER_ID, FURRY_BOLT, duration=Duration.parse("48h")
        )
        self.assertLess(
            abs(int(contract.expires_at) - int(Time.now()) - 48 * 3600 * 10**9),
            10**9,
        )

    def test_is_node_contract_names_the_membership_permit_and_nothing_else(self):
        self.assertTrue(is_node_contract(new_node_contract_local(USER_ID, FURRY_BOLT)))
        self.assertFalse(
            is_node_contract(
                Contract(
                    issuer=USER_ID,
                    subject=FURRY_BOLT,
                    permits=[Permit(action=SeeSwarmAction.ASTRAL_TYPE)],
                )
            )
        )
        self.assertFalse(is_node_contract(Contract()))

    def test_an_expired_node_contract_is_still_a_node_contract(self):
        """Membership and validity are two questions; `Contract.expired` is the
        other one."""
        contract = new_node_contract_local(
            USER_ID, FURRY_BOLT, duration=Duration(-1)
        )
        self.assertTrue(contract.expired)
        self.assertTrue(is_node_contract(contract))


class ErrorTextTest(unittest.TestCase):
    """The four error texts, read back out of astral-go at the pin.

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
            user_module.ERR_INVITATION_DECLINED,
            user_module.ERR_REQUEST_DECLINED,
            user_module.ERR_CONTRACT_DECLINED,
            user_module.ERR_NO_ACTIVE_CONTRACT,
            user_module.ERR_EXPELLED,
            user_module.ERR_ALREADY_CLAIMED,
            user_module.ERR_JOIN_SELF,
            user_module.ERR_INTRODUCE_SELF,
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
        self.assertEqual(upstream, declared)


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

    def test_swarm_membership_declares_no_constraint_method_and_so_is_allowed(self):
        """astral-go declares none for this one type, and `Permit.allows`
        permits an action that declares none whatever the constraints say."""
        self.assertFalse(hasattr(SwarmMembershipAction, "apply_constraints"))
        permit = Permit(
            action=SwarmMembershipAction.ASTRAL_TYPE,
            constraints=Bundle([Uint64(1)]),
        )
        self.assertTrue(permit.allows(SwarmMembershipAction()))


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
            (LIVE_INFO_FRESH_BODY, STATE_FRESH),
            (LIVE_INFO_UNCLAIMED_BODY, STATE_UNCLAIMED),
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


class AssetsOpTest(UserCase):
    """`user.assets`: ST, ends at `eos`."""

    @bounded()
    async def test_it_returns_the_object_ids(self):
        api = await self.serving(
            {
                OP_ASSETS: Accept(
                    objects=[("object_id.sha256", payload_bytes(OID))], eos=True
                )
            }
        )
        self.assertEqual(await api.assets(), [OID])
        self.assertEqual(self.sent(), OP_ASSETS)

    @bounded()
    async def test_an_empty_asset_set_is_a_bare_eos(self):
        api = await self.serving({OP_ASSETS: Accept(eos=True)})
        self.assertEqual(await api.assets(), [])

    @bounded()
    async def test_a_wrong_element_type_is_a_protocol_error(self):
        api = await self.serving({OP_ASSETS: Accept(objects=[ACK_FRAME], eos=True)})
        with self.assertRaises(ProtocolError):
            await api.assets()


class SyncAssetsOpTest(UserCase):
    """`user.sync_assets`: updates, then a bare `uint64`, and no `eos`."""

    @staticmethod
    def height(value: int) -> tuple[str, bytes]:
        return ("uint64", value.to_bytes(8, "big"))

    @staticmethod
    def update(nonce: int, removed: bool = False) -> tuple[str, bytes]:
        return (
            OpUpdate.ASTRAL_TYPE,
            payload_bytes(
                OpUpdate(nonce=Nonce(nonce), object_id=OID, removed=removed)
            ),
        )

    @bounded()
    async def test_it_reads_to_the_height_and_stops_without_an_eos(self):
        api = await self.serving(
            {
                f"{OP_SYNC_ASSETS}?start=0": Accept(
                    objects=[self.update(1), self.update(2, removed=True)]
                    + [self.height(3)],
                    hold=True,
                )
            }
        )
        answer = await api.sync_assets()
        self.assertIsInstance(answer, AssetSync)
        self.assertEqual(answer.next_height, 3)
        self.assertEqual([u.nonce for u in answer.updates], [Nonce(1), Nonce(2)])
        self.assertEqual([u.removed for u in answer.updates], [False, True])
        self.assert_no_faults()

    @bounded()
    async def test_the_answer_unpacks_as_the_pair_the_design_names(self):
        api = await self.serving(
            {f"{OP_SYNC_ASSETS}?start=0": Accept(objects=[self.height(0)], hold=True)}
        )
        updates, next_height = await api.sync_assets()
        self.assertEqual(updates, [])
        self.assertEqual(next_height, 0)

    @bounded()
    async def test_a_held_open_stream_still_returns_because_nothing_waits_for_eos(self):
        """`hold=True` keeps the mock's connection open after the height, which
        is what the node does until the op returns. A reader that waited for a
        terminator would block here until the deadline."""
        api = await self.serving(
            {f"{OP_SYNC_ASSETS}?start=0": Accept(objects=[self.height(9)], hold=True)}
        )
        self.assertEqual((await api.sync_assets()).next_height, 9)

    @bounded()
    async def test_the_start_height_travels(self):
        api = await self.serving(
            {f"{OP_SYNC_ASSETS}?start=7": Accept(objects=[self.height(7)], hold=True)}
        )
        self.assertEqual((await api.sync_assets(start=7)).next_height, 7)
        self.assertEqual(self.sent(), f"{OP_SYNC_ASSETS}?start=7")

    @bounded()
    async def test_a_stream_that_ends_with_no_height_is_a_protocol_error(self):
        api = await self.serving({f"{OP_SYNC_ASSETS}?start=0": Accept()})
        with self.assertRaises(ProtocolError) as caught:
            await api.sync_assets()
        self.assertIn("no height", str(caught.exception))

    @bounded()
    async def test_an_eos_before_the_height_is_reported_and_not_awaited(self):
        """astrald sends no `eos` here. One arriving means the op changed shape,
        which is a report and not a hang."""
        api = await self.serving({f"{OP_SYNC_ASSETS}?start=0": Accept(eos=True)})
        with self.assertRaises(ProtocolError):
            await api.sync_assets()

    @bounded()
    async def test_an_object_that_is_neither_an_update_nor_a_height_is_reported(self):
        api = await self.serving(
            {f"{OP_SYNC_ASSETS}?start=0": Accept(objects=[ACK_FRAME], hold=True)}
        )
        with self.assertRaises(ProtocolError) as caught:
            await api.sync_assets()
        self.assertIn(OpUpdate.ASTRAL_TYPE, str(caught.exception))

    @bounded()
    async def test_an_error_message_surfaces_as_a_remote_error(self):
        api = await self.serving(
            {f"{OP_SYNC_ASSETS}?start=0": Accept(objects=[frame_error("db error")])}
        )
        with self.assertRaises(RemoteError):
            await api.sync_assets()

    @bounded()
    async def test_a_negative_height_never_reaches_the_node(self):
        api = await self.serving({OP_SYNC_ASSETS: Accept()})
        with self.assertRaises(BadArgument):
            await api.sync_assets(start=-1)
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_height_that_is_not_an_int_never_reaches_the_node(self):
        api = await self.serving({OP_SYNC_ASSETS: Accept()})
        with self.assertRaises(BadArgumentType):
            await api.sync_assets(start="7")  # type: ignore[arg-type]
        self.assertEqual(self.mock.queries, [])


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
        inert on astrald `6974d9e7` -- the context it builds is never used --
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


class NewNodeContractOpTest(UserCase):
    """`user.new_node_contract`: RR, pure construction, three arguments."""

    def contract_frame(self) -> tuple[str, bytes]:
        return (Contract.ASTRAL_TYPE, payload_bytes(a_contract()))

    @bounded()
    async def test_no_argument_sends_a_bare_op(self):
        api = await self.serving(
            {OP_NEW_NODE_CONTRACT: Accept(objects=[self.contract_frame()])}
        )
        contract = await api.new_node_contract()
        self.assertEqual(contract, a_contract())
        self.assertEqual(self.sent(), OP_NEW_NODE_CONTRACT)

    @bounded()
    async def test_the_three_arguments_travel_under_their_own_names(self):
        api = await self.serving(
            {OP_NEW_NODE_CONTRACT: Accept(objects=[self.contract_frame()])}
        )
        await api.new_node_contract(
            user="somebody", node=FURRY_BOLT, duration="48h"
        )
        self.assertEqual(
            self.params()[1],
            {"user": "somebody", "node": FURRY_BOLT.text(), "duration": "48h"},
        )

    @bounded()
    async def test_a_duration_object_travels_as_go_duration_syntax(self):
        api = await self.serving(
            {OP_NEW_NODE_CONTRACT: Accept(objects=[self.contract_frame()])}
        )
        await api.new_node_contract(duration=Duration.parse("90m"))
        self.assertEqual(self.params()[1], {"duration": "1h30m0s"})

    @bounded()
    async def test_a_year_unit_never_reaches_the_node(self):
        """Go's `ParseDuration` has no year unit and answers `time: unknown
        unit "y" in duration "1y"` -- verified live. `Duration.parse` carries
        Go's unit table, so the refusal happens here."""
        api = await self.serving({OP_NEW_NODE_CONTRACT: Accept()})
        with self.assertRaises(ParseError) as caught:
            await api.new_node_contract(duration="1y")
        self.assertIn("'y'", str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_empty_name_never_reaches_the_node(self):
        api = await self.serving({OP_NEW_NODE_CONTRACT: Accept()})
        with self.assertRaises(BadArgument):
            await api.new_node_contract(user="")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_unknown_name_surfaces_as_a_remote_error(self):
        api = await self.serving(
            {OP_NEW_NODE_CONTRACT: Accept(objects=[frame_error("unknown identity: x")])}
        )
        with self.assertRaises(RemoteError):
            await api.new_node_contract(user="x")


class AssetOpTest(UserCase):
    """`user.add_asset` and `user.remove_asset`: RR, one `ack`, one argument."""

    @bounded()
    async def test_add_sends_the_object_id_and_reads_the_ack(self):
        api = await self.serving(
            {f"{OP_ADD_ASSET}?id={OID}": Accept(objects=[ACK_FRAME])}
        )
        self.assertIsNone(await api.add_asset(OID))
        self.assertEqual(self.sent(), f"{OP_ADD_ASSET}?id={OID}")

    @bounded()
    async def test_remove_sends_the_object_id_and_reads_the_ack(self):
        api = await self.serving(
            {f"{OP_REMOVE_ASSET}?id={OID}": Accept(objects=[ACK_FRAME])}
        )
        self.assertIsNone(await api.remove_asset(str(OID)))
        self.assertEqual(self.sent(), f"{OP_REMOVE_ASSET}?id={OID}")

    @bounded()
    async def test_the_id_is_always_sent_because_the_op_requires_it(self):
        """astrald tags `ID` required, so an omitted argument is refused before
        the op runs. The argument is mandatory here and no query leaves."""
        api = await self.serving({OP_ADD_ASSET: Accept(objects=[ACK_FRAME])})
        with self.assertRaises(TypeError):
            await api.add_asset()  # type: ignore[call-arg]
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_value_that_is_not_an_object_id_never_reaches_the_node(self):
        api = await self.serving({OP_ADD_ASSET: Accept(objects=[ACK_FRAME])})
        with self.assertRaises(ParseError) as caught:
            await api.add_asset("not-an-object-id")
        self.assertIn(OP_ADD_ASSET, str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_database_failure_arrives_as_a_remote_error(self):
        """`op_add_asset.go` accepts first and answers a database failure with
        its text, so the failure is a `RemoteError`."""
        api = await self.serving(
            {f"{OP_ADD_ASSET}?id={OID}": Accept(objects=[frame_error("database is locked")])}
        )
        with self.assertRaises(RemoteError) as caught:
            await api.add_asset(OID)
        self.assertEqual(caught.exception.message, "database is locked")


class SyncWithOpTest(UserCase):
    """`user.sync_with`: RR, one `ack`, an identity argument."""

    @bounded()
    async def test_it_sends_the_identity_alone(self):
        """`start` is undeclared on astrald `6974d9e7`, and the node reads the
        height out of its own tree."""
        query = f"{OP_SYNC_WITH}?identity={FURRY_BOLT.text()}"
        api = await self.serving({query: Accept(objects=[ACK_FRAME])})
        self.assertIsNone(await api.sync_with(FURRY_BOLT))
        self.assertEqual(self.sent(), query)
        self.assertNotIn("start", self.params()[1])

    @bounded()
    async def test_it_accepts_no_start_keyword(self):
        """`start` is undeclared on astrald `6974d9e7`, so naming one is a
        `TypeError` and nothing reaches the node."""
        api = await self.serving({OP_SYNC_WITH: Accept(objects=[ACK_FRAME])})
        with self.assertRaises(TypeError):
            await api.sync_with(FURRY_BOLT, start=12)
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_directory_name_never_reaches_the_node(self):
        """This client parses the argument as an identity and names the fix.
        The op resolves a name here and answers one that does not resolve with
        `unknown identity`, so a directory name would travel; refusing it locally is this
        client's choice and the error says to resolve it first."""
        api = await self.serving({OP_SYNC_WITH: Accept(objects=[ACK_FRAME])})
        with self.assertRaises(ParseError) as caught:
            await api.sync_with(FURRY_BOLT_ALIAS)
        self.assertIn("resolve it first", str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_error_message_surfaces_as_a_remote_error(self):
        """`syncAssets` returns `ErrNoActiveContract` as an object on the
        stream, not as a rejection: the op accepts before it runs."""
        query = f"{OP_SYNC_WITH}?identity={FURRY_BOLT.text()}"
        api = await self.serving(
            {query: Accept(objects=[frame_error("no active contract")])}
        )
        with self.assertRaises(RemoteError) as caught:
            await api.sync_with(FURRY_BOLT)
        self.assertEqual(caught.exception.message, "no active contract")


class AdoptAndExpelOpTest(UserCase):
    """`user.adopt` and `user.expel`: RR, one `identity=` argument each."""

    def signed_frame(self) -> tuple[str, bytes]:
        return (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))

    def expulsion_frame(self) -> tuple[str, bytes]:
        signed = SignedExpulsion(expulsion=an_expulsion(), issuer_sig=a_signature())
        return (SignedExpulsion.ASTRAL_TYPE, payload_bytes(signed))

    @bounded()
    async def test_adopt_sends_the_identity_and_returns_the_signed_contract(self):
        api = await self.serving(
            {f"{OP_ADOPT}?identity=somebody": Accept(objects=[self.signed_frame()])}
        )
        signed = await api.adopt("somebody")
        self.assertIsInstance(signed, SignedContract)
        self.assertEqual(self.sent(), f"{OP_ADOPT}?identity=somebody")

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
                f"{OP_ADOPT}?identity={OTHER.text()}": Accept(
                    objects=[self.signed_frame()]
                )
            }
        )
        await api.adopt(OTHER)
        self.assertEqual(self.params()[1], {"identity": OTHER.text()})

    @bounded()
    async def test_the_routing_target_is_still_reachable_on_these_two_ops(self):
        """The op's own target is `node`, so `target=` in the keywords keeps
        meaning the node this query is routed to. On these two ops those are
        genuinely different nodes."""
        api = await self.serving(
            {f"{OP_ADOPT}?identity=somebody": Accept(objects=[self.signed_frame()])}
        )
        await api.adopt("somebody", target=OTHER, caller=FURRY_BOLT)
        query = self.mock.queries[0]
        self.assertEqual(query.target, OTHER)
        self.assertEqual(query.caller, FURRY_BOLT)
        self.assertEqual(parse(query.query)[1], {"identity": "somebody"})

    @bounded()
    async def test_an_empty_target_never_reaches_the_node(self):
        """astrald resolves the empty string to the zero identity rather than
        failing, so the op would sign a membership contract, or an irreversible
        ban, naming `anyone`."""
        for method in ("adopt", "expel"):
            with self.subTest(op=method):
                api = await self.serving({OP_ADOPT: Accept(), OP_EXPEL: Accept()})
                with self.assertRaises(BadArgument) as caught:
                    await getattr(api, method)("")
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
            {f"{OP_ADOPT}?identity=somebody": Accept(objects=[self.expulsion_frame()])}
        )
        with self.assertRaises(ProtocolError) as caught:
            await api.adopt("somebody")
        self.assertIn(SignedContract.ASTRAL_TYPE, str(caught.exception))


class IntroduceAndContractOpTest(UserCase):
    """`user.introduce`, RR with an `identity=` argument and an `ack`, and
    `user.contract`, RR with no argument and the signed contract."""

    @bounded()
    async def test_introduce_sends_the_identity_and_returns_on_the_ack(self):
        api = await self.serving(
            {f"{OP_INTRODUCE}?identity=somebody": Accept(objects=[ACK_FRAME])}
        )
        self.assertIsNone(await api.introduce("somebody"))
        self.assertEqual(self.sent(), f"{OP_INTRODUCE}?identity=somebody")

    @bounded()
    async def test_introduce_sends_an_identity_as_sixty_six_hex_characters(self):
        api = await self.serving(
            {f"{OP_INTRODUCE}?identity={OTHER.text()}": Accept(objects=[ACK_FRAME])}
        )
        await api.introduce(OTHER)
        self.assertEqual(self.params()[1], {"identity": OTHER.text()})

    @bounded()
    async def test_introduce_refuses_an_empty_name_before_a_query_leaves(self):
        api = await self.serving({OP_INTRODUCE: Accept()})
        with self.assertRaises(BadArgument):
            await api.introduce("")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_introduce_to_self_surfaces_as_a_remote_error(self):
        api = await self.serving(
            {
                f"{OP_INTRODUCE}?identity=somebody": Accept(
                    objects=[frame_error(ERR_INTRODUCE_SELF)]
                )
            }
        )
        with self.assertRaises(RemoteError) as caught:
            await api.introduce("somebody")
        self.assertEqual(caught.exception.message, "cannot introduce to self")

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


class RequestMembershipOpTest(UserCase):
    """`user.request_membership`: RR, no argument, the caller is the subject."""

    @bounded()
    async def test_it_sends_no_parameters_and_returns_the_signed_contract(self):
        api = await self.serving(
            {
                OP_REQUEST_MEMBERSHIP: Accept(
                    objects=[
                        (SignedContract.ASTRAL_TYPE, payload_bytes(a_signed_contract()))
                    ]
                )
            }
        )
        self.assertIsInstance(await api.request_membership(), SignedContract)
        self.assertEqual(self.sent(), OP_REQUEST_MEMBERSHIP)

    @bounded()
    async def test_a_declined_request_surfaces_as_a_remote_error(self):
        api = await self.serving(
            {OP_REQUEST_MEMBERSHIP: Accept(objects=[frame_error("request declined")])}
        )
        with self.assertRaises(RemoteError) as caught:
            await api.request_membership()
        self.assertEqual(caught.exception.message, "request declined")


class AcceptMembershipOpTest(UserCase):
    """`user.accept_membership`: WA, two inputs on the body, no `eos`."""

    async def node(
        self, *answers: tuple[str, bytes]
    ) -> tuple[User, BodyReadingNode]:
        route = BodyReadingNode(*answers, expect=2)
        mock = MockApphost(routes={OP_ACCEPT_MEMBERSHIP: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        return await self.user(mock), route

    @bounded()
    async def test_both_inputs_travel_on_the_body_in_order(self):
        signature = a_signature()
        api, route = await self.node(
            ("mod.crypto.signature", payload_bytes(signature))
        )
        answer = await api.accept_membership(a_contract(), signature)  # type: ignore[arg-type]
        self.assertEqual(self.sent(), OP_ACCEPT_MEMBERSHIP)
        self.assertEqual(
            route.types, [Contract.ASTRAL_TYPE, "mod.crypto.signature"]
        )
        self.assertEqual(route.received[0][1], payload_bytes(a_contract()))
        self.assertEqual(answer, signature)

    @bounded()
    async def test_no_terminator_follows_the_inputs(self):
        """The op's reader breaks on the object it expects and answers
        `err_unexpected_object` for anything else, so an `eos` after the last
        input is an error rather than a no-op.

        The node reads a **third** frame that never comes and answers nothing,
        so the call expires on its own short budget and the recorded frames are
        everything the client wrote. Asserting the absence of a terminator
        against a node that reads only two frames would pass whether or not one
        was sent.
        """
        route = BodyReadingNode(expect=3)
        mock = MockApphost(routes={OP_ACCEPT_MEMBERSHIP: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        api = await self.user(mock)
        with self.assertRaises(QueryTimeout):
            await api.accept_membership(
                a_contract(), a_signature(), timeout=0.3  # type: ignore[arg-type]
            )
        self.assertEqual(route.types, [Contract.ASTRAL_TYPE, "mod.crypto.signature"])
        self.assertNotIn(EOS, route.types)

    @bounded()
    async def test_a_stream_that_answers_nothing_is_reported(self):
        api, _ = await self.node()
        with self.assertRaises(ProtocolError) as caught:
            await api.accept_membership(a_contract(), a_signature())  # type: ignore[arg-type]
        self.assertIn("without a signature", str(caught.exception))

    @bounded()
    async def test_a_declined_invitation_surfaces_as_a_remote_error(self):
        api, _ = await self.node(frame_error("invitation declined"))
        with self.assertRaises(RemoteError) as caught:
            await api.accept_membership(a_contract(), a_signature())  # type: ignore[arg-type]
        self.assertEqual(caught.exception.message, "invitation declined")

    @bounded()
    async def test_an_error_after_the_signature_fails_the_whole_ceremony(self):
        """The node countersigned and then failed to index, store or activate.
        The exchange did not complete, so the countersignature is discarded
        with the error rather than returned as a success."""
        api, _ = await self.node(
            ("mod.crypto.signature", payload_bytes(a_signature())),
            frame_error("failed to index contract"),
        )
        with self.assertRaises(RemoteError) as caught:
            await api.accept_membership(a_contract(), a_signature())  # type: ignore[arg-type]
        self.assertEqual(caught.exception.message, "failed to index contract")

    @bounded()
    async def test_a_signed_contract_is_refused_before_it_is_sent(self):
        api, _ = await self.node()
        with self.assertRaises(BadArgumentType) as caught:
            await api.accept_membership(a_signed_contract(), a_signature())  # type: ignore[arg-type]
        self.assertIn("unsigned body", str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_second_input_that_is_not_a_signature_is_refused(self):
        api, _ = await self.node()
        with self.assertRaises(BadArgumentType) as caught:
            await api.accept_membership(a_contract(), a_contract())  # type: ignore[arg-type]
        self.assertIn("issuer's signature", str(caught.exception))
        self.assertEqual(self.mock.queries, [])


class AcceptContractOpTest(UserCase):
    """`user.accept_contract`: WA, one input on the body, one `ack`."""

    async def node(
        self, *answers: tuple[str, bytes]
    ) -> tuple[User, BodyReadingNode]:
        route = BodyReadingNode(*answers, expect=1)
        mock = MockApphost(routes={OP_ACCEPT_CONTRACT: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        return await self.user(mock), route

    @bounded()
    async def test_the_signed_contract_travels_on_the_body(self):
        api, route = await self.node(ACK_FRAME)
        self.assertIsNone(await api.accept_contract(a_signed_contract()))
        self.assertEqual(self.sent(), OP_ACCEPT_CONTRACT)
        self.assertEqual(route.types, [SignedContract.ASTRAL_TYPE])
        self.assertEqual(route.received[0][1], payload_bytes(a_signed_contract()))

    @bounded()
    async def test_no_terminator_follows_the_input(self):
        """The node reads a **second** frame that never comes, so the recorded
        frames are everything the client wrote and the absence of a terminator
        is a fact rather than an artefact of how much the mock read."""
        route = BodyReadingNode(expect=2)
        mock = MockApphost(routes={OP_ACCEPT_CONTRACT: route})
        await self.enterAsyncContext(mock)
        self.mock = mock
        api = await self.user(mock)
        with self.assertRaises(QueryTimeout):
            await api.accept_contract(a_signed_contract(), timeout=0.3)
        self.assertEqual(route.types, [SignedContract.ASTRAL_TYPE])
        self.assertNotIn(EOS, route.types)

    @bounded()
    async def test_an_unsigned_contract_is_refused_before_it_is_sent(self):
        api, _ = await self.node(ACK_FRAME)
        with self.assertRaises(BadArgumentType) as caught:
            await api.accept_contract(a_contract())  # type: ignore[arg-type]
        self.assertIn("already signed", str(caught.exception))
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_an_invalid_contract_surfaces_as_a_remote_error(self):
        api, _ = await self.node(frame_error("invalid contract"))
        with self.assertRaises(RemoteError) as caught:
            await api.accept_contract(a_signed_contract())
        self.assertEqual(caught.exception.message, "invalid contract")

    @bounded()
    async def test_a_node_that_is_already_claimed_answers_the_text(self):
        api, _ = await self.node(frame_error(ERR_ALREADY_CLAIMED))
        with self.assertRaises(RemoteError) as caught:
            await api.accept_contract(a_signed_contract())
        self.assertEqual(caught.exception.message, ERR_ALREADY_CLAIMED)

    @bounded()
    async def test_a_declined_contract_answers_the_text(self):
        api, _ = await self.node(frame_error(ERR_CONTRACT_DECLINED))
        with self.assertRaises(RemoteError) as caught:
            await api.accept_contract(a_signed_contract())
        self.assertEqual(caught.exception.message, ERR_CONTRACT_DECLINED)

    @bounded()
    async def test_a_stream_that_answers_nothing_is_reported(self):
        api, _ = await self.node()
        with self.assertRaises(ProtocolError) as caught:
            await api.accept_contract(a_signed_contract())
        self.assertIn("without an answer", str(caught.exception))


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
    async def test_an_empty_name_never_reaches_the_node(self):
        api = await self.serving({OP_JOIN: Accept()})
        with self.assertRaises(BadArgument):
            await api.join("")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_each_refusal_is_a_remote_error(self):
        for message in (ERR_ALREADY_CLAIMED, ERR_JOIN_SELF, ERR_REQUEST_DECLINED, "not permitted"):
            with self.subTest(message=message):
                api = await self.serving({OP_JOIN: Accept(objects=[frame_error(message)])})
                with self.assertRaises(RemoteError) as caught:
                    await api.join("somebody")
                self.assertEqual(caught.exception.message, message)


class SwarmPolicyOpTest(UserCase):
    """`user.set_swarm_join_policy` and `user.set_swarm_invite_policy`: RR, one
    `ack`, three optional arguments."""

    @bounded()
    async def test_a_delegate_travels_as_identity_and_operation(self):
        for op, method in (
            (OP_SET_SWARM_JOIN_POLICY, "set_swarm_join_policy"),
            (OP_SET_SWARM_INVITE_POLICY, "set_swarm_invite_policy"),
            (OP_SET_CONTRACT_ACCEPT_POLICY, "set_contract_accept_policy"),
        ):
            with self.subTest(op=op):
                api = await self.serving({op: Accept(objects=[ACK_FRAME])})
                self.assertIsNone(
                    await getattr(api, method)(OTHER, "policy.decide", timeout="90s")
                )
                self.assertEqual(
                    self.params(),
                    (
                        op,
                        {
                            "identity": OTHER.text(),
                            "operation": "policy.decide",
                            "timeout": "1m30s",
                        },
                    ),
                )

    @bounded()
    async def test_no_delegate_restores_the_config_value(self):
        """Both names empty is the op's restore: the node clears the stored
        delegate, which restores the config value, and answers `ack`."""
        api = await self.serving(
            {OP_SET_SWARM_JOIN_POLICY: Accept(objects=[ACK_FRAME])}
        )
        await api.set_swarm_join_policy()
        self.assertEqual(self.sent(), OP_SET_SWARM_JOIN_POLICY)

    @bounded()
    async def test_one_name_without_the_other_never_reaches_the_node(self):
        api = await self.serving({OP_SET_SWARM_JOIN_POLICY: Accept()})
        with self.assertRaises(BadArgument):
            await api.set_swarm_join_policy(OTHER)
        with self.assertRaises(BadArgument):
            await api.set_swarm_invite_policy(operation="policy.decide")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_year_unit_never_reaches_the_node(self):
        api = await self.serving({OP_SET_SWARM_JOIN_POLICY: Accept()})
        with self.assertRaises(ParseError):
            await api.set_swarm_join_policy(OTHER, "policy.decide", timeout="1y")
        self.assertEqual(self.mock.queries, [])

    @bounded()
    async def test_a_refused_delegate_surfaces_as_a_remote_error(self):
        api = await self.serving(
            {
                OP_SET_SWARM_INVITE_POLICY: Accept(
                    objects=[frame_error("the node cannot be its own delegate")]
                )
            }
        )
        with self.assertRaises(RemoteError):
            await api.set_swarm_invite_policy(FURRY_BOLT, "policy.decide")

    @bounded()
    async def test_an_unauthorized_caller_is_answered_not_permitted(self):
        api = await self.serving(
            {OP_SET_SWARM_JOIN_POLICY: Accept(objects=[frame_error("not permitted")])}
        )
        with self.assertRaises(RemoteError) as caught:
            await api.set_swarm_join_policy()
        self.assertEqual(caught.exception.message, "not permitted")


class UserPlumbingTest(UserCase):
    """What every op shares: the keyword set, routing, and closing the stream."""

    @bounded()
    async def test_query_keywords_reach_the_client(self):
        api = await self.serving({OP_ASSETS: Accept(eos=True)})
        await api.assets(caller=FURRY_BOLT, target=OTHER, filters=["localnode"])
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
        api = await self.serving({OP_ASSETS: Accept(eos=True)})
        await api.assets()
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

    Seven of the twenty-one ops are safe to run: `assets`, `list_siblings`,
    `list_expelled`, `swarm_status`, `sync_assets`, `info` and
    `new_node_contract`, the last of which constructs and returns without
    signing or storing. The other fourteen change who a node belongs to, what
    it holds or who decides, or derive from secret words, and are exercised
    against the mock alone.

    Whether the node under test is claimed is not this SDK's to decide, so the
    tier asks: `Info.state` from `user.info`, which answers in every state, is
    the probe. On a node that is not claimed every swarm read is refused, and
    the assertions there are the refusals rather than the answers: the
    apphost gate denies a query to the node that the state's list does not
    name (`mod/apphost/src/gate.go:30` at astrald `6974d9e7`), which arrives as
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
        (`mod/apphost/src/config.go:93-109` at astrald `6974d9e7`)."""
        if await self.unclaimed(client):
            self.skipTest("the node is not claimed, and the default gate denies this op")

    @bounded(30.0)
    async def test_the_empty_shapes_all_end_at_an_eos(self):
        async with await self.client() as client:
            api = client.user
            if await self.unclaimed(client):
                for read, message in (
                    (api.assets, "not permitted"),
                    (api.list_siblings, "not permitted"),
                    (api.list_expelled, ERR_NO_ACTIVE_CONTRACT),
                ):
                    with self.subTest(op=read.__name__):
                        await self.assert_refused(read, message)
            else:
                self.assertIsInstance(await api.assets(), list)
                self.assertIsInstance(await api.list_siblings(), list)
                self.assertIsInstance(await api.list_expelled(), list)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_sync_assets_returns_a_height_and_never_waits_for_an_eos(self):
        """The gate of design step 13. The op sends no `eos` at all, so a
        client that waits for one hangs; this returns. An unclaimed node
        refuses it before the stream opens, and that refusal is asserted
        instead."""
        async with await self.client() as client:
            if await self.unclaimed(client):
                await self.assert_refused(client.user.sync_assets, "not permitted")
            else:
                answer = await client.user.sync_assets()
                self.assertIsInstance(answer, AssetSync)
                self.assertIsInstance(answer.next_height, int)
                self.assertGreaterEqual(answer.next_height, 0)
                # An empty answer echoes `start`, so re-polling is safe and empty.
                again = await client.user.sync_assets(start=answer.next_height)
                self.assertEqual(again.next_height, answer.next_height)
                self.assertEqual(again.updates, [])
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
            self.assertTrue(is_node_contract(info.contract.contract))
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
    async def test_new_node_contract_builds_a_management_contract(self):
        """Construction only: the answer is unsigned, unstored and authorizes
        nothing. astrald passes `managementNode=true` unconditionally, so the
        three permits are the shape every answer has.

        `user` is named -- the node's own identity stands in -- because the
        op's default is the node's user, and an unclaimed node has none."""
        async with await self.client() as client:
            await self.require_claimed(client)
            contract = await client.user.new_node_contract(user=client.host_id)
            self.assertIsInstance(contract, Contract)
            self.assertTrue(is_node_contract(contract))
            self.assertEqual(
                [p.action for p in contract.permits],
                [
                    SwarmMembershipAction.ASTRAL_TYPE,
                    AdminSwarmAction.ASTRAL_TYPE,
                    SeeSwarmAction.ASTRAL_TYPE,
                ],
            )
            self.assertEqual(contract.issuer, client.host_id)
            self.assertFalse(contract.expired)
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_an_unclaimed_node_has_no_user_to_default_to(self):
        """`user id missing` is the op's answer when the module's user identity
        is zero, which is what an unclaimed node holds. A claimed node answers
        the contract instead."""
        async with await self.client() as client:
            if not await self.unclaimed(client):
                self.assertIsInstance(await client.user.new_node_contract(), Contract)
                return
            try:
                await client.user.new_node_contract()
            except astral.errors.Denied:
                pass
            except RemoteError as exc:
                self.assertIn("user id missing", str(exc))
            else:
                self.fail("new_node_contract answered on a node with no user")
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_a_duration_shortens_the_contract_the_node_builds(self):
        async with await self.client() as client:
            await self.require_claimed(client)
            api = client.user
            default = await api.new_node_contract(user=client.host_id)
            short = await api.new_node_contract(user=client.host_id, duration="48h")
            self.assertLess(int(short.expires_at), int(default.expires_at))
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_a_year_unit_is_refused_here_and_by_the_node(self):
        """`Duration.parse` carries Go's unit table, so `1y` never travels.
        The node's own answer for it is
        `time: unknown unit "y" in duration "1y"`, verified on astrald
        `26bb51d5`. `user` is named so the op reaches the duration: it checks
        the user first."""
        async with await self.client() as client:
            await self.require_claimed(client)
            with self.assertRaises(ParseError):
                await client.user.new_node_contract(duration="1y")
            user = client.host_id.text()
            with self.assertRaises(RemoteError) as caught:
                await client.call_one(f"{OP_NEW_NODE_CONTRACT}?duration=1y&user={user}")
            self.assertIn("unknown unit", str(caught.exception))
        await self.assert_no_open_sockets()

    @bounded(30.0)
    async def test_an_unknown_name_answers_with_an_error_message(self):
        async with await self.client() as client:
            await self.require_claimed(client)
            with self.assertRaises(RemoteError) as caught:
                await client.user.new_node_contract(user="astral-py-no-such-user")
            self.assertIn("unknown identity", str(caught.exception))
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
        ("mod/user/src/op_sync_assets.go", 52): "return ch.Send(&height)",
        ("mod/user/src/op_sync_assets.go", 38): "height = args.Start",
        ("mod/user/src/op_sync_assets.go", 49): "height++",
        ("mod/user/src/op_list_siblings.go", 27): "IncludeZone(args.Zone)",
        ("mod/user/module.go", 23): "MinimalContractLength = time.Hour",
        ("mod/user/module.go", 27): "DefaultContractValidity = 365 * 24 * time.Hour",
        ("mod/user/module.go", 16): "why the Coldcard path",
        ("mod/user/module.go", 18): 'UserKeyPath = "m/1791\'/0\'/0\'/0/0"',
        ("mod/user/src/siblings.go", 27): "user.Notification{Event",
        ("mod/user/src/op_adopt.go", 34): "mod.Dir.ResolveIdentity(args.Identity)",
        ("mod/user/src/op_adopt.go", 40): "}",
        ("mod/user/src/op_adopt.go", 46): "return ch.Send(auth.ErrNotPermitted)",
        ("mod/user/src/op_sync_assets.go", 43): "ch.Send(&user.OpUpdate{",
        ("mod/user/src/authorizers.go", 24): "ac := mod.ActiveContract()",
        ("mod/user/src/authorizers.go", 27): "}",
        ("mod/user/src/authorizers.go", 57): "return ac != nil && a.Actor().IsEqual(ac.Issuer)",
        ("mod/user/src/op_new_node_contract.go", 44): "SeeSwarmAction",
        ("mod/user/src/op_new_node_contract.go", 46): "}",
        ("mod/user/src/op_new_node_contract.go", 48): "if userID.IsZero() {",
        ("mod/user/src/op_new_node_contract.go", 53): "}",
        ("mod/user/src/op_accept_contract.go", 57): "why the policy after validation",
        ("mod/user/src/op_accept_contract.go", 63): "ContractAcceptRequest{Caller: q.Caller(), Contract: signed}",
        ("mod/user/src/op_accept_contract.go", 64): "switch {",
        ("mod/user/src/op_accept_contract.go", 70): "}",
        ("mod/user/src/op_set_swarm_policy.go", 39): "OpSetContractAcceptPolicy",
        ("mod/user/src/op_set_swarm_policy.go", 43): "}",
        ("mod/user/src/op_set_swarm_policy.go", 61): "if !mod.maySetPolicies(ctx, q.Caller())",
        ("mod/user/src/op_set_swarm_policy.go", 63): "}",
        ("mod/user/src/op_set_swarm_policy.go", 65): 'args.Identity == "" && args.Operation == ""',
        ("mod/user/src/op_set_swarm_policy.go", 71): "}",
        ("mod/user/src/swarm_policy.go", 33): "func (mod *Module) GetSwarmJoinPolicy()",
        ("mod/user/src/swarm_policy.go", 49): "return usermod.RejectAllJoins",
        ("mod/user/src/swarm_policy.go", 55): "func (mod *Module) GetSwarmInvitePolicy()",
        ("mod/user/src/swarm_policy.go", 71): "return usermod.RejectAllInvites",
        ("mod/user/src/swarm_policy.go", 97): "func (mod *Module) GetContractAcceptPolicy()",
        ("mod/user/src/swarm_policy.go", 102): "setting := mod.file.Policies.ContractAccept",
        ("mod/user/src/swarm_policy.go", 115): "return usermod.RejectAllContracts",
        ("mod/user/src/config.go", 33): "var defaultFileConfig = FileConfig{",
        ("mod/user/src/config.go", 36): "SwarmInvite:    policyconf.Setting{Mode: policyconf.RejectAll}",
        ("mod/user/src/config.go", 37): "ContractAccept: policyconf.Setting{Mode: policyconf.RejectAll}",
        ("mod/user/src/config.go", 39): "}",
        ("mod/user/src/op_accept_membership.go", 99): "subjectSig, err := mod.Auth.SignSubject(ctx, signed)",
        ("mod/user/src/op_accept_membership.go", 104): "why claim before the signature is sent",
        ("mod/user/src/op_accept_membership.go", 108): "err = mod.claim(ctx, signed)",
        ("mod/user/src/op_accept_membership.go", 111): "return ch.Send(user.ErrAlreadyClaimed)",
        ("mod/user/src/op_accept_membership.go", 116): "err = mod.Auth.IndexContract(ctx, signed)",
        ("mod/user/src/op_accept_membership.go", 121): "return ch.Send(subjectSig)",
        ("mod/user/src/op_info.go", 29): "info := &user.Info{",
        ("mod/user/src/op_info.go", 34): "ac := mod.ActiveContract()",
        ("mod/user/src/op_info.go", 37): "}",
        ("mod/user/src/op_info.go", 39): "SeeSwarmAction",
        ("mod/user/src/op_info.go", 41): "}",
        ("mod/user/src/op_info.go", 47): "return ch.Send(info)",
        ("mod/user/src/op_join.go", 26): "why the origin and caller gates of user.bootstrap",
        ("mod/user/src/op_join.go", 27): "see mayClaim",
        ("mod/user/src/op_derive_identity.go", 20): "OpDeriveIdentity answers",
        ("mod/user/src/op_derive_identity.go", 22): "and changes no state",
        ("mod/user/src/op_derive_identity.go", 48): "user.DeriveIdentityResult{",
        ("mod/user/src/op_derive_identity.go", 51): "}",
        ("mod/user/src/op_join.go", 20): "OpJoin makes this unclaimed node request membership",
        ("mod/user/src/op_join.go", 23): "The reply is the signed contract.",
        ("mod/user/src/op_join.go", 31): "q.Accept(",
        ("mod/user/src/op_join.go", 57): "}",
        ("mod/user/src/op_sync_with.go", 43): "mod.syncAssets(ctx.IncludeZone",
        ("mod/user/src/sync.go", 31): "tree.Get[*astral.Uint64](ctx, heightNode)",
        ("mod/dir/src/module.go", 56): 'if s == "" || s == "anyone"',
        ("mod/dir/src/module.go", 105): "return identity.Fingerprint()",
        ("mod/user/src/contracts.go", 206): "usermod.DefaultContractValidity",
        ("mod/user/src/op_bootstrap.go", 47): "q.Accept(",
        ("mod/user/src/op_bootstrap.go", 60): "if !mod.mayClaim(q.Caller())",
        ("mod/user/src/op_bootstrap.go", 62): "}",
        ("mod/user/src/op_bootstrap.go", 69): "why the node as claim caller",
        ("mod/user/src/op_bootstrap.go", 71): "mod.bootstrap(ctx, mod.node.Identity(), words",
        ("mod/user/src/op_bootstrap.go", 79): "mod.Apphost.CreateAccessToken(userID",
        ("mod/user/src/op_bootstrap.go", 85): "if args.Generate {",
        ("mod/user/src/op_bootstrap.go", 87): "}",
        ("mod/user/src/op_bootstrap.go", 96): "bip137sig.MaxEntropyBits",
        ("mod/user/src/op_bootstrap.go", 104): "channel.Expect(&phrase), channel.FailOnEOF()",
        ("mod/user/src/op_bootstrap.go", 124): "mod.signClaim(ctx, caller, &key)",
        ("mod/user/src/op_bootstrap.go", 139): "mod.claim(ctx, signed)",
        ("mod/user/src/op_bootstrap.go", 172): "NewNodeContract(userID, mod.node.Identity(), true",
        ("mod/user/src/op_bootstrap.go", 177): "mod.Auth.IsNodeClaim(ctx, caller, contract)",
        ("mod/user/src/op_bootstrap.go", 196): "mayClaim reports whether caller may claim",
        ("mod/user/src/op_bootstrap.go", 204): "}",
        ("mod/apphost/src/config.go", 86): "Tokenless: []string{",
        ("mod/apphost/src/config.go", 91): "},",
        ("mod/apphost/src/config.go", 93): "Fresh: []string{",
        ("mod/apphost/src/config.go", 97): "},",
        ("mod/apphost/src/config.go", 101): '"user.derive_identity"',
        ("mod/apphost/src/config.go", 102): '"user.bootstrap"',
        ("mod/apphost/src/config.go", 103): '"user.join"',
        ("mod/apphost/src/config.go", 110): "Claimed: []string{gateAny}",
        ("mod/user/src/op_introduce.go", 38): "func (mod *Module) OpIntroduce(",
        ("mod/user/src/op_introduce.go", 42): "q.Origin() == astral.OriginNetwork",
        ("mod/user/src/op_introduce.go", 59): "nodeID.IsEqual(mod.node.Identity()) || nodeID.IsEqual(ac.Issuer)",
        ("mod/user/src/op_introduce.go", 61): "}",
        ("mod/user/src/op_introduce.go", 70): "}",
        ("mod/user/src/op_introduce.go", 80): "func (mod *Module) introduce(",
        ("mod/user/src/op_introduce.go", 102): "}",
        ("mod/user/src/op_contract.go", 24): "func (mod *Module) OpContract(",
        ("mod/user/src/op_contract.go", 28): "if !mod.Nodes.IsLinked(q.Caller()) {",
        ("mod/user/src/op_contract.go", 37): "return ch.Send(ac)",
        ("mod/sys/src/state.go", 39): "why ownership history closes fresh",
        ("mod/sys/src/state.go", 40): "reopen the appointment of a manager",
        ("mod/sys/src/state.go", 42): "func (mod *Module) NodeState(",
        ("mod/sys/src/state.go", 52): "if mod.User.WasOwned() {",
        ("mod/sys/src/state.go", 54): "}",
        ("mod/sys/src/state.go", 60): "}",
        ("mod/user/src/op_bootstrap.go", 202): "manager := mod.Sys.Manager()",
        ("mod/user/src/op_set_swarm_policy.go", 106): "func (mod *Module) maySetPolicies(",
        ("mod/user/src/op_set_swarm_policy.go", 108): "}",
        ("mod/apphost/src/gate.go", 24): "if tokenless && (!toNode || !gateLists(mod.config.Gate.Tokenless, op))",
        ("mod/apphost/src/gate.go", 26): "}",
        ("mod/apphost/src/gate.go", 30): "gateLists(mod.config.Gate.States.forState(mod.Sys.NodeState(ctx)), op)",
        ("core/router.go", 45): "if q.Caller == nil {",
        ("core/router.go", 83): '"%v routed in %v", logged',
        ("core/query_log.go", 12): '"passphrase": true',
    }

    ASTRAL_GO_LINES = {
        ("api/user/contract.go", 12): "SwarmMembershipAction{}.ObjectType()",
        ("api/user/expulsion.go", 39): "expels %s from the swarm",
        ("api/user/bootstrap_result.go", 15): "Identity *astral.Identity",
        ("api/user/bootstrap_result.go", 17): "Token    astral.String8",
        ("api/user/derive_identity_result.go", 14): "Identity *astral.Identity",
        ("api/user/derive_identity_result.go", 15): "Mnemonic astral.String16",
        ("api/user/contract_accept_policy.go", 13): "Caller   *astral.Identity",
        ("api/user/contract_accept_policy.go", 14): "Contract *auth.SignedContract",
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

    def assert_lands(self, repo: str, anchors: dict) -> None:
        for (path, number), expected in anchors.items():
            with self.subTest(file=path, line=number):
                try:
                    line = reference.cited_line(repo, path, number)
                except reference.Unavailable as exc:  # pragma: no cover
                    self.skipTest(str(exc))
                self.assertIn(expected, line)

    def test_every_astrald_anchor_lands_on_its_claim(self):
        self.assert_lands(reference.ASTRALD, self.ASTRALD_LINES)

    def test_every_astral_go_anchor_lands_on_its_claim(self):
        self.assert_lands(reference.ASTRAL_GO, self.ASTRAL_GO_LINES)

    def test_the_module_cites_no_line_this_test_does_not_check(self):
        """A citation the suite does not read is a citation nobody re-reads."""
        source = pathlib.Path(user_module.__file__).read_text(encoding="utf-8")
        cited = set(re.findall(r"(mod/\w+/src/\w+\.go|api/user/\w+\.go):(\d+)", source))
        checked = {
            (path, str(number))
            for path, number in list(self.ASTRALD_LINES) + list(self.ASTRAL_GO_LINES)
        }
        self.assertEqual(cited - checked, set())

    def test_astrald_carries_the_op_and_astral_go_carries_its_client(self):
        """`user.accept_contract` is astrald #357, and astral-go carries the
        client whose frame order this method's docstring cites."""
        try:
            names = reference.listdir(reference.ASTRALD, "mod/user/src")
            clients = reference.listdir(reference.ASTRAL_GO, "api/user/client")
        except reference.Unavailable as exc:  # pragma: no cover
            self.skipTest(str(exc))
        self.assertIn("op_accept_contract.go", names)
        self.assertIn("accept_contract.go", clients)

    def test_every_op_astrald_carries_has_an_op_constant_here(self):
        """A census rather than a list: an op astrald grows and this module
        does not is a hole a reader cannot see from inside the module.

        Counted by `Op` method, not by file: the router names an op after its
        method (`mod/user/src/loader.go`, `AddStructPrefix(mod, "Op")`), and
        `op_set_swarm_policy.go` declares two.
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
        self.assertEqual(ops, declared)


class ShapeDeclarationTest(unittest.TestCase):
    """No generic reader is used on the op that has no terminator.

    Design section 3.10 names `user.sync_assets` as the shape `collect()`,
    `call()` and `async for` all hang on. The module must therefore not route
    it through `Client.call`, and the guard is the source rather than a
    docstring, because the failure mode is a hang and not a wrong answer.
    """

    def test_sync_assets_does_not_go_through_a_terminator_reader(self):
        import ast

        source = pathlib.Path(user_module.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, ast.AsyncFunctionDef):
                continue
            if node.name != "sync_assets":
                continue
            body = ast.unparse(node)
            for banned in ("call(", "collect(", "call_with(", "async for"):
                self.assertNotIn(
                    banned,
                    body,
                    f"sync_assets reaches for {banned!r}, which waits for a "
                    "terminator this op never sends",
                )
            self.assertIn("first(", body)
            return
        self.fail("sync_assets was not found")

    def test_the_module_declares_a_shape_for_every_op_in_its_table(self):
        """The docstring table is the module's declaration of op shape, which
        design section 4.7 makes a per-op contract. Twenty-three rows,
        twenty-three ops."""
        table = [
            line
            for line in (user_module.__doc__ or "").splitlines()
            if line.startswith("| `user.")
        ]
        self.assertEqual(len(table), 23)
        named = {line.split("`")[1] for line in table}
        declared = {
            value
            for name, value in vars(user_module).items()
            if name.startswith("OP_") and isinstance(value, str)
        }
        self.assertEqual(named, declared)
