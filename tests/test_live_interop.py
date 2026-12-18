"""Live interop check: SwarmState, a contract request and the contract listing.

Opt-in and re-runnable. It **mutates** the node it runs against (it registers an
app, files a contract request and has the User answer it), so it has an opt-in
of its own and is not part of Tier C, whose discipline is read-only
(`CLAUDE.md`, "Live-node discipline"):

    ASTRAL_LIVE_ENDPOINT=tcp:127.0.0.1:<port> \\
    ASTRAL_LIVE_NODE_TOKEN=<token the node maps to itself> \\
    ASTRAL_LIVE_USER_TOKEN=<token the node maps to the User> \\
        PYTHONPATH=src python3 -m unittest discover -s tests -p test_live_interop.py -v

The node is one that holds the User's key and the swarm manager role, claimed,
as the astrald end-to-end harness's `adopt-node` world makes it
(`./tests/run --keep adopt-node` in astrald, whose `world.json` names
`nodes.node1.endpoint`, `nodes.node1.token` and
`facts["bootstrap-user-software-key"].user_token`). With any of the three
unset the tests skip, so the suite stays green with no node.

What each test does, and where this SDK has no binding and a raw query stands in:

- `test_a_swarm_state_read`: `user.swarm_status` (bound) lists the members;
  `user.follow_swarm_state` and `user.swarm_requests` (**not bound**, raw
  queries) list the SwarmState entries and the requests. Their types
  (`mod.user.swarm_state_ref`, `mod.user.request_status`, the request kinds)
  are not declared in this SDK, so the test learns them from the node with
  `objects.learn`, and each entry is read with `objects.load` (bound).
  `mod.auth.signed_contract` entries decode as this SDK's `SignedContract`.
- `test_b_contract_request_and_listing`: `apphost.register` (bound) makes an
  app; `apphost.request_contract` (**not bound**, a raw query that sends this
  SDK's `Clause` objects) asks for `mod.objects.read_object_action`;
  `user.answer_request` (**not bound**, raw) approves it `as=user` with the
  User's token; the contract the app receives is read back as a
  `SignedContract`. The listing then finds the request (`swarm_requests`,
  status `fulfilled`) and the contract entry (`follow_swarm_state`,
  `objects.load`) from the same exchange, and the entry's ID is the ID this SDK
  computes for the contract it received.

Verified against astrald 0254e00c + astral-go 95921c24 (astrald PR #836),
2026-12-18.
"""

from __future__ import annotations

import asyncio
import os
import sys
import unittest
from collections.abc import Awaitable, Callable
from typing import Any

import astral
from astral import querystring
from astral.api.auth import Clause, SignedContract
from astral.objectid import object_id
from astral.types import Identity, ObjectID

from mock_apphost import bounded

ENDPOINT_VAR = "ASTRAL_LIVE_ENDPOINT"
NODE_TOKEN_VAR = "ASTRAL_LIVE_NODE_TOKEN"
USER_TOKEN_VAR = "ASTRAL_LIVE_USER_TOKEN"

READ_OBJECT_ACTION = "mod.objects.read_object_action"
SWARM_ROLES = {"mod.user.swarm_member_role", "mod.user.swarm_manager_role"}
LEARNED = (
    "mod.user.swarm_state_ref",
    "mod.user.request_status",
    "mod.user.signed_contract_request",
    "mod.user.signed_join_request",
    "mod.user.signed_expel_request",
)
"""What the node's SwarmState reads answer that this SDK does not declare."""

WINDOW = 60.0
POLL = 0.5


def say(line: str) -> None:
    """The check's report: stderr, so `-v` output and the report interleave."""
    print(f"LIVE-CHECK: {line}", file=sys.stderr, flush=True)


def settings() -> tuple[str, str, str] | None:
    values = tuple(os.environ.get(v) for v in (ENDPOINT_VAR, NODE_TOKEN_VAR, USER_TOKEN_VAR))
    if not all(values):
        return None
    return values  # type: ignore[return-value]


class LiveInteropCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        found = settings()
        if found is None:
            self.skipTest(
                f"{ENDPOINT_VAR}, {NODE_TOKEN_VAR} and {USER_TOKEN_VAR} are not all "
                "set: the live interop check is opt-in"
            )
        self.endpoint, self.node_token, self.user_token = found
        self.clients: list[astral.Client] = []

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.aclose()

    async def connect(self, token: str) -> astral.Client:
        client = await astral.connect(
            self.endpoint, token=token, max_concurrency=4, query_timeout=WINDOW
        )
        self.clients.append(client)
        return client

    async def learn(self, client: astral.Client) -> None:
        for name in LEARNED:
            await client.objects.learn(name)

    async def learning(self, client: astral.Client, ask: Callable[[], Awaitable[Any]]) -> Any:
        """`ask()`, and when it fails on a type this SDK does not declare, learn
        that type from the node (`objects.learn`) and ask again.

        SwarmState holds kinds beyond the ones `LEARNED` names (proposals,
        signatures, register requests), and a node adds them over time, so the
        set is discovered rather than listed.
        """
        for _ in range(32):
            try:
                return await ask()
            except astral.errors.BlueprintNotFound as exc:
                say(f"  learning {exc}")
                await client.objects.learn(str(exc))
        self.fail("too many unknown types")

    async def entries(self, client: astral.Client) -> list[tuple[ObjectID, str, Any]]:
        """`(entry ID, kind, the entry decoded)` for every SwarmState entry.

        Raw query: `user.follow_swarm_state` has no binding here. It answers one
        `mod.user.swarm_state_ref` per entry and an `eos` (`follow` unset).
        """
        refs = await client.call("user.follow_swarm_state")
        out = []
        for ref in refs:
            entry_id, kind = ref.values["ID"], ref.values["Kind"]
            loaded = await self.learning(client, lambda: client.objects.load(entry_id))
            out.append((entry_id, kind, loaded))
        return out

    async def requests(self, client: astral.Client) -> list[tuple[ObjectID, str, Any]]:
        """`(entry ID, status, the signed request)` for every stored request.

        Raw query: `user.swarm_requests` has no binding here. It answers three
        objects per request, in order: the entry ID, the status, the request.
        """
        flat = await self.learning(
            client, lambda: client.call("user.swarm_requests?all=true")
        )
        self.assertEqual(len(flat) % 3, 0, f"not a multiple of three objects: {len(flat)}")
        return [
            (flat[i], flat[i + 1].value, flat[i + 2]) for i in range(0, len(flat), 3)
        ]


class InteropReadTest(LiveInteropCase):
    @bounded(120.0)
    async def test_a_swarm_state_read(self):
        node = await self.connect(self.node_token)
        await self.learn(node)

        members = await node.user.swarm_status()
        say(f"swarm_status: {len(members)} members")
        for member in members:
            say(f"  member {member.alias} {member.identity.text()[:12]} linked={member.linked}")
        self.assertTrue(members)
        self.assertIn(node.host_id, [m.identity for m in members])

        entries = await self.entries(node)
        kinds: dict[str, int] = {}
        for _, kind, _ in entries:
            kinds[kind] = kinds.get(kind, 0) + 1
        say(f"follow_swarm_state: {len(entries)} entries, kinds {kinds}")
        self.assertTrue(entries)

        # A membership contract: this SDK's own SignedContract, clauses and all.
        contracts = [e for _, k, e in entries if k == "mod.auth.signed_contract"]
        self.assertTrue(contracts, "no mod.auth.signed_contract in SwarmState")
        for signed in contracts:
            self.assertIsInstance(signed, SignedContract)
        members_by_id = {m.identity for m in members}
        membership = [
            s
            for s in contracts
            if s.contract.subject in members_by_id
            and {c.type for c in s.contract.clauses} & SWARM_ROLES
        ]
        self.assertTrue(membership, "no membership contract names a swarm member")
        for signed in membership:
            clauses = [(c.type, c.delegation) for c in signed.contract.clauses]
            say(
                f"  membership {signed.contract.issuer.text()[:12]} -> "
                f"{signed.contract.subject.text()[:12]} clauses {clauses} "
                f"request_id {signed.contract.request_id}"
            )
            self.assertIsNotNone(signed.issuer_sig)

        # A join request: a learned record, the joiner and its carrier decoded.
        joins = [e for _, k, e in entries if k == "mod.user.signed_join_request"]
        self.assertTrue(joins, "no mod.user.signed_join_request in SwarmState")
        request = joins[0].values["JoinRequest"].values
        self.assertIsInstance(request["Joiner"], Identity)
        self.assertIsInstance(request["Carrier"], Identity)
        say(
            f"  join request joiner {request['Joiner'].text()[:12]} "
            f"carrier {request['Carrier'].text()[:12]} powers {request['Powers']!r}"
        )

        listed = await self.requests(node)
        say(f"swarm_requests all=true: {[(s, r.ASTRAL_TYPE) for _, s, r in listed]}")
        self.assertTrue(listed)
        await self.assert_ids(node, entries, listed)

    async def assert_ids(self, node, entries, listed) -> None:  # type: ignore[no-untyped-def]
        """A request's entry ID is one of the entries `follow_swarm_state` lists."""
        known = {entry_id for entry_id, _, _ in entries}
        for entry_id, _, _ in listed:
            self.assertIn(entry_id, known)


class InteropRequestTest(LiveInteropCase):
    @bounded(180.0)
    async def test_b_contract_request_and_listing(self):
        node = await self.connect(self.node_token)
        user = await self.connect(self.user_token)
        await self.learn(node)
        await self.learn(user)

        # b1. A fresh app on node1.
        token = await node.apphost.register(name="astral-py-live-interop", vfs=False)
        app_id = token.identity
        say(f"registered app {app_id.text()[:12]}")

        # b2. The app asks for one grantable clause, the User answers as=user.
        asker = await self.connect(token.token)
        ask = asyncio.ensure_future(
            asker.call_with(
                "apphost.request_contract",
                Clause(type=READ_OBJECT_ACTION),
                eos=True,
                timeout=WINDOW + 10,
            )
        )
        try:
            answer = await self.answer(user, app_id, ask)
            replies = await asyncio.wait_for(ask, WINDOW + 10)
        finally:
            ask.cancel()
            await asyncio.gather(ask, return_exceptions=True)
        say(f"user.answer_request as=user -> {answer.ASTRAL_TYPE}")

        # b3. The contract the app was handed: request ID, then the contract.
        self.assertIsInstance(replies[0], ObjectID, replies)
        request_id = replies[0]
        signed = replies[-1]
        self.assertIsInstance(signed, SignedContract, replies)
        contract = signed.contract
        say(f"request {request_id}")
        say(
            f"contract {contract.issuer.text()[:12]} -> {contract.subject.text()[:12]} "
            f"clauses {[(c.type, c.delegation) for c in contract.clauses]} "
            f"request_id {contract.request_id}"
        )
        self.assertEqual(contract.subject, app_id)
        self.assertEqual(contract.issuer, node.host_id)
        self.assertEqual(contract.request_id, request_id)
        self.assertEqual([c.type for c in contract.clauses], [READ_OBJECT_ACTION])
        self.assertIsNotNone(signed.issuer_sig)
        self.assertIsNotNone(signed.subject_sig)

        # c. Listing: the request, fulfilled, and the contract entry.
        listed = await self.requests(node)
        mine = [
            (i, s, r) for i, s, r in listed if i == request_id
        ]
        self.assertEqual(len(mine), 1, [(str(i), s) for i, s, _ in listed])
        _, status, stored = mine[0]
        say(f"listing: request {request_id} status {status!r} type {stored.ASTRAL_TYPE}")
        self.assertEqual(status, "fulfilled")
        self.assertEqual(stored.ASTRAL_TYPE, "mod.user.signed_contract_request")
        filed = stored.values["ContractRequest"].values
        self.assertEqual(filed["Identity"], app_id)
        self.assertEqual(filed["FiledBy"], node.host_id)

        # The app's contract is in SwarmState, under the ID this SDK computes.
        expected = object_id(signed)
        entries = await self.entries(node)
        found = [(i, k, e) for i, k, e in entries if i == expected]
        say(f"listing: contract entry {expected} present={bool(found)}")
        self.assertEqual(len(found), 1, f"{expected} is not a SwarmState entry")
        self.assertEqual(found[0][1], "mod.auth.signed_contract")
        self.assertEqual(found[0][2], signed)

    async def answer(self, user: astral.Client, app_id: Identity, ask: asyncio.Future) -> Any:
        """The User approves the open request for `app_id`; its answer.

        Raw query: `user.answer_request` has no binding here. The request
        appears once the app's `apphost.request_contract` has filed it, so this
        polls `user.swarm_requests` and gives up when the ask ends first. The
        node's status for a request an answer may still reach is `open`, where
        astral-docs `69e02c5f` (`user.swarm_requests.md`) says `pending` or
        `offered`; the node wins.
        """
        deadline = asyncio.get_running_loop().time() + WINDOW
        refusal: Exception | None = None
        while asyncio.get_running_loop().time() < deadline:
            if ask.done() and ask.exception() is not None:
                raise ask.exception()
            for entry_id, status, request in await self.requests(user):
                if request.ASTRAL_TYPE != "mod.user.signed_contract_request":
                    continue
                if status != "open":
                    continue
                if request.values["ContractRequest"].values["Identity"] != app_id:
                    continue
                qs = querystring.build(
                    "user.answer_request",
                    {"answer": "approve", "as": "user", "id": str(entry_id)},
                )
                try:
                    return await user.call_one(qs)
                except astral.errors.RemoteError as exc:
                    refusal = exc
            await asyncio.sleep(POLL)
        self.fail(f"no contract request for {app_id} was approved: {refusal!r}")


if __name__ == "__main__":
    unittest.main()
