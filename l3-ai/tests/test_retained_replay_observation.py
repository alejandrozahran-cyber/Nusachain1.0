"""Disposable fixture keys only, no network or release/validator keys."""
from dataclasses import replace
import hashlib
import json
import unittest
from unittest.mock import patch

from nacl.signing import SigningKey
from nacl.bindings import crypto_core_ed25519_add

from test_retained_replay_anchor import material, proof_for, ROLLUP, PIN, HEIGHT, TIP
from retained_replay_anchor import CapturedAnchor, ReplayProtocolError
from retained_replay_observation import (
    PinnedObserver, SignedObservation, observation_statement, valid_observer_key, verify_signed_observations,
)

CHALLENGE = "f" * 64
# The public order-eight subgroup encodings from the same curve fixture used
# by the native detached Ed25519 tests. No signing keys are embedded here.
LOW_ORDER = tuple(bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
))



class SignedObservationTests(unittest.TestCase):
    def setUp(self):
        c, row = material()
        root, proof = proof_for(row)
        self.context = dict(challenge_id=CHALLENGE, rollup_id=ROLLUP, batch_id="1",
                            rules_fingerprint=PIN, trusted_height=HEIGHT,
                            trusted_tip_hash=TIP, trusted_root=root)
        self.keys = (SigningKey(bytes([5]) * 32), SigningKey(bytes([8]) * 32))
        self.captures = (CapturedAnchor("fixture-a", c, json.dumps(proof).encode()),
                         CapturedAnchor("fixture-b", c, json.dumps(proof, indent=2).encode()))
        self.roster = tuple(PinnedObserver(a.source_label, bytes(k.verify_key))
                            for a, k in zip(self.captures, self.keys))
        self.signed = tuple(self.sign(a, k) for a, k in zip(self.captures, self.keys))

    def sign(self, capture, key, **kw):
        context = dict(self.context, **kw)
        return SignedObservation(capture, key.sign(observation_statement(
            capture=capture, **context)).signature)

    def verify(self, roster=None, observations=None, **kw):
        return verify_signed_observations(
            roster=self.roster if roster is None else roster,
            observations=self.signed if observations is None else observations,
            **dict(self.context, **kw))

    def test_two_distinct_pinned_signatures_and_proofs(self):
        out = self.verify()
        self.assertTrue(out.pinned_observer_signatures_verified)
        self.assertEqual(out.observer_count, 2)
        self.assertEqual(out.request_id, self.captures[0].collected.request_id)
        self.assertFalse(out.independent_operator_ownership_verified)
        self.assertFalse(out.l1_finality_verified)
        self.assertFalse(out.durable_availability_verified)
        self.assertFalse(out.usable_for_challenge)
        self.assertEqual(self.verify(observations=self.signed[::-1]), out)

    def test_binding_context_cannot_be_replayed(self):
        for kw in ({"challenge_id": "e"*64}, {"rules_fingerprint": "c"*64},
                   {"trusted_root": "0x"+"3"*64}, {"rollup_id": "other"},
                   {"batch_id": "2"}, {"trusted_height": HEIGHT+1},
                   {"trusted_tip_hash": "0x"+"3"*64}, {"challenge_id":"0"*64},
                   {"challenge_id":b"not text"}, {"trusted_height":True}):
            with self.subTest(kw=kw), self.assertRaises(ReplayProtocolError):
                self.verify(**kw)

    def test_every_observer_is_pinned_and_unique(self):
        a,b = self.roster
        x,y = self.signed
        for roster, observations in (
                ((a,), (x,)), ((a,a), (x,y)), ((a,replace(b, public_key=a.public_key)), (x,y)),
                ((a,b), (x,x)), ((a,replace(b, public_key=bytes(SigningKey(bytes([9])*32).verify_key))), (x,y)),
                ((a,b), (x,replace(y, capture=replace(y.capture, source_label="foreign")))),
                ((a,b), (x,replace(y, signature=x.signature))),
                ((a,b), (x,replace(y, signature=b"\0"*64))),
                ((a,b), (x,replace(y, signature=b"short"))),
                (list(self.roster), self.signed),
                (self.roster, list(self.signed))):
            with self.subTest(count=len(roster)), self.assertRaises(ReplayProtocolError):
                self.verify(roster=roster, observations=observations)

    def test_signed_statement_binds_exact_capture_bytes(self):
        x,y = self.signed
        c=y.capture.collected
        for changed in (replace(y.capture, raw_proof=x.capture.raw_proof),
                        replace(y.capture, collected=replace(c, request=b"{}")),
                        replace(y.capture, collected=replace(c, claimed_root="d"*64)),
                        replace(y.capture, collected=replace(c, tx_count=2)),
                        replace(y.capture, collected=replace(c, usable_for_challenge=True))):
            with self.subTest(changed=changed.source_label), self.assertRaises(ReplayProtocolError):
                self.verify(observations=(x, replace(y, capture=changed)))

    def test_valid_signatures_do_not_override_inclusion(self):
        x,y = self.signed
        wrong = replace(y.capture, raw_proof=b"{}")
        signed_wrong = self.sign(wrong, self.keys[1])
        with self.assertRaises(ReplayProtocolError):
            self.verify(observations=(x,signed_wrong))

    def test_all_low_order_pins_and_signature_points_refused(self):
        a, b = self.roster
        x, y = self.signed
        self.assertTrue(valid_observer_key(a.public_key))
        for point in LOW_ORDER:
            with self.subTest(point=point.hex()):
                self.assertFalse(valid_observer_key(point))
                with self.assertRaises(ReplayProtocolError):
                    self.verify(roster=(a, replace(b, public_key=point)),
                                observations=(x, replace(y, signature=b"\x01" + b"\0"*63)))
                with self.assertRaises(ReplayProtocolError):
                    self.verify(observations=(x, replace(y, signature=point + y.signature[32:])))
        self.assertTrue(self.verify().pinned_observer_signatures_verified)

    def test_valid_pins_and_noncanonical_or_mixed_order_encodings(self):
        # Public-only derived points: no real keys or signatures. The existing
        # group-add API creates A+T with each nonidentity torsion point T.
        for i in range(64):
            seed = hashlib.sha256(b"disposable observer" + bytes([i])).digest()
            public = bytes(SigningKey(seed).verify_key)
            self.assertTrue(valid_observer_key(public))
            for torsion in LOW_ORDER[1:]:
                mixed = crypto_core_ed25519_add(public, torsion)
                self.assertNotEqual(mixed, public)
                self.assertFalse(valid_observer_key(mixed))
        # Encoded y >= field prime is noncanonical, for either sign bit.
        for y in range(2**255 - 19, 2**255):
            for sign in (0, 1):
                encoded = (y | (sign << 255)).to_bytes(32, "little")
                self.assertFalse(valid_observer_key(encoded))

    def test_total_bytes_bounded_even_with_valid_fixture_signatures(self):
        with patch("retained_replay_observation.MAX_OBSERVATION_INPUT", 1):
            with self.assertRaisesRegex(ReplayProtocolError, "total observation input budget"):
                self.verify()


if __name__ == "__main__":
    unittest.main()
