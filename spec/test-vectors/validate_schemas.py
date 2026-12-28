#!/usr/bin/env python3
"""Validate the v0.1 JSON Schemas (Draft 2020-12) and check sample instances. Run: uv run --with jsonschema python test-vectors/validate_schemas.py"""
import base64, copy, json, sys
from jsonschema import Draft202012Validator

def load(p): return json.load(open(p))
def d(s): return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))

ms = load("mandate.schema.json"); rs = load("revocation.schema.json")
Draft202012Validator.check_schema(ms); Draft202012Validator.check_schema(rs)
print("PASS meta-schema: mandate.schema.json and revocation.schema.json are valid Draft 2020-12")

v = load("test-vectors/mandate-v0.1-vectors.json")
h, p, a = v["mandate"]["smt"].split(".")
inst = {"protected": d(h), "payload": d(p), "human_attestation": d(a)}
mv = Draft202012Validator(ms); rv = Draft202012Validator(rs)

fails = 0
def expect(valid, validator, obj, label):
    global fails
    errs = list(validator.iter_errors(obj))
    ok = (len(errs) == 0) == valid
    fails += 0 if ok else 1
    print(("PASS" if ok else "FAIL"), label, "" if ok else [e.message for e in errs][:3])

expect(True, mv, inst, "vector SMT decoded view is valid")
bad = copy.deepcopy(inst); bad["payload"]["constraints"]["maxAmount"] = 50.0
expect(False, mv, bad, "numeric maxAmount rejected")
bad = copy.deepcopy(inst); bad["payload"]["constraints"]["maxAmount"] = "50,00"
expect(False, mv, bad, "comma decimal rejected")
bad = copy.deepcopy(inst); del bad["payload"]["constraints"]["currency"]
expect(False, mv, bad, "amount without currency rejected")
bad = copy.deepcopy(inst); bad["payload"]["constraints"]["maxAmout"] = "10"
expect(False, mv, bad, "unknown constraint rejected")
bad = copy.deepcopy(inst); bad["payload"]["parent_jti"] = "m_parent"
expect(False, mv, bad, "parent_jti rejected in v0.1")
bad = copy.deepcopy(inst); bad["protected"]["alg"] = "none"
expect(False, mv, bad, "alg none rejected")
bad = copy.deepcopy(inst); bad["protected"]["mode"] = "issuer"
expect(False, mv, bad, "issuer mode with webauthn-es256 alg rejected")
bad = copy.deepcopy(inst); bad["payload"]["agent_pub_key"]["d"] = "AAAA"
expect(False, mv, bad, "agent private key material rejected")
bad = copy.deepcopy(inst); bad["payload"]["scopes"] = ["*"]
expect(False, mv, bad, "wildcard scope rejected")
bad = copy.deepcopy(inst); bad["payload"]["jti"] = "short"
expect(False, mv, bad, "low-entropy short jti rejected")
bad = copy.deepcopy(inst); bad["payload"]["revocation_endpoint"] = "http://vault.example/v1/revocation"
expect(False, mv, bad, "non-HTTPS revocation endpoint rejected")
bad = copy.deepcopy(inst); del bad["human_attestation"]["credential_binding"]
expect(False, mv, bad, "attestation without credential binding rejected")

sh, sp, _ = v["revocation_status"]["compact"].split(".")
expect(True, rv, d(sp), "vector status response valid")
rh, rp, _ = v["execution_receipt"]["compact"].split(".")
expect(True, rv, d(rp), "vector execution receipt valid")
ev = {"version": "0.1", "iss": "https://vault.example", "jti": "m_3nQ8vX2pL0aZ7dK1", "event": "revoked", "revoked_at": 1798473800, "reason": "user_kill_switch", "iat": 1798473800, "event_id": "evt_01HZX3K9Q2M4"}
expect(True, rv, ev, "webhook revocation event valid")
ev2 = dict(ev, event="agent_key_revoked")
expect(False, rv, ev2, "agent_key_revoked without agent_kid rejected")
st = d(sp); st_bad = dict(st, status="revoked")
expect(False, rv, st_bad, "revoked status without revoked_at rejected")
expect(True, rv, {"version": "0.1", "scope": "agent_key", "agent_kid": v["keys"]["agent_kid"], "reason": "agent_key_compromise"}, "revoke-all-for-agent request valid")
expect(False, rv, {"version": "0.1", "scope": "single"}, "single revocation without jti rejected")
expect(True, rv, {"jtis": ["m_3nQ8vX2pL0aZ7dK1"]}, "batch status request valid")
rc = d(rp); rc_bad = dict(rc, decision="ALLOWED")
expect(False, rv, rc_bad, "receipt with unknown decision rejected")
print("ALL PASS" if fails == 0 else f"{fails} FAILED")
sys.exit(1 if fails else 0)
