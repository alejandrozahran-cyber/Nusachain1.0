"""Corpus tests for the structured contract auditor (l3-ai/src/auditor.py).

Vulnerable samples must be flagged with the expected rule id; safe samples
must not be flagged (false-positive guards). Uses unittest like the rest of
l3-ai/tests (no pytest in requirements.txt).
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import auditor  # noqa: E402

HEADER = "pragma solidity 0.8.24;\n"


def audit(code: str) -> auditor.AuditResult:
    return auditor.AIContractAuditor().audit_contract(code, "nusa1test")


def rule_ids(result: auditor.AuditResult):
    return [f.rule_id for f in result.findings]


def severities(result: auditor.AuditResult, rule_id: str):
    return [f.severity for f in result.findings if f.rule_id == rule_id]


class VulnerableCorpusTests(unittest.TestCase):
    def test_reentrancy_state_write_after_call(self):
        code = HEADER + """contract Vault {
    mapping(address => uint256) public balances;
    function claim(uint256 amount) public {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""
        result = audit(code)
        self.assertIn("NUSA001", rule_ids(result))
        self.assertEqual(severities(result, "NUSA001"), ["high"])
        finding = next(f for f in result.findings if f.rule_id == "NUSA001")
        self.assertEqual(finding.line, 7)  # the state-write line
        self.assertIn("balances[msg.sender] = 0", finding.evidence)
        self.assertEqual(finding.function, "claim")
        self.assertNotIn("NUSA002", rule_ids(result))  # return was checked
        self.assertFalse(result.is_safe)

    def test_unchecked_call_send_and_erc20_returns(self):
        code = HEADER + """contract Payer {
    IERC20 public token;
    function pay(address payable to, uint256 amount) public {
        to.call{value: amount}("");
        to.send(amount);
        token.transfer(to, amount);
        token.approve(to, amount);
    }
    function pay2(address payable to, uint256 amount) public {
        (bool ok, ) = to.call{value: amount}("");
        amount = amount + 1;
    }
}
"""
        result = audit(code)
        # bare call, bare send, bare ERC20 transfer, bare approve,
        # assigned-but-never-checked call.
        self.assertGreaterEqual(rule_ids(result).count("NUSA002"), 5)

    def test_missing_access_control_sensitive_functions(self):
        samples = [
            "function mint(address to, uint256 amount) public { _mint(to, amount); }",
            "function pause() public { paused = true; }",
            "function setFee(uint256 newFee) public { fee = newFee; }",
            "function upgradeTo(address impl) public { implementation = impl; }",
            "function sweep(address to) public { payable(to).transfer(address(this).balance); }",
            "function grantRole(bytes32 role, address who) public { roles[who] = true; }",
            # innocuous name, dangerous body: sends contract value to a param
            "function execute(address payable to) public { to.call{value: 1 ether}(\"\"); }",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                code = HEADER + f"""contract C {{
    bool public paused;
    uint256 public fee;
    address public implementation;
    mapping(address => bool) public roles;
    {sample}
}}
"""
                self.assertIn("NUSA003", rule_ids(audit(code)))

    def test_tx_origin_auth(self):
        code = HEADER + """contract C {
    address public owner;
    function setFee(uint256 newFee) public {
        require(tx.origin == owner);
        fee = newFee;
    }
    uint256 public fee;
}
"""
        result = audit(code)
        self.assertEqual(severities(result, "NUSA004"), ["high"])

    def test_delegatecall_severity_by_target(self):
        param = HEADER + """contract C {
    function run(address target, bytes calldata data) public {
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }
}
"""
        self.assertEqual(severities(audit(param), "NUSA005"), ["critical"])

        state = HEADER + """contract C {
    address public implementation;
    function run(bytes calldata data) public onlyOwner {
        (bool ok, ) = implementation.delegatecall(data);
        require(ok);
    }
}
"""
        self.assertEqual(severities(audit(state), "NUSA005"), ["high"])

        immutable = HEADER + """contract C {
    address public immutable implementation;
    constructor(address impl) { implementation = impl; }
    function run(bytes calldata data) public {
        (bool ok, ) = implementation.delegatecall(data);
        require(ok);
    }
}
"""
        self.assertEqual(severities(audit(immutable), "NUSA005"), ["medium"])

    def test_selfdestruct_severity_by_access(self):
        open_code = HEADER + """contract C {
    function kill() public { selfdestruct(payable(msg.sender)); }
}
"""
        self.assertEqual(severities(audit(open_code), "NUSA006"), ["critical"])
        self.assertFalse(audit(open_code).is_safe)

        gated = HEADER + """contract C {
    function kill() public onlyOwner { selfdestruct(payable(msg.sender)); }
}
"""
        result = audit(gated)
        self.assertEqual(severities(result, "NUSA006"), ["medium"])
        self.assertNotIn("NUSA003", rule_ids(result))

    def test_timestamp_and_weak_randomness(self):
        code = HEADER + """contract Lottery {
    function pick() public view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 100;
    }
    function atExactTime() public view returns (bool) {
        return block.timestamp == 1700000000;
    }
    function fromBlockhash() public view returns (bytes32) {
        return keccak256(abi.encodePacked(blockhash(block.number - 1)));
    }
}
"""
        result = audit(code)
        self.assertIn("NUSA009", rule_ids(result))  # timestamp entropy + blockhash
        self.assertIn("NUSA007", rule_ids(result))  # timestamp equality

    def test_unchecked_arithmetic_block_and_old_compiler(self):
        unchecked = HEADER + """contract C {
    mapping(address => uint256) public balances;
    function debit(uint256 amount) public {
        unchecked { balances[msg.sender] -= amount; }
    }
}
"""
        self.assertIn("NUSA008", rule_ids(audit(unchecked)))

        old = """pragma solidity 0.6.12;
contract C {
    uint256 public totalSupply;
    function mint(uint256 amount) public onlyOwner {
        totalSupply += amount;
    }
}
"""
        result = audit(old)
        self.assertIn("NUSA008", rule_ids(result))
        self.assertIn("NUSA011", rule_ids(result))  # outdated pragma

    def test_privileged_uncapped_mint_and_owner_drain(self):
        # The three shapes the old 3-regex auditor caught must still flag.
        code = HEADER + """contract C {
    address public owner;
    function mint(uint256 amount) public onlyOwner { _mint(owner, amount); }
    function withdrawAll() public onlyOwner {
        payable(owner).transfer(address(this).balance);
    }
}
"""
        result = audit(code)
        self.assertGreaterEqual(rule_ids(result).count("NUSA010"), 2)
        self.assertIn("high", severities(result, "NUSA010"))  # full-balance drain
        self.assertFalse(result.is_safe)
        self.assertNotIn("NUSA003", rule_ids(result))  # gated, but centralized

    def test_unprotected_initializer(self):
        code = HEADER + """contract C {
    address public owner;
    function initialize(address initialOwner) public {
        owner = initialOwner;
    }
}
"""
        result = audit(code)
        self.assertEqual(severities(result, "NUSA013"), ["critical"])
        self.assertFalse(result.is_safe)

    def test_assembly_privileged_opcodes(self):
        code = HEADER + """contract C {
    function run(address target) public {
        assembly {
            let ok := delegatecall(gas(), target, 0, 0, 0, 0)
            sstore(0, ok)
        }
    }
}
"""
        result = audit(code)
        self.assertIn("high", severities(result, "NUSA014"))
        self.assertIn("medium", severities(result, "NUSA014"))

    def test_zero_address_and_div_before_mul_and_floating_pragma(self):
        code = """pragma solidity ^0.8.20;
contract C {
    address public owner;
    function setOwner(address newOwner) public onlyOwner { owner = newOwner; }
    function share(uint256 a, uint256 b, uint256 c) public pure returns (uint256) {
        return a / b * c;
    }
}
"""
        result = audit(code)
        self.assertIn("NUSA015", rule_ids(result))
        self.assertIn("NUSA016", rule_ids(result))
        self.assertEqual(severities(result, "NUSA011"), ["low"])

    def test_wat_unbounded_memory_and_exported_mutable_global(self):
        code = """(module
  (memory (export "memory") 1)
  (global (export "counter") (mut i32) (i32.const 0))
  (func (export "inc")))
"""
        result = audit(code)
        self.assertEqual(result.language, "wat")
        self.assertIn("NUSA101", rule_ids(result))
        self.assertIn("NUSA102", rule_ids(result))


class SafeCorpusTests(unittest.TestCase):
    """False-positive guards: none of these may produce findings."""

    def assertClean(self, code: str):
        result = audit(code)
        self.assertEqual(result.findings, [], f"unexpected findings: {result.vulnerabilities}")
        self.assertTrue(result.is_safe)
        self.assertEqual(result.risk_score, 0.0)

    def test_cei_withdraw_checked_call(self):
        self.assertClean(HEADER + """contract Vault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
""")

    def test_nonreentrant_guard_write_after_call(self):
        self.assertClean(HEADER + """contract Vault {
    mapping(address => uint256) public balances;
    function claim(uint256 amount) public nonReentrant {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
""")

    def test_checked_send_and_erc20_transfer(self):
        self.assertClean(HEADER + """contract C {
    IERC20 public token;
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) public {
        balances[msg.sender] -= amount;
        require(payable(msg.sender).send(amount));
    }
    function claimReward(uint256 amount) public {
        bool ok = token.transfer(msg.sender, amount);
        require(ok);
    }
}
""")

    def test_onlyowner_capped_mint(self):
        self.assertClean(HEADER + """contract Token {
    uint256 public constant MAX_SUPPLY = 1000000;
    function mint(address to, uint256 amount) public onlyOwner {
        require(totalSupply() + amount <= MAX_SUPPLY);
        _mint(to, amount);
    }
}
""")

    def test_public_paid_mint_to_sender(self):
        self.assertClean(HEADER + """contract Sale {
    uint256 public price;
    uint256 public minted;
    uint256 public constant MAX = 10000;
    function mint(uint256 qty) external payable {
        require(msg.value == price * qty);
        require(minted + qty <= MAX);
        minted += qty;
        _mint(msg.sender, qty);
    }
}
""")

    def test_burn_own_tokens(self):
        self.assertClean(HEADER + """contract Token {
    function burn(uint256 amount) public { _burn(msg.sender, amount); }
}
""")

    def test_msg_sender_auth_and_zero_address_check(self):
        self.assertClean(HEADER + """contract C {
    address public owner;
    uint256 public fee;
    function setFee(uint256 newFee) public {
        require(msg.sender == owner);
        fee = newFee;
    }
    function transferOwnership(address newOwner) public onlyOwner {
        require(newOwner != address(0));
        owner = newOwner;
    }
}
""")

    def test_timestamp_deadline_is_legitimate(self):
        self.assertClean(HEADER + """contract Lock {
    uint256 public unlockTime;
    function canUnlock() public view returns (bool) {
        return block.timestamp >= unlockTime;
    }
}
""")

    def test_patterns_in_comments_and_strings_ignored(self):
        self.assertClean(HEADER + """contract C {
    // selfdestruct delegatecall tx.origin onlyOwner transfer _mint owner
    string public note = "selfdestruct(tx.origin) delegatecall";
    /* block.timestamp == 1, unchecked { balances[x] -= 1; } */
    function getNote() public view returns (string memory) { return note; }
}
""")

    def test_safemath_pre_08_no_arithmetic_finding(self):
        result = audit("""pragma solidity 0.7.6;
contract C {
    uint256 public total;
    function add(uint256 amount) public onlyOwner {
        total = total.add(amount);
    }
}
""")
        self.assertNotIn("NUSA008", rule_ids(result))

    def test_unchecked_loop_increment(self):
        self.assertClean(HEADER + """contract C {
    function sum(uint256 n) public pure returns (uint256) {
        uint256 s = 0;
        for (uint256 i = 0; i < n;) {
            s += i;
            unchecked { ++i; }
        }
        return s;
    }
}
""")

    def test_initializer_modifier_guarded(self):
        self.assertClean(HEADER + """contract C {
    address public owner;
    function initialize(address initialOwner) public initializer {
        require(initialOwner != address(0));
        owner = initialOwner;
    }
}
""")

    def test_per_user_setting(self):
        self.assertClean(HEADER + """contract C {
    mapping(address => string) public names;
    function setName(string calldata name) public {
        names[msg.sender] = name;
    }
}
""")

    def test_owner_withdraws_accrued_fees_after_debit(self):
        self.assertClean(HEADER + """contract C {
    address public owner;
    uint256 public accruedFees;
    function withdrawFees() public onlyOwner {
        uint256 amount = accruedFees;
        accruedFees = 0;
        payable(owner).transfer(amount);
    }
}
""")

    def test_wat_bounded_memory_private_global(self):
        result = audit("""(module
  (memory (export "memory") 1 10)
  (global $counter (mut i32) (i32.const 0))
  (func (export "inc")))
""")
        self.assertEqual(result.findings, [])
        self.assertTrue(result.is_safe)


class ApiCompatibilityTests(unittest.TestCase):
    def test_audit_api_keeps_old_keys_and_adds_findings(self):
        payload = auditor.audit_api(
            HEADER + "contract C { function kill() public { selfdestruct(payable(msg.sender)); } }",
            "nusa1abc",
        )
        for key in ("contract", "risk_score", "is_safe", "vulnerabilities"):
            self.assertIn(key, payload)
        self.assertEqual(payload["contract"], "nusa1abc")
        self.assertFalse(payload["is_safe"])
        self.assertTrue(payload["vulnerabilities"])
        finding = payload["findings"][0]
        for key in ("rule_id", "title", "severity", "line", "evidence", "function", "recommendation"):
            self.assertIn(key, finding)

    def test_audit_result_positional_construction_unchanged(self):
        result = auditor.AuditResult("addr", 0.0, [], True, ["ok"], 50.0)
        self.assertEqual(result.findings, [])
        self.assertFalse(result.analyzed)

    def test_unanalyzable_input_fails_closed(self):
        for code in ("", "hello world", "0x608060405234801561001057600080fd5b50"):
            with self.subTest(code=code):
                result = audit(code)
                self.assertFalse(result.analyzed)
                self.assertFalse(result.is_safe)  # never claim safe unanalyzed
                self.assertIn("NUSA000", rule_ids(result))
                self.assertLess(result.confidence, 50.0)

    def test_confidence_not_hardcoded_95(self):
        full = audit(HEADER + "contract C { function f() public pure returns (uint256) { return 1; } }")
        snippet = audit("function f() public pure returns (uint256) { return 1; }")
        self.assertLess(full.confidence, 95.0)
        self.assertLess(snippet.confidence, full.confidence)

    def test_risk_score_capped_and_severity_weighted(self):
        code = HEADER + """contract C {
    function a(address t, bytes calldata d) public {
        t.delegatecall(d);
        selfdestruct(payable(msg.sender));
        require(tx.origin == msg.sender);
    }
}
"""
        result = audit(code)
        self.assertLessEqual(result.risk_score, 100.0)
        self.assertGreaterEqual(result.risk_score, 40.0)
        self.assertFalse(result.is_safe)



class WatCorpusTests(unittest.TestCase):
    """WAT structural parser + rules NUSA101-113 (batch 18).

    Host-import ground truth: src/vm/wasm.rs allows only nusa.input_* /
    storage_* (contract route) and nusa.balance/.../transfer/flash_loan
    (flash-loan route) with exact signatures.
    """

    def assertWatClean(self, code):
        result = audit(code)
        self.assertEqual(result.language, "wat")
        self.assertTrue(result.analyzed)
        self.assertEqual(result.findings, [],
                         f"unexpected findings: {result.vulnerabilities}")
        self.assertTrue(result.is_safe)

    # -- safe / false-positive guards -------------------------------------
    def test_safe_nusa_contract_module(self):
        self.assertWatClean("""(module
  (memory (export "memory") 1 4)
  (import "nusa" "storage_set" (func $set (param i32 i32 i32 i32) (result i32)))
  (import "nusa" "input_len" (func $len (result i32)))
  (func (export "nusa_execute") (result i32)
    (if (i32.eqz (call $len)) (then (return (i32.const -1))))
    (call $set (i32.const 0) (i32.const 1) (i32.const 2) (i32.const 1))))""")

    def test_patterns_in_wat_comments_and_data_strings_ignored(self):
        self.assertWatClean("""(module
  ;; (memory 1) (global (export "x") (mut i32)) mint selfdestruct
  (; block (; nested (memory 1) ;) still comment ;)
  (memory (export "memory") 1 2)
  (data (i32.const 0) "(memory 1) mint selfdestruct delegatecall")
  (func (export "run")))""")

    def test_solidity_mentioning_module_is_not_wat(self):
        result = audit(HEADER + """// (module (memory 1))
contract C { function f() public pure returns (uint256) { return 1; } }""")
        self.assertEqual(result.language, "solidity")
        self.assertEqual(result.findings, [])

    def test_plain_and_folded_bounded_loop_clean(self):
        self.assertWatClean("""(module (func (export "run") (local $i i32)
  block $done
    loop $l
      local.get $i i32.const 10 i32.ge_s br_if $done
      local.get $i i32.const 1 i32.add local.set $i
      br $l
    end
  end))""")
        self.assertWatClean("""(module (func (export "run") (local $i i32)
  (block $done (loop $l
    (br_if $done (i32.ge_s (local.get $i) (i32.const 10)))
    (local.set $i (i32.add (local.get $i) (i32.const 1)))
    (br $l)))))""")

    def test_numeric_and_simd_constructs_recognized(self):
        self.assertWatClean("""(module (memory (export "memory") 1 2)
  (func (export "run") (result v128)
    (v128.add (v128.const i32x4 1 2 3 4) (v128.load (i32.const 0))))
  (func (export "calc") (result i64)
    (i64.mul (i64.extend_i32_s (i32.const 3)) (i64.const 4))))""")

    def test_readonly_sensitive_name_and_settings_not_flagged(self):
        self.assertWatClean("""(module (global $g (i32.const 0))
  (func (export "minted") (result i32) (global.get $g)))""")
        self.assertWatClean("""(module (global $g (mut i32) (i32.const 0))
  (func (export "settings") (global.set $g (i32.const 1))))""")

    def test_auth_checked_sensitive_export_not_flagged_104(self):
        result = audit("""(module
  (import "env" "check_owner" (func $auth (result i32)))
  (global $g (mut i32) (i32.const 0))
  (func (export "mint")
    (if (i32.eqz (call $auth)) (then (unreachable)))
    (global.set $g (i32.const 1))))""")
        self.assertNotIn("NUSA104", rule_ids(result))
        self.assertIn("NUSA103", rule_ids(result))  # env.* still unknown host

    # -- memory / globals / tables -----------------------------------------
    def test_imported_unbounded_memory_and_mutable_global(self):
        result = audit("""(module
  (import "env" "mem" (memory 1))
  (import "env" "counter" (global $c (mut i32)))
  (export "counter" (global $c))
  (func (export "run")))""")
        self.assertIn("NUSA101", rule_ids(result))
        self.assertEqual(severities(result, "NUSA102"), ["medium"])
        self.assertGreaterEqual(rule_ids(result).count("NUSA103"), 2)
        self.assertFalse(result.is_safe)

    def test_memory_variants(self):
        # inline-data memory has no maximum; huge maximum is flagged low;
        # memory64 with a bound is clean.
        self.assertIn("NUSA101", rule_ids(audit(
            '(module (memory (export "memory") (data "hello"))'
            ' (func (export "run")))')))
        self.assertIn("NUSA101", rule_ids(audit(
            '(module (memory (export "memory") 1 65536)'
            ' (func (export "run")))')))
        self.assertWatClean(
            '(module (memory i64 1 10) (func (export "run")))')

    def test_exported_global_by_numeric_index(self):
        result = audit("""(module (global (mut i32) (i32.const 0))
  (export "g" (global 0)) (func (export "run")))""")
        self.assertEqual(severities(result, "NUSA102"), ["medium"])

    # -- imports -------------------------------------------------------------
    def test_unknown_and_sensitive_imports(self):
        benign = audit("""(module
  (import "env" "log" (func $log (param i32)))
  (func (export "run") (call $log (i32.const 0))))""")
        self.assertEqual(severities(benign, "NUSA103"), ["medium"])
        for name in ("selfdestruct", "mint", "kill"):
            with self.subTest(name=name):
                result = audit(f"""(module
  (import "env" "{name}" (func $k (param i32)))
  (func (export "run") (call $k (i32.const 0))))""")
                self.assertEqual(severities(result, "NUSA103"), ["high"])
                self.assertFalse(result.is_safe)
        # inline-import abbreviation, escaped sensitive name
        result = audit(r"""(module
  (func $k (import "env" "ki\6c\6c") (param i32))
  (func (export "run") (call $k (i32.const 0))))""")
        self.assertEqual(severities(result, "NUSA103"), ["high"])

    def test_nusa_import_signature_mismatch_and_missing_memory(self):
        mismatch = audit("""(module (memory (export "memory") 1 2)
  (import "nusa" "storage_set" (func $s (param i32) (result i32)))
  (func (export "run")))""")
        self.assertIn("NUSA103", rule_ids(mismatch))
        no_mem = audit("""(module (memory 1 2)
  (import "nusa" "input_read" (func $r (param i32) (result i32)))
  (func (export "run") (result i32) (call $r (i32.const 0))))""")
        self.assertIn("NUSA112", rule_ids(no_mem))
        self.assertNotIn("NUSA103", rule_ids(no_mem))

    # -- sensitive exports ---------------------------------------------------
    def test_sensitive_export_mutation_obfuscations(self):
        samples = [
            # escaped export name decodes to "mint"
            r'(func (export "mi\6et") (global.set $g (i32.const 1)))',
            # camelCase
            '(func (export "setFee") (global.set $g (i32.const 1)))',
            # innocuous export name, sensitive $id
            '(func $mint (export "f") (global.set $g (i32.const 1)))',
            # mutation nested in block/if
            '(func (export "pause") (block (if (i32.const 1) '
            '(then (global.set $g (i32.const 1))))))',
            # mutation via internal helper (transitive)
            '(func $helper (global.set $g (i32.const 1)))'
            '(func (export "upgrade") (call $helper))',
            # mutation via host storage write
            '(func (export "withdraw_all") (drop (call $set '
            '(i32.const 0) (i32.const 1) (i32.const 2) (i32.const 1))))',
        ]
        for sample in samples:
            with self.subTest(sample=sample[:50]):
                code = f"""(module (memory (export "memory") 1 2)
  (import "nusa" "storage_set" (func $set (param i32 i32 i32 i32) (result i32)))
  (global $g (mut i32) (i32.const 0))
  {sample})"""
                result = audit(code)
                self.assertIn("NUSA104", rule_ids(result))
                self.assertFalse(result.is_safe)

    def test_auth_result_dropped_still_flags_104(self):
        result = audit("""(module
  (import "env" "check_owner" (func $auth (result i32)))
  (global $g (mut i32) (i32.const 0))
  (func (export "mint") (drop (call $auth))
    (global.set $g (i32.const 1))))""")
        self.assertIn("NUSA104", rule_ids(result))

    def test_elem_reachable_sensitive_func_via_exported_table(self):
        result = audit("""(module (type (func))
  (table (export "t") 1 funcref)
  (elem (i32.const 0) $mint)
  (global $g (mut i32) (i32.const 0))
  (func $mint (global.set $g (i32.const 1)))
  (func (export "run") (call_indirect (type 0) (i32.const 0))))""")
        self.assertIn("NUSA104", rule_ids(result))
        self.assertEqual(severities(result, "NUSA107"), ["medium"])
        self.assertEqual(severities(result, "NUSA108"), ["medium"])
        self.assertFalse(result.is_safe)

    # -- CEI / unchecked returns / indirect ----------------------------------
    def test_cei_write_after_value_transfer(self):
        result = audit("""(module (memory (export "memory") 1 2)
  (import "nusa" "transfer" (func $t (param i32 i32 i64) (result i32)))
  (global $bal (mut i64) (i64.const 0))
  (func (export "on_flash_loan") (result i32)
    (drop (call $t (i32.const 0) (i32.const 1) (i64.const 5)))
    (global.set $bal (i64.const 0))
    (i32.const 0)))""")
        self.assertEqual(severities(result, "NUSA105"), ["high"])
        self.assertEqual(severities(result, "NUSA106"), ["medium"])
        self.assertFalse(result.is_safe)

    def test_cei_not_flagged_for_host_storage_or_write_first(self):
        result = audit("""(module (memory (export "memory") 1 2)
  (import "nusa" "storage_set" (func $s (param i32 i32 i32 i32) (result i32)))
  (global $g (mut i32) (i32.const 0))
  (func (export "nusa_execute") (result i32)
    (global.set $g (i32.const 1))
    (call $s (i32.const 0) (i32.const 1) (i32.const 2) (i32.const 1))))""")
        self.assertNotIn("NUSA105", rule_ids(result))
        self.assertNotIn("NUSA106", rule_ids(result))

    def test_unchecked_returns_and_memory_grow(self):
        result = audit("""(module (memory (export "memory") 1 4)
  (type $t (func (result i32))) (table 1 funcref)
  (func (export "run")
    (drop (memory.grow (i32.const 1)))
    (drop (call_indirect (type $t) (i32.const 0)))))""")
        self.assertGreaterEqual(rule_ids(result).count("NUSA106"), 2)
        self.assertEqual(severities(result, "NUSA107"), ["low"])

    def test_call_ref_flagged_medium(self):
        result = audit("""(module (type $t (func))
  (func (export "run") (param $f (ref null $t))
    (call_ref $t (local.get $f))))""")
        self.assertEqual(severities(result, "NUSA107"), ["medium"])

    # -- start / loops / segments ---------------------------------------------
    def test_start_section_side_effects(self):
        mutating = audit("""(module (global $g (mut i32) (i32.const 0))
  (func $init (global.set $g (i32.const 1))) (start $init))""")
        self.assertEqual(severities(mutating, "NUSA109"), ["medium"])
        benign = audit('(module (func $init) (start $init))')
        self.assertEqual(severities(benign, "NUSA109"), ["low"])

    def test_unbounded_loops(self):
        for code in (
            '(module (func (export "run") (loop $l (br $l))))',
            '(module (func (export "run") loop $l br $l end))',
            # constant-false exit is not an exit
            '(module (func (export "run") (block $d (loop $l '
            '(br_if $d (i32.const 0)) (br $l)))))',
            # constant-true repeat
            '(module (func (export "run") (loop $l '
            '(br_if $l (i32.const 1)))))',
            # numeric label depth
            '(module (func (export "run") (loop (br 0))))',
        ):
            with self.subTest(code=code[:60]):
                self.assertIn("NUSA110", rule_ids(audit(code)))

    def test_active_segment_out_of_bounds(self):
        data = audit('(module (memory (export "memory") 1 2) '
                     '(data (i32.const 65535) "abcd") (func (export "run")))')
        self.assertIn("NUSA111", rule_ids(data))
        elem = audit('(module (table 1 funcref) (elem (i32.const 1) $f) '
                     '(func $f) (func (export "run")))')
        self.assertIn("NUSA111", rule_ids(elem))
        passive = audit("""(module (memory (export "memory") 1 2)
  (data $d "abc")
  (func (export "run")
    (memory.init $d (i32.const 0) (i32.const 0) (i32.const 3))))""")
        self.assertNotIn("NUSA111", rule_ids(passive))

    # -- coverage / confidence --------------------------------------------------
    def test_unknown_opcode_and_partial_constructs_lower_confidence(self):
        clean = audit('(module (func (export "run") (nop)))')
        unknown = audit('(module (func (export "run") '
                        '(frobnicate_op (i32.const 1))))')
        self.assertIn("NUSA113", rule_ids(unknown))
        self.assertLess(unknown.confidence, clean.confidence)
        self.assertLessEqual(clean.confidence, 70.0)  # heuristics, not proof
        gc = audit('(module (rec (type $s (struct (field i32)))) '
                   '(func (export "run")))')
        self.assertIn("NUSA113", rule_ids(gc))
        self.assertTrue(gc.analyzed)
        self.assertLess(gc.confidence, clean.confidence)

    def test_empty_module_low_confidence(self):
        result = audit("(module)")
        self.assertTrue(result.analyzed)
        self.assertLess(result.confidence, 50.0)

    # -- fail closed -------------------------------------------------------------
    def test_malformed_wat_fails_closed(self):
        samples = [
            '(module (func (export "run")',                    # unbalanced
            '(module (func (export "run"))))',                 # extra close
            '(module (frobnicate 1) (func (export "run")))',  # unknown field
            '(module (func (export "run") (call $nope)))',    # undefined ref
            '(module (func (export "run")) (func (export "run")))',  # dup export
            '(module (func $f) (func $f))',                    # dup id
            r'(module binary "\00asm\01\00\00\00")',           # binary module
            '(module (memory) (func (export "run")))',        # no limits
            '(module (start $missing))',                       # undefined start
            ';; only a comment\n(module (func (export "run") (loop (br 0))',
            '(module (data (i32.const 0) "unterminated))',
            '(module (; unterminated comment',
        ]
        for code in samples:
            with self.subTest(code=code[:50]):
                result = audit(code)
                self.assertFalse(result.analyzed)
                self.assertFalse(result.is_safe)
                self.assertIn("NUSA000", rule_ids(result))
                self.assertLess(result.confidence, 50.0)

    def test_malformed_but_dangerous_still_flags_rules(self):
        result = audit("""(module (memory 1)
  (global $g (mut i32) (i32.const 0))
  (func (export "mint") (global.set $g (i32.const 1)))
  (frobnicate))""")
        self.assertFalse(result.analyzed)
        self.assertFalse(result.is_safe)
        self.assertIn("NUSA000", rule_ids(result))
        self.assertIn("NUSA104", rule_ids(result))
        self.assertIn("NUSA101", rule_ids(result))

    def test_deep_nesting_fails_closed_not_crashes(self):
        code = ('(module (func (export "run") ' + '(block ' * 300
                + '(nop)' + ')' * 300 + '))')
        result = audit(code)
        self.assertFalse(result.analyzed)
        self.assertFalse(result.is_safe)



class CoverageRefusalTests(unittest.TestCase):
    def test_malformed_solidity_is_not_reported_safe(self):
        samples = (
            HEADER + "contract C { function f() public { }",
            HEADER + "} contract C { function f() public {} } {",
            HEADER + "contract C { function f() public { if (true] {} } }",
            HEADER + "contract C { function f() public {} } /* unterminated",
            HEADER + "contract C { function f() public {} } \"unterminated",
            HEADER + "contract C { function f() public { string memory s = \"unterminated\n; } }",
        )
        for sample in samples:
            with self.subTest(sample=sample):
                result = audit(sample)
                self.assertFalse(result.analyzed)
                self.assertFalse(result.is_safe)
                self.assertIn("NUSA000", rule_ids(result))
                self.assertLess(result.confidence, 50.0)

    def test_declarations_only_contract_has_no_safety_result(self):
        for code in (HEADER+"interface C { function f() external; }",
                     HEADER+"contract C { uint256 x; }"):
            result=audit(code)
            self.assertFalse(result.analyzed)
            self.assertFalse(result.is_safe)
            self.assertIn("NUSA000",rule_ids(result))

    def test_malformed_dangerous_source_retains_findings(self):
        result=audit(HEADER+"contract C { function kill() public { selfdestruct(payable(msg.sender)); }")
        self.assertFalse(result.analyzed)
        self.assertFalse(result.is_safe)
        self.assertIn("NUSA006",rule_ids(result))

    def test_partial_wat_and_no_executable_body_do_not_claim_safe(self):
        for code in ('(module (func (export "run") (frobnicate_op (i32.const 1))))',
                     '(module (rec (type $s (struct (field i32)))) (func (export "run")))',
                     "(module)"):
            with self.subTest(code=code):
                result=audit(code)
                self.assertFalse(result.is_safe)

    def test_masked_assembly_is_partial_coverage(self):
        result=audit(HEADER+"contract C { function f() public { assembly { let x := 1 } } }")
        self.assertFalse(result.is_safe)
        self.assertTrue(result.coverage_limited)

    def test_public_api_never_claims_security_attestation(self):
        payload=auditor.audit_api(HEADER+"contract C { function f() public pure returns (uint256) { return 1; } }","nusa1fixture")
        self.assertEqual(payload["assessment_scope"],"source_heuristics_only")
        self.assertFalse(payload["usable_as_security_attestation"])
        self.assertFalse(payload["coverage_limited"])
        broken=auditor.audit_api(HEADER+"contract C {","nusa1fixture")
        self.assertTrue(broken["coverage_limited"])
        self.assertFalse(broken["is_safe"])



    def test_literal_and_comment_delimiters_do_not_reduce_coverage(self):
        code=HEADER + r"""contract C {
    function f() public pure returns (string memory) {
        // } ] ) do not close the function
        /* ( [ { comment */
        return "quoted \" bracket [ ] and brace } //";
    }
}"""
        result=audit(code)
        self.assertTrue(result.analyzed)
        self.assertFalse(result.coverage_limited)
        self.assertTrue(result.is_safe)

    def test_direct_audit_input_bound_and_bare_snippet(self):
        for source in (None, ["not source"], "a"*(auditor.MAX_CONTRACT_CODE_CHARS+1)):
            result=audit(source)
            self.assertFalse(result.analyzed)
            self.assertTrue(result.coverage_limited)
            self.assertFalse(result.is_safe)
        snippet=audit("function f() public pure returns (uint256) { return 1; }")
        self.assertTrue(snippet.analyzed)
        self.assertTrue(snippet.coverage_limited)
        self.assertFalse(snippet.is_safe)

if __name__ == "__main__":
    unittest.main()
