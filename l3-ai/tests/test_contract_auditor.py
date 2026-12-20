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


if __name__ == "__main__":
    unittest.main()
