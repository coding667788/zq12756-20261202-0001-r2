"""scopeclosure 测试: 手算用例、共享别名、反向调用、层层禁授、陈旧例外等。"""

import copy
import unittest

from scopeclosure import InputError, run


def boundary_set(result):
    return {(i["action"], i["handle"], i["origin"]) for i in result["boundary"]}


def step_set(step, field):
    return {(i["action"], i["handle"]) for i in step[field]}


def find(results, type_, chain=None):
    for r in results:
        if r["type"] == type_ and (chain is None or r.get("chain") == chain):
            return r
    raise AssertionError(f"未找到查询结果 {type_} {chain}")


def three_service_input():
    """手算用例,逐步推导见 WALKTHROUGH.md。"""
    return {
        "zones": ["z1", "z2"],
        "actions": ["read", "write", "exec"],
        "services": {"A": "z1", "B": "z1", "C": "z2"},
        "handles": ["h1", "h2"],
        "claims": [
            {"id": 1, "type": "allow", "service": "A",
             "actions": ["read", "write"], "handles": ["h1", "h2"]},
            {"id": 2, "type": "delegate", "service": "A",
             "actions": ["read"], "handles": ["h1", "h2"]},
            {"id": 3, "type": "allow", "service": "B",
             "actions": ["read", "exec"], "handles": ["h1"]},
            {"id": 4, "type": "deny", "service": "B",
             "actions": ["exec"], "handles": ["h1"]},
            {"id": 5, "type": "delegate", "service": "B",
             "actions": ["read", "exec"], "handles": ["h1"]},
            {"id": 6, "type": "allow", "service": "C",
             "actions": ["read", "write"], "handles": ["h1", "h2"]},
            {"id": 7, "type": "deny", "service": "C",
             "actions": ["write"], "handles": ["h1"]},
        ],
        "chains": {"main": ["A", "B", "C"]},
        "queries": [
            {"type": "resolve", "chain": "main"},
            {"type": "verify", "chain": "main"},
        ],
    }


class HandComputedTest(unittest.TestCase):
    def test_three_services_step_by_step(self):
        res = run(three_service_input())["results"]
        r = find(res, "resolve", "main")
        s0, s1, s2 = r["steps"]
        # 第 1 步 A(z1): 有效 = 本地允许 4 项;传出收窄为 read
        self.assertEqual(step_set(s0, "effective"),
                         {("read", "h1"), ("read", "h2"),
                          ("write", "h1"), ("write", "h2")})
        self.assertEqual(step_set(s0, "out"), {("read", "h1"), ("read", "h2")})
        # 第 2 步 B(z1): 交集后 exec 不在传入范围且被禁授;有效仅 (read,h1)
        self.assertEqual(step_set(s1, "in"), {("read", "h1"), ("read", "h2")})
        self.assertEqual(step_set(s1, "effective"), {("read", "h1")})
        self.assertEqual(step_set(s1, "out"), {("read", "h1")})
        # 第 3 步 C(z2): 边界 = {(read,h1)},隔离标签仍指向来源区 z1
        self.assertEqual(step_set(s2, "effective"), {("read", "h1")})
        self.assertEqual(boundary_set(r), {("read", "h1", "z1")})
        # verify 独立重算一致
        self.assertTrue(find(res, "verify", "main")["ok"])


class SharedAliasTest(unittest.TestCase):
    def input(self):
        return {
            "zones": ["z1", "z2"],
            "services": {"P": "z1", "Q": "z2"},
            "handles": ["h1"],
            "claims": [
                {"id": 1, "type": "alias", "zone": "z1", "name": "ops",
                 "actions": ["read"]},
                {"id": 2, "type": "alias", "zone": "z2", "name": "ops",
                 "actions": ["read", "exec"]},
                {"id": 3, "type": "allow", "service": "P",
                 "actions": ["@ops"], "handles": ["h1"]},
                {"id": 4, "type": "allow", "service": "Q",
                 "actions": ["@ops"], "handles": ["h1"]},
                {"id": 5, "type": "alias", "name": "glob",
                 "actions": ["write"]},
                {"id": 6, "type": "allow", "service": "P",
                 "actions": ["@glob"], "handles": ["h1"]},
            ],
            "chains": {"cP": ["P"], "cQ": ["Q"]},
            "queries": [
                {"type": "resolve"},
                {"type": "compare", "base": "cP", "other": "cQ"},
                {"type": "verify", "chain": "cQ"},
            ],
        }

    def test_same_alias_resolves_per_zone(self):
        res = run(self.input())["results"]
        # 同一别名 @ops: P 在 z1 解析为 {read},Q 在 z2 解析为 {read,exec}
        self.assertEqual(boundary_set(find(res, "resolve", "cP")),
                         {("read", "h1", "z1"), ("write", "h1", "z1")})
        self.assertEqual(boundary_set(find(res, "resolve", "cQ")),
                         {("read", "h1", "z2"), ("exec", "h1", "z2")})

    def test_compare_expansion_and_source(self):
        res = run(self.input())["results"]
        cmp_ = find(res, "compare")
        self.assertEqual([(e["action"], e["handle"]) for e in cmp_["expansion"]],
                         [("exec", "h1")])
        src = cmp_["expansion"][0]["source"]
        self.assertEqual(src["chain"], "cQ")
        # 证据 = 别名声明 2 + allow 声明 4
        self.assertEqual(src["claims"], [2, 4])
        self.assertEqual([(s["action"], s["handle"]) for s in cmp_["shrink"]],
                         [("write", "h1")])
        self.assertTrue(find(res, "verify", "cQ")["ok"])


class ReverseCallTest(unittest.TestCase):
    def input(self):
        return {
            "zones": ["z1", "z2"],
            "services": {"A": "z1", "B": "z2"},
            "handles": ["h1"],
            "claims": [
                {"id": 1, "type": "allow", "service": "A",
                 "actions": ["read", "write"], "handles": ["h1"]},
                {"id": 2, "type": "delegate", "service": "A",
                 "actions": ["read"], "handles": ["h1"]},
                {"id": 3, "type": "allow", "service": "B",
                 "actions": ["read", "write"], "handles": ["h1"]},
                {"id": 4, "type": "delegate", "service": "B",
                 "actions": ["read", "write"], "handles": ["h1"]},
            ],
            "chains": {"ab": ["A", "B"], "ba": ["B", "A"]},
            "queries": [
                {"type": "resolve"},
                {"type": "compare", "base": "ab", "other": "ba"},
            ],
        }

    def test_direction_matters(self):
        res = run(self.input())["results"]
        # A→B: A 只委托 read,B 边界 {read}
        self.assertEqual(boundary_set(find(res, "resolve", "ab")),
                         {("read", "h1", "z1")})
        # B→A: B 委托 read+write,A 边界 {read,write},标签来自 z2
        self.assertEqual(boundary_set(find(res, "resolve", "ba")),
                         {("read", "h1", "z2"), ("write", "h1", "z2")})
        cmp_ = find(res, "compare")
        self.assertEqual([(e["action"], e["handle"]) for e in cmp_["expansion"]],
                         [("write", "h1")])
        # 最短来源链 ba: allow 声明 3 + delegate 声明 4
        self.assertEqual(cmp_["expansion"][0]["source"],
                         {"chain": "ba", "length": 2, "claims": [3, 4]})


class LayeredDenyTest(unittest.TestCase):
    def test_denies_narrow_layer_by_layer(self):
        data = {
            "zones": ["z1"],
            "services": {"A": "z1", "B": "z1", "C": "z1"},
            "handles": ["h1"],
            "claims": [
                {"id": 1, "type": "allow", "service": "A",
                 "actions": ["read", "write", "exec"], "handles": ["h1"]},
                {"id": 2, "type": "delegate", "service": "A",
                 "actions": ["read", "write", "exec"], "handles": ["h1"]},
                {"id": 3, "type": "allow", "service": "B",
                 "actions": ["read", "write", "exec"], "handles": ["h1"]},
                {"id": 4, "type": "deny", "service": "B",
                 "actions": ["exec"], "handles": ["h1"]},
                {"id": 5, "type": "delegate", "service": "B",
                 "actions": ["read", "write", "exec"], "handles": ["h1"]},
                {"id": 6, "type": "allow", "service": "C",
                 "actions": ["read", "write", "exec"], "handles": ["h1"]},
                {"id": 7, "type": "deny", "service": "C",
                 "actions": ["write"], "handles": ["h1"]},
            ],
            "chains": {"main": ["A", "B", "C"]},
            "queries": [{"type": "resolve", "chain": "main"},
                        {"type": "verify", "chain": "main"}],
        }
        res = run(data)["results"]
        r = find(res, "resolve", "main")
        self.assertEqual(step_set(r["steps"][0], "out"),
                         {("read", "h1"), ("write", "h1"), ("exec", "h1")})
        # B 层禁授 exec
        self.assertEqual(step_set(r["steps"][1], "effective"),
                         {("read", "h1"), ("write", "h1")})
        self.assertEqual(step_set(r["steps"][1], "deny_hits"), {("exec", "h1")})
        # C 层再禁授 write,边界只剩 read
        self.assertEqual(boundary_set(r), {("read", "h1", "z1")})
        self.assertTrue(find(res, "verify", "main")["ok"])


class TicketTest(unittest.TestCase):
    def input(self):
        return {
            "zones": ["z1", "z2"],
            "services": {"A": "z1", "B": "z2"},
            "handles": ["h1"],
            "claims": [
                {"id": 1, "type": "allow", "service": "A",
                 "actions": ["read"], "handles": ["h1"]},
                {"id": 2, "type": "delegate", "service": "A",
                 "actions": ["read"], "handles": ["h1"]},
                {"id": 3, "type": "allow", "service": "B",
                 "actions": ["read"], "handles": ["h1"]},
                {"id": 4, "type": "delegate", "service": "B",
                 "actions": ["read"], "handles": ["h1"]},
                {"id": 5, "type": "ticket", "issuer": "A", "target": "B",
                 "actions": ["write"], "handles": ["h1"], "version": 1},
            ],
            "ticket_versions": {"A->B": 2},
            "chains": {"ab": ["A", "B"]},
            "queries": [{"type": "resolve", "chain": "ab"},
                        {"type": "verify", "chain": "ab"}],
        }

    def test_stale_ticket_ignored(self):
        # 当前版本 2,票版本 1 -> 陈旧,不生效
        res = run(self.input())["results"]
        r = find(res, "resolve", "ab")
        self.assertEqual(step_set(r["steps"][1], "ticket"), set())
        self.assertEqual(boundary_set(r), {("read", "h1", "z1")})
        self.assertTrue(find(res, "verify", "ab")["ok"])

    def test_current_ticket_applies_with_issuer_label(self):
        data = self.input()
        data["ticket_versions"]["A->B"] = 1
        res = run(data)["results"]
        r = find(res, "resolve", "ab")
        self.assertEqual(step_set(r["steps"][1], "ticket"), {("write", "h1")})
        # 票项隔离标签取发行者 A 所在区 z1
        self.assertEqual(boundary_set(r),
                         {("read", "h1", "z1"), ("write", "h1", "z1")})

    def test_explicit_deny_beats_ticket(self):
        data = self.input()
        data["ticket_versions"]["A->B"] = 1
        data["claims"].append({"id": 6, "type": "deny", "service": "B",
                               "actions": ["write"], "handles": ["h1"]})
        res = run(data)["results"]
        r = find(res, "resolve", "ab")
        self.assertEqual(step_set(r["steps"][1], "deny_hits"), {("write", "h1")})
        self.assertEqual(boundary_set(r), {("read", "h1", "z1")})


class VerifyTest(unittest.TestCase):
    def test_verify_detects_wrong_expectation(self):
        data = three_service_input()
        data["queries"] = [{
            "type": "verify", "chain": "main",
            "expect": {"boundary": [{"action": "write", "handle": "h1"}]},
        }]
        v = find(run(data)["results"], "verify", "main")
        self.assertFalse(v["ok"])
        self.assertEqual(v["mismatches"][0]["field"], "boundary")

    def test_verify_accepts_correct_expectation(self):
        data = three_service_input()
        data["queries"] = [{
            "type": "verify", "chain": "main",
            "expect": {"boundary": [{"action": "read", "handle": "h1"}]},
        }]
        self.assertTrue(find(run(data)["results"], "verify", "main")["ok"])


class EvidenceTieBreakTest(unittest.TestCase):
    def test_tie_broken_by_claim_number(self):
        data = {
            "zones": ["z1"],
            "services": {"A": "z1", "B": "z1", "C": "z1"},
            "handles": ["h1"],
            "claims": [
                {"id": 1, "type": "allow", "service": "A",
                 "actions": ["read"], "handles": ["h1"]},
                {"id": 2, "type": "allow", "service": "B",
                 "actions": ["read"], "handles": ["h1"]},
            ],
            "chains": {"cA": ["A"], "cB": ["B"], "c0": ["C"]},
            "queries": [{"type": "compare", "base": "c0", "other": "cA"}],
        }
        cmp_ = find(run(data)["results"], "compare")
        # cA 与 cB 等长(1),并列时按声明号取小 -> cA / [1]
        self.assertEqual(cmp_["expansion"][0]["source"],
                         {"chain": "cA", "length": 1, "claims": [1]})


class LimitTest(unittest.TestCase):
    def base(self):
        return {"zones": ["z1"], "services": {"A": "z1"}, "handles": ["h1"],
                "claims": [], "chains": {"c": ["A"]}, "queries": []}

    def test_too_many_services(self):
        d = self.base()
        d["services"] = {f"s{i}": "z1" for i in range(7)}
        with self.assertRaises(InputError):
            run(d)

    def test_too_many_handles(self):
        d = self.base()
        d["handles"] = [f"h{i}" for i in range(9)]
        with self.assertRaises(InputError):
            run(d)

    def test_too_many_claims(self):
        d = self.base()
        d["claims"] = [{"id": i, "type": "deny", "service": "A",
                        "actions": ["x"], "handles": ["h1"]}
                       for i in range(1, 14)]
        with self.assertRaises(InputError):
            run(d)

    def test_too_many_queries(self):
        d = self.base()
        d["queries"] = [{"type": "resolve", "chain": "c"}] * 9
        with self.assertRaises(InputError):
            run(d)

    def test_too_many_handoffs(self):
        d = self.base()
        d["services"] = {f"s{i}": "z1" for i in range(6)}
        d["chains"] = {"c": [f"s{i}" for i in range(6)]}  # 5 次交接
        with self.assertRaises(InputError):
            run(d)

    def test_unknown_handle_and_alias(self):
        d = self.base()
        d["claims"] = [{"id": 1, "type": "allow", "service": "A",
                        "actions": ["read"], "handles": ["nope"]}]
        with self.assertRaises(InputError):
            run(d)
        d = self.base()
        d["claims"] = [{"id": 1, "type": "allow", "service": "A",
                        "actions": ["@missing"], "handles": ["h1"]}]
        with self.assertRaises(InputError):
            run(d)


if __name__ == "__main__":
    unittest.main()
