"""scopeclosure: 跨隔离区委托的最小权限闭包。

模型
----
- 服务归属于隔离区;资源以句柄命名;动作是字符串。
- 声明(claim)类型:
    allow     本地允许动作
    deny      明确禁授(始终优先,例外票也不能解除)
    delegate  可委托子集(收窄传给下一步的范围)
    alias     动作别名,引用写作 "@name",优先在引用方所在隔离区解析,
              该隔离区无定义时回退到全局(不带 zone)定义;别名定义不可嵌套
    ticket    例外票,绑定发行者与目标,读取时核对版本:
              仅当 ticket_versions["issuer->target"] 等于票上版本时才有效
- 链: 服务序列。第 k 步有效动作 =
      (本地允许 ∩ 上一步传入范围) ∪ 有效例外票 − 本地禁授
  传给下一步的范围 = (有效动作 ∩ 可委托子集) − 本地禁授。
  首步传入范围视为该服务自身本地允许。
- 每个有效项携带隔离标签: 引入该项的服务所在隔离区(例外票项取发行者隔离区)。

查询
----
resolve   输出链每一步的集合与边界(末步有效集合)
compare   输出边界扩张/收缩,并为每个扩张项给出最短来源链(并列按声明号)
verify    独立重算每步集合及隔离标签并比对;可附带 expect 边界

规模上限: 6 服务 / 8 句柄 / 12 声明 / 8 查询 / 每链 4 次交接。
"""

from __future__ import annotations

import json
import sys

MAX_SERVICES = 6
MAX_HANDLES = 8
MAX_CLAIMS = 12
MAX_QUERIES = 8
MAX_HANDOFFS = 4


class InputError(ValueError):
    """输入违反 schema 或规模上限。"""


def _pairs(actions, handles):
    return {(a, h) for a in actions for h in handles}


class Ticket:
    __slots__ = ("issuer", "target", "pairs", "version", "claim_id")

    def __init__(self, issuer, target, pairs, version, claim_id):
        self.issuer = issuer
        self.target = target
        self.pairs = pairs
        self.version = version
        self.claim_id = claim_id


class Model:
    """解析并校验输入,提供按服务索引的允许/禁授/可委托集合。"""

    def __init__(self, data):
        try:
            self.zones = list(data["zones"])
            self.services = dict(data["services"])
            self.handles = list(data["handles"])
        except KeyError as e:
            raise InputError(f"缺少字段: {e}") from None
        self.action_universe = set(data.get("actions", []))

        if len(self.services) > MAX_SERVICES:
            raise InputError(f"服务数超过上限 {MAX_SERVICES}")
        if len(self.handles) > MAX_HANDLES:
            raise InputError(f"句柄数超过上限 {MAX_HANDLES}")
        for name, zone in self.services.items():
            if zone not in self.zones:
                raise InputError(f"服务 {name} 的隔离区 {zone} 未声明")

        claims = list(data.get("claims", []))
        if len(claims) > MAX_CLAIMS:
            raise InputError(f"声明数超过上限 {MAX_CLAIMS}")
        self.claims = {}
        for c in claims:
            cid = c.get("id")
            if not isinstance(cid, int) or cid < 1 or cid in self.claims:
                raise InputError(f"声明编号非法或重复: {cid!r}")
            self.claims[cid] = c

        # 第一遍: 别名(动作须为字面量或 "*",不可嵌套引用)
        self.aliases = {}       # (zone|None, name) -> set(actions)
        self.alias_claim = {}   # (zone|None, name) -> claim_id
        for cid, c in self.claims.items():
            if c.get("type") != "alias":
                continue
            zone = c.get("zone")
            if zone is not None and zone not in self.zones:
                raise InputError(f"别名声明 {cid} 引用未知隔离区 {zone}")
            name = c.get("name")
            if not name:
                raise InputError(f"别名声明 {cid} 缺少 name")
            acts = set()
            for a in c.get("actions", []):
                if a == "*":
                    if not self.action_universe:
                        raise InputError("使用 '*' 需声明 actions 全集")
                    acts |= self.action_universe
                elif a.startswith("@"):
                    raise InputError(f"别名声明 {cid} 不可嵌套引用")
                else:
                    acts.add(a)
            self.aliases[(zone, name)] = acts
            self.alias_claim[(zone, name)] = cid

        # 第二遍: 其余声明
        self.allow = {}
        self.deny = {}
        self.delegate = {}
        self.allow_claims = {}     # svc -> pair -> {claim_id,...}(含别名声明号)
        self.delegate_claims = {}  # svc -> pair -> {claim_id,...}
        self.tickets = []
        for cid, c in self.claims.items():
            t = c.get("type")
            if t == "alias":
                continue
            if t in ("allow", "deny", "delegate"):
                svc = c.get("service")
                if svc not in self.services:
                    raise InputError(f"声明 {cid} 引用未知服务 {svc}")
                acts = self._expand_actions(c.get("actions", []), self.services[svc])
                handles = self._expand_handles(c.get("handles", []))
                table = {"allow": self.allow, "deny": self.deny,
                         "delegate": self.delegate}[t]
                bucket = table.setdefault(svc, set())
                for a, alias_cids in acts.items():
                    for h in handles:
                        p = (a, h)
                        bucket.add(p)
                        if t == "allow":
                            self.allow_claims.setdefault(svc, {}).setdefault(p, set())
                            self.allow_claims[svc][p] |= {cid} | alias_cids
                        elif t == "delegate":
                            self.delegate_claims.setdefault(svc, {}).setdefault(p, set())
                            self.delegate_claims[svc][p] |= {cid} | alias_cids
            elif t == "ticket":
                issuer = c.get("issuer")
                target = c.get("target")
                for s in (issuer, target):
                    if s not in self.services:
                        raise InputError(f"例外票声明 {cid} 引用未知服务 {s}")
                if "version" not in c:
                    raise InputError(f"例外票声明 {cid} 缺少 version")
                # 票在目标方读取,动作别名按目标方隔离区解析
                acts = self._expand_actions(c.get("actions", []), self.services[target])
                handles = self._expand_handles(c.get("handles", []))
                self.tickets.append(Ticket(issuer, target, _pairs(acts, handles),
                                           c["version"], cid))
            else:
                raise InputError(f"未知声明类型 {t!r}")

        self.ticket_versions = {}
        for k, v in data.get("ticket_versions", {}).items():
            issuer, sep, target = k.partition("->")
            if not sep:
                raise InputError(f"ticket_versions 键应为 'issuer->target': {k!r}")
            self.ticket_versions[(issuer, target)] = v

    def _expand_actions(self, specs, zone):
        """动作规格 -> {动作: {贡献的别名声明号,...}};别名优先在本隔离区解析。"""
        out = {}
        for s in specs:
            if s == "*":
                if not self.action_universe:
                    raise InputError("使用 '*' 需声明 actions 全集")
                for a in sorted(self.action_universe):
                    out.setdefault(a, set())
            elif s.startswith("@"):
                name = s[1:]
                if (zone, name) in self.aliases:
                    key = (zone, name)
                elif (None, name) in self.aliases:
                    key = (None, name)
                else:
                    raise InputError(f"别名 @{name} 在隔离区 {zone} 无定义")
                for a in self.aliases[key]:
                    out.setdefault(a, set()).add(self.alias_claim[key])
            else:
                out.setdefault(s, set())
        return out

    def _expand_handles(self, specs):
        out = set()
        for h in specs:
            if h == "*":
                out |= set(self.handles)
            elif h not in self.handles:
                raise InputError(f"未知句柄 {h}")
            else:
                out.add(h)
        return out

    def valid_tickets(self, issuer, target):
        """读取例外票时核对版本: 仅返回版本等于当前版本的票。"""
        cur = self.ticket_versions.get((issuer, target))
        if cur is None:
            return []
        return [t for t in self.tickets
                if t.issuer == issuer and t.target == target and t.version == cur]


# ---------------------------------------------------------------- 求值

def evaluate(model, chain):
    """逐步求值,返回每步记录(集合为 (action, handle) 二元组)。"""
    steps = []
    scope = None
    prov = {}
    for i, svc in enumerate(chain):
        zone = model.services[svc]
        allow = model.allow.get(svc, set())
        deny = model.deny.get(svc, set())
        if scope is None:
            in_scope = set(allow)
            in_prov = {p: zone for p in allow}
        else:
            in_scope, in_prov = scope, prov

        tick_claims = {}
        if i > 0:
            for t in model.valid_tickets(chain[i - 1], svc):
                for p in t.pairs:
                    tick_claims.setdefault(p, set()).add(t.claim_id)
        tick = set(tick_claims)

        granted = allow & in_scope
        eff = (granted | tick) - deny
        labels = {}
        for p in eff:
            if p in granted:
                labels[p] = in_prov.get(p, zone)
            else:  # 例外票项: 标签取发行者隔离区
                labels[p] = model.services[chain[i - 1]]
        out = (eff & model.delegate.get(svc, set())) - deny

        steps.append({
            "service": svc, "zone": zone,
            "in": in_scope, "granted": granted,
            "ticket": tick,
            "ticket_claims": {p: sorted(c) for p, c in tick_claims.items()},
            "deny_hits": (granted | tick) & deny,
            "effective": eff, "labels": labels, "out": out,
        })
        scope = out
        prov = {p: labels[p] for p in out}
    return steps


def boundary(steps):
    """链边界 = 末步有效集合,返回 {pair: 隔离标签}。"""
    last = steps[-1]
    return {p: last["labels"][p] for p in last["effective"]}


def evidence(model, chain, steps, item):
    """item 在该链中的证据声明号: 起源 allow(含别名)或例外票 + 沿途 delegate。"""
    k = next(i for i, s in enumerate(steps) if item in s["effective"])
    s = steps[k]
    cids = set()
    if item in s["ticket"] and item not in s["granted"]:
        cids |= set(s["ticket_claims"][item])
    else:
        cids |= model.allow_claims.get(chain[k], {}).get(item, set())
    for j in range(k, len(chain) - 1):
        cids |= model.delegate_claims.get(chain[j], {}).get(item, set())
    return sorted(cids)


# ---------------------------------------------------------------- 独立重算(verify 用)

def _recompute(model, chain):
    """与 evaluate 分开书写的递归式重算,verify 查询用它交叉核对。"""
    n = len(chain)
    eff = [None] * n
    out = [None] * n
    lab = [None] * n
    out_lab = [None] * n

    def step(k):
        if eff[k] is not None:
            return
        svc = chain[k]
        zone = model.services[svc]
        allow = model.allow.get(svc, set())
        deny = model.deny.get(svc, set())
        if k == 0:
            in_scope, in_lab = allow, {p: zone for p in allow}
        else:
            step(k - 1)
            in_scope, in_lab = out[k - 1], out_lab[k - 1]
        tick = set()
        tick_lab = {}
        if k > 0:
            for t in model.valid_tickets(chain[k - 1], svc):
                tick |= t.pairs
                for p in t.pairs:
                    tick_lab[p] = model.services[t.issuer]
        e = ((allow & in_scope) | tick) - deny
        l = {}
        for p in e:
            if p in tick and p not in (allow & in_scope):
                l[p] = tick_lab[p]
            else:
                l[p] = in_lab.get(p, zone)
        eff[k], lab[k] = e, l
        o = (e & model.delegate.get(svc, set())) - deny
        out[k] = o
        out_lab[k] = {p: l[p] for p in o}

    for k in range(n):
        step(k)
    return eff, out, lab


# ---------------------------------------------------------------- 查询

def _fmt(pairs, labels=None):
    items = []
    for a, h in sorted(pairs):
        it = {"action": a, "handle": h}
        if labels is not None:
            it["origin"] = labels[(a, h)]
        items.append(it)
    return items


def resolve_result(model, name, chain):
    steps = evaluate(model, chain)
    return {
        "type": "resolve", "chain": name,
        "steps": [{
            "service": s["service"], "zone": s["zone"],
            "in": _fmt(s["in"]),
            "granted": _fmt(s["granted"]),
            "ticket": _fmt(s["ticket"]),
            "deny_hits": _fmt(s["deny_hits"]),
            "effective": _fmt(s["effective"], s["labels"]),
            "out": _fmt(s["out"], {p: s["labels"][p] for p in s["out"]}),
        } for s in steps],
        "boundary": _fmt(steps[-1]["effective"], steps[-1]["labels"]),
    }


def compare_result(model, chains, base, other):
    evaluated = {n: evaluate(model, c) for n, c in chains.items()}
    bb = boundary(evaluated[base])
    ob = boundary(evaluated[other])
    expansion = sorted(set(ob) - set(bb))
    shrink = sorted(set(bb) - set(ob))

    exp_items = []
    for item in expansion:
        best = None  # ((链长, 证据声明号列表), 链名, 证据)
        for n, c in chains.items():
            if item not in boundary(evaluated[n]):
                continue
            ev = evidence(model, c, evaluated[n], item)
            key = (len(c), ev)
            if best is None or key < best[0]:
                best = (key, n, ev)
        exp_items.append({
            "action": item[0], "handle": item[1], "origin": ob[item],
            "source": {"chain": best[1], "length": len(chains[best[1]]),
                       "claims": best[2]},
        })
    return {
        "type": "compare", "base": base, "other": other,
        "expansion": exp_items,
        "shrink": [{"action": a, "handle": h, "origin": bb[(a, h)]}
                   for a, h in shrink],
    }


def verify_result(model, name, chain, expect=None):
    got = evaluate(model, chain)
    eff, out, lab = _recompute(model, chain)
    mismatches = []
    for k, s in enumerate(got):
        if s["effective"] != eff[k]:
            mismatches.append({"step": k, "field": "effective",
                               "resolve": _fmt(s["effective"]),
                               "recomputed": _fmt(eff[k])})
        if s["out"] != out[k]:
            mismatches.append({"step": k, "field": "out",
                               "resolve": _fmt(s["out"]),
                               "recomputed": _fmt(out[k])})
        for p in eff[k]:
            if s["labels"].get(p) != lab[k].get(p):
                mismatches.append({"step": k, "field": "label",
                                   "item": _fmt([p])[0],
                                   "resolve": s["labels"].get(p),
                                   "recomputed": lab[k].get(p)})
    if expect is not None and "boundary" in expect:
        exp_pairs = {(e["action"], e["handle"]) for e in expect["boundary"]}
        got_pairs = set(boundary(got))
        if exp_pairs != got_pairs:
            mismatches.append({"field": "boundary",
                               "expect": _fmt(exp_pairs),
                               "got": _fmt(got_pairs)})
    return {"type": "verify", "chain": name, "ok": not mismatches,
            "steps_checked": len(chain), "mismatches": mismatches}


def run(data):
    model = Model(data)
    chains = data.get("chains", {})
    for name, c in chains.items():
        if not c:
            raise InputError(f"链 {name} 为空")
        if len(c) - 1 > MAX_HANDOFFS:
            raise InputError(f"链 {name} 交接次数超过上限 {MAX_HANDOFFS}")
        for svc in c:
            if svc not in model.services:
                raise InputError(f"链 {name} 引用未知服务 {svc}")

    queries = data.get("queries", [])
    if len(queries) > MAX_QUERIES:
        raise InputError(f"查询数超过上限 {MAX_QUERIES}")
    results = []
    for q in queries:
        t = q.get("type")
        if t == "resolve":
            if "chains" in q:
                names = q["chains"]
            elif "chain" in q:
                names = [q["chain"]]
            else:
                names = list(chains)
            for n in names:
                results.append(resolve_result(model, n, chains[n]))
        elif t == "compare":
            results.append(compare_result(model, chains, q["base"], q["other"]))
        elif t == "verify":
            results.append(verify_result(model, q["chain"], chains[q["chain"]],
                                         q.get("expect")))
        else:
            raise InputError(f"未知查询类型 {t!r}")
    return {"results": results}


def main(argv):
    with open(argv[1], encoding="utf-8") as f:
        data = json.load(f)
    print(json.dumps(run(data), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main(sys.argv)
