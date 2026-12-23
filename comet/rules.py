"""Checks for running totals, for any language.

A rule names a function as module.function (Python: checked statically here, free, never imported or run) or as
path/to/File.ext:Symbol (any language). Rules the static check cannot settle, and every non-Python rule, become one
research lead each on that function's code: the normal (batched) investigation traces it in whatever language it is."""
import ast
import json
import operator
import os
import re
from collections import Counter
from pathlib import Path


MAX_BYTES = 128 * 1024
MAX_VALUE = 10**12
NAME = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]*")
SYMBOL = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:(?:\.|::|#)[A-Za-z_$][A-Za-z0-9_$]*){0,3}")
PATH = re.compile(r"[^\x00-\x1f:*?\"<>|]+\.[A-Za-z0-9]{1,8}")


def target(name):
    """('python', module, function) or ('any', path, symbol) for a rule's function, else None."""
    if not isinstance(name, str) or len(name) > 240:return None
    if ":" in name:
        path, _, symbol = name.rpartition(":")
        path = path.replace("\\", "/")
        if path.startswith("/") or ".." in path.split("/"):return None
        while path.startswith("./"):path = path[2:]
        if PATH.fullmatch(path) and ".." not in path.split("/") and SYMBOL.fullmatch(symbol):
            if path.endswith(".py") and "/" not in path and NAME.fullmatch(symbol):return ("python", path[:-3], symbol)
            return ("any", path, symbol)
        return None
    if name.count(".") == 1 and all(NAME.fullmatch(p) for p in name.split(".")):return ("python", *name.split("."))
    return None
ARITHMETIC = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
              ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
           ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}


def integer(value):
    return type(value) is int and abs(value) <= MAX_VALUE


def validate_rules(rules):
    if not isinstance(rules, list) or not 1 <= len(rules) <= 16:
        raise ValueError("Supply a JSON list of 1 to 16 arithmetic rules")
    for i, rule in enumerate(rules, 1):
        if not isinstance(rule, dict) or set(rule) - {
            "function", "initial", "chunks", "expected", "partition_invariant", "description"
        }:
            raise ValueError(f"Rule {i} has an invalid structure or unknown field")
        if target(rule.get("function")) is None:
            raise ValueError(f"Rule {i} needs module.function (Python) or path/to/File.ext:Symbol (any language)")
        if "description" in rule and (not isinstance(rule["description"], str) or len(rule["description"]) > 400):
            raise ValueError(f"Rule {i} description must be text of at most 400 characters")
        chunks = rule.get("chunks")
        if (not integer(rule.get("initial")) or not isinstance(chunks, list)
                or not 1 <= len(chunks) <= 9 or not all(map(integer, chunks))):
            raise ValueError(f"Rule {i} needs an integer initial value and 1 to 9 integer chunks")
        if "expected" in rule and not integer(rule["expected"]):
            raise ValueError(f"Rule {i} needs an integer expected value")
        invariant = rule.get("partition_invariant", False)
        if type(invariant) is not bool or (invariant and len(chunks) < 2):
            raise ValueError(f"Rule {i} needs a boolean partition_invariant and at least two chunks for regrouping")
        if "expected" not in rule and not invariant:
            raise ValueError(f"Rule {i} needs expected or partition_invariant")
    return rules


def load_rules(path):
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Rules file exceeds 128 KiB")
    try:
        return validate_rules(json.loads(data.decode("utf-8-sig")))
    except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        raise ValueError("Expected a UTF-8 JSON rules file") from exc


class Unknown(Exception):
    """The selected calculation cannot be established from supported expressions."""


def local_reader(repo):
    """Read only named, top-level Python files. Keep one version of each for this check."""
    root = Path(repo).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a source directory")
    def read(file):
        path = root / file
        reserved = os.path.isreserved(file) if hasattr(os.path, "isreserved") else path.is_reserved()
        if reserved or path.is_symlink() or not path.is_file() or path.resolve().parent != root:
            raise Unknown(f"{file} is unavailable")
        with path.open("rb") as handle:
            return handle.read(MAX_BYTES + 1).decode("utf-8-sig")
    return read


def snapshot_reader(source):
    def read(file):
        if file not in source.index or source.index[file]["bytes"] > MAX_BYTES:
            raise Unknown(f"{file} is unavailable or too large")
        return source.text(file).removeprefix("\ufeff")
    return read


def location(file, node):
    return f"{file}:{node.lineno}"


class Formulas:
    """Fold only mathematical expressions over bounded integers with local names."""
    def __init__(self, read):
        self.read = read
        self.modules = {}
        self.locals = {}

    def module(self, file):
        if file in self.modules:
            cached = self.modules[file]
            if isinstance(cached, str):
                raise Unknown(cached)
            return cached
        if len(self.modules) >= 32:
            raise Unknown("Module limit reached")
        try:
            symbols = self._parse(file)
        except Unknown as exc:
            self.modules[file] = str(exc)
            raise
        self.modules[file] = symbols
        return symbols

    def _parse(self, file):
        try:
            text = self.read(file)
            if len(text.encode("utf-8")) > MAX_BYTES or "\ufffd" in text:
                raise Unknown(f"{file} requires a UTF-8 module up to 128 KiB")
            tree = ast.parse(text)
        except (SyntaxError, OSError, ValueError, RecursionError, OverflowError):
            raise Unknown(f"Cannot read or parse {file}") from None
        symbols = {}
        for node in tree.body:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue
            if isinstance(node, ast.FunctionDef) and not node.decorator_list:
                entries = [(node.name, node)]
            elif (isinstance(node, ast.ImportFrom) and not node.level
                  and NAME.fullmatch(node.module or "") and all(NAME.fullmatch(a.name) for a in node.names)):
                entries = [(a.asname or a.name, (node.module + ".py", a.name)) for a in node.names]
            elif (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                  and isinstance(node.value, ast.Constant) and integer(node.value.value)):
                entries = [(node.targets[0].id, node.value.value)]
            else:
                raise Unknown(f"Unsupported module statement at {location(file, node)}")
            for name, value in entries:
                if name in symbols:
                    raise Unknown(f"Ambiguous definition at {location(file, node)}")
                symbols[name] = value
        return symbols

    def resolve(self, file, name):
        for _ in range(12):
            item = self.module(file).get(name)
            if not isinstance(item, tuple):
                return file, item
            file, name = item
        raise Unknown("Circular or excessively deep imports")

    def call(self, file, name, values, depth=0):
        file, fn = self.resolve(file, name)
        if depth >= 12 or not isinstance(fn, ast.FunctionDef):
            raise Unknown(f"Unresolved function or call depth limit in {file}")
        args = fn.args
        if (args.defaults or args.vararg or args.kwarg or args.kwonlyargs or args.posonlyargs
                or len(args.args) != len(values) or len({a.arg for a in args.args}) != len(args.args)
                or getattr(fn, "type_params", None)):
            raise Unknown(f"Unsupported signature at {location(file, fn)}")
        env = dict(zip((arg.arg for arg in args.args), values))
        if fn not in self.locals:
            names = set(env)
            for node in ast.walk(fn):
                if isinstance(node, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal, ast.Import, ast.ImportFrom,
                                     ast.ClassDef, ast.AsyncFunctionDef, ast.Delete, ast.Try, ast.Match)):
                    raise Unknown(f"Unsupported statement at {location(file, node)}")
                if isinstance(node, ast.FunctionDef) and node is not fn:
                    raise Unknown(f"Nested function at {location(file, node)}")
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    names.add(node.id)
            self.locals[fn] = names
        local_names = self.locals[fn]

        def number(node):
            self.remaining -= 1
            if self.remaining < 0:
                raise Unknown("Expression limit reached")
            if isinstance(node, ast.Constant):
                value = node.value
            elif isinstance(node, ast.Name):
                value = env.get(node.id) if node.id in local_names else self.resolve(file, node.id)[1]
            elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
                value = -number(node.operand)
            elif isinstance(node, ast.BinOp) and type(node.op) in ARITHMETIC:
                try:
                    value = ARITHMETIC[type(node.op)](number(node.left), number(node.right))
                except ZeroDivisionError:
                    raise Unknown(f"Undefined arithmetic at {location(file, node)}") from None
            elif isinstance(node, ast.IfExp):
                value = number(node.body if condition(node.test) else node.orelse)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id not in local_names and not node.keywords):
                value = self.call(file, node.func.id, [number(a) for a in node.args], depth + 1)
            else:
                raise Unknown(f"Unsupported expression at {location(file, node)}")
            if not integer(value):
                raise Unknown(f"Unresolved or out-of-range integer at {location(file, node)}")
            return value

        def condition(node):
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in COMPARE:
                return COMPARE[type(node.ops[0])](number(node.left), number(node.comparators[0]))
            raise Unknown(f"Unsupported condition at {location(file, node)}")

        def block(statements):
            for stmt in statements:
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
                    continue
                if len(self.path) >= 64:
                    raise Unknown("Calculation trace exceeds 64 statements")
                self.path.append(location(file, stmt))
                if isinstance(stmt, ast.Return) and stmt.value is not None:
                    return number(stmt.value)
                if isinstance(stmt, ast.If):
                    result = block(stmt.body if condition(stmt.test) else stmt.orelse)
                    if result is not None:
                        return result
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    env[stmt.targets[0].id] = number(stmt.value)
                elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                    expr = ast.copy_location(ast.BinOp(left=stmt.target, op=stmt.op, right=stmt.value), stmt)
                    env[stmt.target.id] = number(expr)
                else:
                    raise Unknown(f"Unsupported statement at {location(file, stmt)}")
            return None

        result = block(fn.body)
        if result is None:
            raise Unknown(f"No integer return at {location(file, fn)}")
        return result


def partitions(chunks):
    """All ways to keep or remove adjacent boundaries, without reordering."""
    for mask in range(1 << (len(chunks) - 1)):
        groups = [chunks[0]]
        for i, chunk in enumerate(chunks[1:]):
            if mask & (1 << i):
                groups.append(chunk)
            else:
                groups[-1] += chunk
        yield tuple(groups)


def check_rule(formulas, rule):
    kind, module, name = target(rule["function"])
    if kind != "python":
        return {"function": rule["function"], "initial": rule["initial"], "cases": 0, "checked": 0, "unresolved": 0,
                "mismatches": 0, "expected": rule.get("expected"), "status": "research",
                "reason": "Not Python: researched by the model on the function's own code"}
    chunks = tuple(rule["chunks"])
    groups = list(dict.fromkeys(partitions(chunks))) if rule.get("partition_invariant") else [chunks]
    out = {"function": rule["function"], "initial": rule["initial"], "cases": len(groups),
           "checked": 0, "unresolved": 0, "mismatches": 0}
    expected = rule.get("expected")
    cache = {}
    formulas.remaining = 50000
    for grouping in groups:
        state = rule["initial"]
        steps = []
        try:
            if formulas.remaining <= 0:
                raise Unknown("Expression limit reached")
            for chunk in grouping:
                key = state, chunk
                if not integer(chunk):
                    raise Unknown("Grouped chunk exceeds integer bound")
                if key not in cache:
                    formulas.path = []
                    total = formulas.call(module + ".py", name, key)
                    cache[key] = total, formulas.path
                state, path = cache[key]
                steps.append({"chunk": chunk, "total": state, "source": path})
        except (Unknown, RecursionError) as exc:
            out["unresolved"] += 1
            out.setdefault("reason", str(exc) if isinstance(exc, Unknown) else "Expression nesting limit reached")
            continue
        out["checked"] += 1
        if expected is None:
            expected = state
            out["reference"] = steps
        if state != expected:
            out["mismatches"] += 1
            out.setdefault("witness", steps)
    out["expected"] = expected
    out["status"] = "mismatch" if out["mismatches"] else "unknown" if out["unresolved"] else "consistent"
    return out


def locate(source, rule):
    """(file, line) of the rule's function in the pinned source, or None. Index search only; nothing executed."""
    kind, where, symbol = target(rule["function"])
    files = [where + ".py"] if kind == "python" else [where]
    files = [f for f in files if f in source.index] or None
    leaf = re.split(r"\.|::|#", symbol)[-1]
    try:hits = source.search(leaf, files=files, limit=40)["matches"]
    except ValueError:return None
    decl = [h for h in hits if source.site_line(h["file"], h["line"]) == h["line"]]
    best = (decl or hits)[:1]
    return (best[0]["file"], best[0]["line"]) if best else None


def research_boundaries(rules, review, source):
    """One research lead per rule the static check did not settle (any language). Explicitly requested by the
    operator, so policy_override: the threat policy does not filter it."""
    out = []
    for i, (rule, row) in enumerate(zip(rules, review["results"]), 1):
        if row["status"] in ("consistent", "mismatch"):continue
        spot = locate(source, rule)
        if not spot:
            row["research"] = "function not found in the source"
            continue
        file, line = spot
        n = source.line_count(file)
        groups = "every regrouping of the chunks (order kept)" if rule.get("partition_invariant") else "the chunks in order"
        expect = f"a final total of {rule['expected']}" if "expected" in rule else "the same final total for every grouping"
        name = f"Arithmetic rule {i}: {rule['function']}"[:160]
        row["research"] = name
        out.append({"name": name, "actor": "operator-specified invariant", "boundary": "business rule", "files": [file],
            "entrypoints": [f"{file}:{line}"], "entrypoint": f"{file}:{line}", "sink": f"{file}:{line}",
            "evidence": [{"file": file, "start": max(1, line - 4), "end": min(n, line + 60)}],
            "exposure": "any_user", "impact_rung": 4, "priority": 2, "policy_override": True, "rule": i,
            "question": (f"Operator invariant for {rule['function']}"
                + (f" ({rule['description']})" if rule.get("description") else "")
                + f": starting from {rule['initial']} and applying the increments {rule['chunks']} as {groups} must give "
                f"{expect}. Trace the calculation through every helper it calls (any language) and say whether some "
                "grouping, resume, rounding, truncation or overflow path breaks it. A finding needs the cited lines and "
                "the concrete grouping that disagrees.")[:900]})
    return out


def check_rules(rules, read):
    formulas = Formulas(read)
    results = [check_rule(formulas, rule) for rule in validate_rules(rules)]
    return {"results": results, "counts": dict(Counter(r["status"] for r in results)),
            "scope": ("Python module.function rules are checked statically (integer formulas only, nothing run). "
        "Rules in any other language, and Python rules the static check could not settle, are researched as leads "
        "on the function's own code.")}
