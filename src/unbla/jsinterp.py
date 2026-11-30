"""Safe JS mini-interpreter for decoder evaluation.

Evaluates arbitrary decoder *logic* written in a JS subset (loops,
arrays, bitwise ops, string methods, closures, RC4-style ciphers)
without executing untrusted code on the host: the interpreter has no
file, network, or process access, runs with a hard step budget, and
only exposes whitelisted builtins plus controlled environment stubs
(navigator/location/Date/Math.random profiles) so runtime-derived
keys that come from the environment can be reproduced.
"""

from __future__ import annotations

import base64
import math
import re


class InterpError(Exception):
    pass


class _Return(Exception):
    def __init__(self, value):
        self.value = value


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


# ---------------------------------------------------------------- tokenizer

_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<num>0[xX][0-9a-fA-F]+|\d+\.\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?|\d+(?:[eE][+-]?\d+)?)
  | (?P<str>'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\$]|\$(?!\{))*`)
  | (?P<ident>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<op>===|!==|==|!=|<=|>=|&&|\|\||<<|>>|\+\+|--|\+=|-=|\*=|/=|%=|\^=|&=|\|=|=>|\.\.\.|.)
""", re.VERBOSE | re.DOTALL)


def _tokenize(source: str) -> list[tuple[str, str]]:
    tokens = []
    pos = 0
    while pos < len(source):
        match = _TOKEN_RE.match(source, pos)
        if not match:
            raise InterpError(f"tokenize failed at {pos}")
        pos = match.end()
        kind = match.lastgroup
        if kind in ("ws", "comment"):
            continue
        tokens.append((kind, match.group()))
    tokens.append(("eof", ""))
    return tokens


def _unescape(raw: str) -> str:
    out = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(raw):
            break
        esc = raw[i]
        i += 1
        mapping = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
        if esc in mapping:
            out.append(mapping[esc])
        elif esc == "x":
            out.append(chr(int(raw[i:i + 2], 16)))
            i += 2
        elif esc == "u":
            if i < len(raw) and raw[i] == "{":
                end = raw.index("}", i)
                out.append(chr(int(raw[i + 1:end], 16)))
                i = end + 1
            else:
                out.append(chr(int(raw[i:i + 4], 16)))
                i += 4
        else:
            out.append(esc)
    return "".join(out)


# ---------------------------------------------------------------- parser

class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos]

    def next(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, value):
        kind, text = self.next()
        if text != value:
            raise InterpError(f"expected {value!r}, got {text!r}")

    def accept(self, value):
        if self.peek()[1] == value:
            self.pos += 1
            return True
        return False

    def parse_program(self):
        stmts = []
        while self.peek()[0] != "eof":
            stmts.append(self.parse_statement())
        return stmts

    def parse_block(self):
        self.expect("{")
        stmts = []
        while self.peek()[1] != "}":
            stmts.append(self.parse_statement())
        self.expect("}")
        return ("block", stmts)

    def parse_statement(self):
        kind, text = self.peek()
        if text == "{":
            return self.parse_block()
        if text in ("var", "let", "const"):
            self.next()
            decls = []
            while True:
                _, name = self.next()
                init = None
                if self.accept("="):
                    init = self.parse_assignment()
                decls.append((name, init))
                if not self.accept(","):
                    break
            self.accept(";")
            return ("decl", decls)
        if text == "function":
            self.next()
            _, name = self.next()
            params, body = self.parse_function_tail()
            return ("funcdecl", name, params, body)
        if text == "return":
            self.next()
            value = None
            if self.peek()[1] not in (";", "}"):
                value = self.parse_assignment()
            self.accept(";")
            return ("return", value)
        if text == "if":
            self.next()
            self.expect("(")
            cond = self.parse_assignment()
            self.expect(")")
            then = self.parse_statement()
            otherwise = None
            if self.accept("else"):
                otherwise = self.parse_statement()
            return ("if", cond, then, otherwise)
        if text == "for":
            self.next()
            self.expect("(")
            init = None
            if self.peek()[1] in ("var", "let", "const"):
                self.next()
                _, name = self.next()
                init_expr = None
                if self.accept("="):
                    init_expr = self.parse_assignment()
                if self.accept("of"):
                    iterable = self.parse_assignment()
                    self.expect(")")
                    return ("forof", name, iterable, self.parse_statement())
                init = ("decl", [(name, init_expr)])
            elif self.peek()[1] != ";":
                init = ("expr", self.parse_assignment())
            self.expect(";")
            cond = None
            if self.peek()[1] != ";":
                cond = self.parse_assignment()
            self.expect(";")
            update = None
            if self.peek()[1] != ")":
                update = self.parse_assignment()
            self.expect(")")
            return ("for", init, cond, update, self.parse_statement())
        if text == "while":
            self.next()
            self.expect("(")
            cond = self.parse_assignment()
            self.expect(")")
            return ("while", cond, self.parse_statement())
        if text == "break":
            self.next()
            self.accept(";")
            return ("break",)
        if text == "continue":
            self.next()
            self.accept(";")
            return ("continue",)
        if text == ";":
            self.next()
            return ("empty",)
        expr = self.parse_assignment()
        self.accept(";")
        return ("expr", expr)

    def parse_function_tail(self):
        self.expect("(")
        params = []
        while self.peek()[1] != ")":
            _, name = self.next()
            default = None
            if self.accept("="):
                default = self.parse_assignment()
            params.append((name, default))
            if not self.accept(","):
                break
        self.expect(")")
        body = self.parse_block()
        return params, body

    def parse_assignment(self):
        # Arrow function: (params) => body  |  ident => body
        save = self.pos
        if self.peek()[1] == "(":
            try:
                params, _ = self._try_params()
                if self.accept("=>"):
                    return self._arrow_body(params)
            except InterpError:
                pass
            self.pos = save
        if self.peek()[0] == "ident" and self.tokens[self.pos + 1][1] == "=>":
            _, name = self.next()
            self.next()
            return self._arrow_body([(name, None)])
        expr = self.parse_ternary()
        kind, text = self.peek()
        if text in ("=", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|="):
            self.next()
            value = self.parse_assignment()
            return ("assign", text, expr, value)
        return expr

    def _try_params(self):
        self.expect("(")
        params = []
        while self.peek()[1] != ")":
            kind, name = self.next()
            if kind != "ident":
                raise InterpError("not params")
            default = None
            if self.accept("="):
                default = self.parse_assignment()
            params.append((name, default))
            if not self.accept(","):
                break
        self.expect(")")
        return params, None

    def _arrow_body(self, params):
        if self.peek()[1] == "{":
            body = self.parse_block()
            return ("func", params, body)
        return ("func", params, ("block", [("return", self.parse_assignment())]))

    def parse_ternary(self):
        expr = self.parse_binary(0)
        if self.accept("?"):
            yes = self.parse_assignment()
            self.expect(":")
            no = self.parse_assignment()
            return ("ternary", expr, yes, no)
        return expr

    _LEVELS = [
        ("||",),
        ("&&",),
        ("==", "!=", "===", "!=="),
        ("<", ">", "<=", ">="),
        ("<<", ">>"),
        ("+", "-"),
        ("*", "/", "%"),
        ("&", "^", "|"),
    ]

    def parse_binary(self, level):
        if level >= len(self._LEVELS):
            return self.parse_unary()
        left = self.parse_binary(level + 1)
        while self.peek()[1] in self._LEVELS[level]:
            op = self.next()[1]
            right = self.parse_binary(level + 1)
            left = ("bin", op, left, right)
        return left

    def parse_unary(self):
        kind, text = self.peek()
        if text in ("!", "~", "-", "+", "++", "--"):
            self.next()
            return ("un", text, self.parse_unary())
        if text == "typeof":
            self.next()
            return ("typeof", self.parse_unary())
        expr = self.parse_postfix()
        return expr

    def parse_postfix(self):
        expr = self.parse_call_member()
        if self.peek()[1] in ("++", "--"):
            op = self.next()[1]
            return ("post", op, expr)
        return expr

    def parse_call_member(self):
        expr = self.parse_primary()
        while True:
            if self.accept("."):
                _, name = self.next()
                expr = ("member", expr, name)
            elif self.accept("["):
                index = self.parse_assignment()
                self.expect("]")
                expr = ("index", expr, index)
            elif self.accept("("):
                args = []
                while self.peek()[1] != ")":
                    args.append(self.parse_assignment())
                    if not self.accept(","):
                        break
                self.expect(")")
                expr = ("call", expr, args)
            else:
                return expr

    def parse_primary(self):
        kind, text = self.next()
        if kind == "num":
            if text.lower().startswith("0x"):
                return ("lit", int(text, 16))
            if "." in text or "e" in text.lower():
                return ("lit", float(text))
            return ("lit", int(text))
        if kind == "str":
            return ("lit", _unescape(text[1:-1]))
        if text == "(":
            expr = self.parse_assignment()
            self.expect(")")
            return expr
        if text == "[":
            items = []
            while self.peek()[1] != "]":
                items.append(self.parse_assignment())
                if not self.accept(","):
                    break
            self.expect("]")
            return ("array", items)
        if text == "{":
            pairs = []
            while self.peek()[1] != "}":
                kkind, ktext = self.next()
                key = _unescape(ktext[1:-1]) if kkind == "str" else ktext
                self.expect(":")
                pairs.append((key, self.parse_assignment()))
                if not self.accept(","):
                    break
            self.expect("}")
            return ("object", pairs)
        if text == "function":
            if self.peek()[0] == "ident":
                self.next()
            params, body = self.parse_function_tail()
            return ("func", params, body)
        if kind == "ident":
            if text == "true":
                return ("lit", True)
            if text == "false":
                return ("lit", False)
            if text == "null":
                return ("lit", None)
            if text == "undefined":
                return ("lit", None)
            return ("ident", text)
        raise InterpError(f"unexpected token {text!r}")


# ---------------------------------------------------------------- interpreter

class _Env:
    def __init__(self, parent=None):
        self.vars = {}
        self.parent = parent

    def get(self, name):
        env = self
        while env is not None:
            if name in env.vars:
                return env.vars[name]
            env = env.parent
        raise InterpError(f"undefined variable {name}")

    def set(self, name, value):
        env = self
        while env is not None:
            if name in env.vars:
                env.vars[name] = value
                return
            env = env.parent
        self.vars[name] = value

    def declare(self, name, value):
        self.vars[name] = value


class _Closure:
    def __init__(self, params, body, env):
        self.params = params
        self.body = body
        self.env = env


def _to_int32(value) -> int:
    n = int(float(value)) & 0xFFFFFFFF
    return n - 0x100000000 if n >= 0x80000000 else n


def _truthy(value) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0 and not (isinstance(value, float) and math.isnan(value))
    if isinstance(value, str):
        return len(value) > 0
    return True


def _to_string(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if value == int(value):
            return str(int(value))
        return repr(value)
    if isinstance(value, list):
        return ",".join(_to_string(v) for v in value)
    return str(value)


def _to_number(value) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip() or 0)
        except ValueError:
            return float("nan")
    if value is None:
        return 0.0
    return float("nan")


class Interpreter:
    def __init__(self, profile: dict | None = None, step_limit: int = 200_000):
        self.steps = 0
        self.step_limit = step_limit
        profile = profile or {}
        self.profile = {
            "user_agent": profile.get("user_agent", "Mozilla/5.0 UnBLA"),
            "language": profile.get("language", "en-US"),
            "href": profile.get("href", "https://example.com/"),
            "hostname": profile.get("hostname", "example.com"),
            "now": profile.get("now", 1_700_000_000_000),
            "random": profile.get("random", 0.5),
        }
        self.global_env = _Env()
        self._install_globals()

    def _step(self):
        self.steps += 1
        if self.steps > self.step_limit:
            raise InterpError("step limit exceeded")

    def _install_globals(self):
        g = self.global_env
        g.declare("String", {"fromCharCode": lambda interp, args: "".join(
            chr(int(a) & 0xFFFF) for a in args)})
        g.declare("Math", {
            "floor": lambda interp, args: math.floor(_to_number(args[0])),
            "ceil": lambda interp, args: math.ceil(_to_number(args[0])),
            "round": lambda interp, args: math.floor(_to_number(args[0]) + 0.5),
            "abs": lambda interp, args: abs(_to_number(args[0])),
            "max": lambda interp, args: max(_to_number(a) for a in args),
            "min": lambda interp, args: min(_to_number(a) for a in args),
            "pow": lambda interp, args: _to_number(args[0]) ** _to_number(args[1]),
            "random": lambda interp, args: self.profile["random"],
        })
        g.declare("atob", lambda interp, args: base64.b64decode(str(args[0])).decode("latin1"))
        g.declare("btoa", lambda interp, args: base64.b64encode(str(args[0]).encode("latin1")).decode())
        g.declare("parseInt", lambda interp, args: int(float(str(args[0]).strip() or 0))
                  if str(args[0]).strip() else float("nan"))
        g.declare("parseFloat", lambda interp, args: _to_number(args[0]))
        g.declare("isNaN", lambda interp, args: math.isnan(_to_number(args[0])))
        g.declare("navigator", {"userAgent": self.profile["user_agent"],
                                "language": self.profile["language"]})
        g.declare("location", {"href": self.profile["href"], "hostname": self.profile["hostname"]})
        g.declare("document", {"cookie": "", "title": ""})
        g.declare("Date", {"now": lambda interp, args: self.profile["now"]})
        g.declare("console", {"log": lambda interp, args: None,
                              "warn": lambda interp, args: None,
                              "error": lambda interp, args: None})
        g.declare("NaN", float("nan"))
        g.declare("Infinity", float("inf"))

    # -- statements ----------------------------------------------------
    def run_program(self, stmts):
        self._hoist(stmts, self.global_env)
        for stmt in stmts:
            try:
                self.exec_stmt(stmt, self.global_env)
            except (InterpError, _Return, _Break, _Continue):
                continue  # top-level side effects we cannot model must not block decoding

    def _hoist(self, stmts, env):
        for stmt in stmts:
            if stmt[0] == "funcdecl":
                env.declare(stmt[1], _Closure(stmt[2], stmt[3], env))

    def exec_stmt(self, stmt, env):
        self._step()
        tag = stmt[0]
        if tag == "empty":
            return
        if tag == "block":
            child = _Env(env)
            self._hoist(stmt[1], child)
            for inner in stmt[1]:
                self.exec_stmt(inner, child)
            return
        if tag == "decl":
            for name, init in stmt[1]:
                env.declare(name, self.eval(init, env) if init is not None else None)
            return
        if tag == "funcdecl":
            env.declare(stmt[1], _Closure(stmt[2], stmt[3], env))
            return
        if tag == "expr":
            self.eval(stmt[1], env)
            return
        if tag == "return":
            raise _Return(self.eval(stmt[1], env) if stmt[1] is not None else None)
        if tag == "if":
            if _truthy(self.eval(stmt[1], env)):
                self.exec_stmt(stmt[2], env)
            elif stmt[3] is not None:
                self.exec_stmt(stmt[3], env)
            return
        if tag == "for":
            _, init, cond, update, body = stmt
            if init is not None:
                self.exec_stmt(init, env)
            while cond is None or _truthy(self.eval(cond, env)):
                try:
                    self.exec_stmt(body, env)
                except _Break:
                    break
                except _Continue:
                    pass
                if update is not None:
                    self.eval(update, env)
                self._step()
            return
        if tag == "forof":
            _, name, iterable, body = stmt
            for item in self.eval(iterable, env):
                env.declare(name, item)
                try:
                    self.exec_stmt(body, env)
                except _Break:
                    break
                except _Continue:
                    pass
                self._step()
            return
        if tag == "while":
            while _truthy(self.eval(stmt[1], env)):
                try:
                    self.exec_stmt(stmt[2], env)
                except _Break:
                    break
                except _Continue:
                    pass
                self._step()
            return
        if tag == "break":
            raise _Break()
        if tag == "continue":
            raise _Continue()
        raise InterpError(f"unsupported statement {tag}")

    # -- expressions ---------------------------------------------------
    def eval(self, node, env):
        self._step()
        tag = node[0]
        if tag == "lit":
            return node[1]
        if tag == "ident":
            return env.get(node[1])
        if tag == "array":
            return [self.eval(item, env) for item in node[1]]
        if tag == "object":
            return {key: self.eval(value, env) for key, value in node[1]}
        if tag == "func":
            return _Closure(node[1], node[2], env)
        if tag == "ternary":
            return self.eval(node[2], env) if _truthy(self.eval(node[1], env)) else self.eval(node[3], env)
        if tag == "typeof":
            value = self.eval(node[1], env)
            if isinstance(value, bool):
                return "boolean"
            if isinstance(value, (int, float)):
                return "number"
            if isinstance(value, str):
                return "string"
            if value is None:
                return "object"
            return "object"
        if tag == "un":
            op, operand = node[1], node[2]
            if op in ("++", "--"):
                current = _to_number(self.eval(operand, env))
                updated = current + (1 if op == "++" else -1)
                self._assign(operand, updated, env)
                return updated
            value = self.eval(operand, env)
            if op == "!":
                return not _truthy(value)
            if op == "~":
                return ~_to_int32(_to_number(value))
            if op == "-":
                return -_to_number(value)
            if op == "+":
                return _to_number(value)
        if tag == "post":
            current = _to_number(self.eval(node[2], env))
            self._assign(node[2], current + (1 if node[1] == "++" else -1), env)
            return current
        if tag == "assign":
            _, op, target, value_node = node
            value = self.eval(value_node, env)
            if op != "=":
                current = self.eval(target, env)
                value = self._binary(op[0], current, value)
            self._assign(target, value, env)
            return value
        if tag == "bin":
            _, op, left_node, right_node = node
            if op == "&&":
                left = self.eval(left_node, env)
                return self.eval(right_node, env) if _truthy(left) else left
            if op == "||":
                left = self.eval(left_node, env)
                return left if _truthy(left) else self.eval(right_node, env)
            return self._binary(op, self.eval(left_node, env), self.eval(right_node, env))
        if tag == "member":
            obj = self.eval(node[1], env)
            return self._member(obj, node[2])
        if tag == "index":
            obj = self.eval(node[1], env)
            index = self.eval(node[2], env)
            return self._index(obj, index)
        if tag == "call":
            callee_node, arg_nodes = node[1], node[2]
            if callee_node[0] == "member":
                obj = self.eval(callee_node[1], env)
                args = [self.eval(a, env) for a in arg_nodes]
                return self._call_method(obj, callee_node[2], args)
            callee = self.eval(callee_node, env)
            args = [self.eval(a, env) for a in arg_nodes]
            return self._call(callee, args)
        raise InterpError(f"unsupported expression {tag}")

    def _binary(self, op, left, right):
        if op == "+":
            if isinstance(left, str) or isinstance(right, str):
                return _to_string(left) + _to_string(right)
            return _to_number(left) + _to_number(right)
        if op == "-":
            return _to_number(left) - _to_number(right)
        if op == "*":
            return _to_number(left) * _to_number(right)
        if op == "/":
            return _to_number(left) / _to_number(right)
        if op == "%":
            return math.fmod(_to_number(left), _to_number(right))
        if op == "^":
            return _to_int32(_to_number(left)) ^ _to_int32(_to_number(right))
        if op == "&":
            return _to_int32(_to_number(left)) & _to_int32(_to_number(right))
        if op == "|":
            return _to_int32(_to_number(left)) | _to_int32(_to_number(right))
        if op == "<<":
            return _to_int32(_to_number(left)) << (_to_int32(_to_number(right)) & 31)
        if op == ">>":
            return _to_int32(_to_number(left)) >> (_to_int32(_to_number(right)) & 31)
        if op in ("==", "==="):
            return self._equals(left, right, strict=op == "===")
        if op in ("!=", "!=="):
            return not self._equals(left, right, strict=op == "!==")
        if op == "<":
            return _to_number(left) < _to_number(right)
        if op == ">":
            return _to_number(left) > _to_number(right)
        if op == "<=":
            return _to_number(left) <= _to_number(right)
        if op == ">=":
            return _to_number(left) >= _to_number(right)
        raise InterpError(f"unsupported operator {op}")

    def _equals(self, left, right, strict: bool) -> bool:
        if strict:
            if isinstance(left, bool) != isinstance(right, bool):
                return False
            if type(left) is not type(right) and not (
                    isinstance(left, (int, float)) and isinstance(right, (int, float))):
                return False
            return left == right
        if isinstance(left, str) or isinstance(right, str):
            return _to_string(left) == _to_string(right)
        return left == right

    def _member(self, obj, name):
        if isinstance(obj, dict):
            if name in obj:
                return obj[name]
            raise InterpError(f"missing property {name}")
        if isinstance(obj, (str, list)) and name == "length":
            return len(obj)
        raise InterpError(f"member access .{name} on {type(obj).__name__}")

    def _index(self, obj, index):
        if isinstance(obj, list):
            i = int(_to_number(index))
            if 0 <= i < len(obj):
                return obj[i]
            return None
        if isinstance(obj, str):
            i = int(_to_number(index))
            if 0 <= i < len(obj):
                return obj[i]
            return None
        if isinstance(obj, dict):
            return obj.get(_to_string(index))
        raise InterpError("index on non-indexable")

    def _assign(self, target, value, env):
        if target[0] == "ident":
            env.set(target[1], value)
            return
        if target[0] == "index":
            obj = self.eval(target[1], env)
            index = self.eval(target[2], env)
            if isinstance(obj, list):
                i = int(_to_number(index))
                while len(obj) <= i:
                    obj.append(None)
                obj[i] = value
                return
            if isinstance(obj, dict):
                obj[_to_string(index)] = value
                return
        if target[0] == "member":
            obj = self.eval(target[1], env)
            if isinstance(obj, dict):
                obj[target[2]] = value
                return
        raise InterpError("invalid assignment target")

    def _call(self, callee, args):
        if isinstance(callee, _Closure):
            env = _Env(callee.env)
            for i, (name, default) in enumerate(callee.params):
                if i < len(args):
                    env.declare(name, args[i])
                elif default is not None:
                    env.declare(name, self.eval(default, env))
                else:
                    env.declare(name, None)
            try:
                self.exec_stmt(callee.body, env)
            except _Return as ret:
                return ret.value
            return None
        if callable(callee):
            return callee(self, args)
        raise InterpError("call of non-function")

    def _call_method(self, obj, name, args):
        if isinstance(obj, dict):
            member = obj.get(name)
            if member is None:
                raise InterpError(f"missing method {name}")
            return self._call(member, args)
        if isinstance(obj, str):
            return self._string_method(obj, name, args)
        if isinstance(obj, list):
            return self._array_method(obj, name, args)
        raise InterpError(f"method {name} on {type(obj).__name__}")

    def _string_method(self, s: str, name: str, args):
        if name == "charCodeAt":
            i = int(_to_number(args[0]))
            return ord(s[i]) if 0 <= i < len(s) else float("nan")
        if name == "charAt":
            i = int(_to_number(args[0]))
            return s[i] if 0 <= i < len(s) else ""
        if name == "split":
            sep = _to_string(args[0]) if args else ""
            return list(s) if sep == "" else s.split(sep)
        if name == "slice":
            start = int(_to_number(args[0]))
            end = int(_to_number(args[1])) if len(args) > 1 else None
            return s[start:end]
        if name == "substring":
            start = int(_to_number(args[0]))
            end = int(_to_number(args[1])) if len(args) > 1 else None
            return s[start:end]
        if name == "indexOf":
            return s.find(_to_string(args[0]))
        if name == "includes":
            return _to_string(args[0]) in s
        if name == "replace":
            return s.replace(_to_string(args[0]), _to_string(args[1]), 1)
        if name == "toLowerCase":
            return s.lower()
        if name == "toUpperCase":
            return s.upper()
        if name == "trim":
            return s.strip()
        if name == "repeat":
            return s * int(_to_number(args[0]))
        raise InterpError(f"unsupported string method {name}")

    def _array_method(self, arr: list, name: str, args):
        if name == "map":
            fn = args[0]
            return [self._call(fn, [item, i, arr]) for i, item in enumerate(arr)]
        if name == "filter":
            fn = args[0]
            return [item for i, item in enumerate(arr) if _truthy(self._call(fn, [item, i, arr]))]
        if name == "join":
            sep = _to_string(args[0]) if args else ","
            return sep.join(_to_string(v) for v in arr)
        if name == "slice":
            start = int(_to_number(args[0]))
            end = int(_to_number(args[1])) if len(args) > 1 else None
            return arr[start:end]
        if name == "indexOf":
            return arr.index(args[0]) if args[0] in arr else -1
        if name == "includes":
            return args[0] in arr
        if name == "push":
            arr.extend(args)
            return len(arr)
        if name == "reverse":
            arr.reverse()
            return arr
        raise InterpError(f"unsupported array method {name}")


def evaluate_program(source: str, profile: dict | None = None) -> Interpreter:
    """Parse and run top-level statements in the sandbox interpreter."""
    interp = Interpreter(profile=profile)
    stmts = _Parser(_tokenize(source)).parse_program()
    interp.run_program(stmts)
    return interp


def call_function(interp: Interpreter, name: str, args: list):
    callee = interp.global_env.get(name)
    return interp._call(callee, args)


def parse_expression_value(text: str, interp: Interpreter):
    parser = _Parser(_tokenize(text))
    node = parser.parse_assignment()
    return interp.eval(node, interp.global_env)
