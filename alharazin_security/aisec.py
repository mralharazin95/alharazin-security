"""AI / LLM / agent surfaces, review-unit derivation and deterministic candidates (0.6.0 WP-L, matrix row 37). Stdlib only.

LEVEL: Python is parsed with `ast` and analysed per function, flow-insensitively, inside ONE file; JavaScript/TypeScript is lexical (comments blanked,
regexes per line, a tool body is a brace-balanced range). Nothing here executes, imports or follows target code.

What it finds
  surfaces    model SDK calls (openai, anthropic, google genai, langchain/llamaindex/langgraph, Vercel AI SDK, litellm), tool definitions exposed to a
              model, agent loops and tool dispatch, MCP servers/clients, prompt construction sites, retrieval and ingestion, output parsing, logging
  candidates  only clear source->sink cases: model output or a model-supplied tool argument reaching a shell, eval, SQL text, HTML/template rendering,
              an outbound URL or a file path, model-chosen dynamic dispatch, a credential placed in prompt text. Every one is `needs_validation`.
  hardening   a missing optional limit (no output length cap, agent loop without an iteration bound): `kind: hardening`, never a vulnerability
  units       review units per subsystem and AI attack class, pairing untrusted sources with the capabilities they could reach
What it does NOT do: follow data across files or through containers, resolve framework routing, see a confirmation enforced outside the function,
or judge whether a prompt-only guardrail is adequate (it never is a control). An allow-list or confirmation found by name is a reason to review it.
"""
import ast
import hashlib
import os
import re
from typing import Dict, List, Optional

from . import _io
from .arch import _dotted
from .lang import js as JS
from . import secretscan as SS

SCHEMA = "alharazin-ai-analysis/1"
LEVEL = "python: ast, function-local, flow-insensitive, single file; javascript/typescript: lexical, single file"
MAX_BYTES = 400_000
CAP = 200
SKIP_SEGS = ("tests", "test", "__tests__", "vendor", "node_modules")
OWASP_LLM = {"LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM05": "Improper Output Handling",
             "LLM06": "Excessive Agency", "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM10": "Unbounded Consumption"}
OWASP_LLM_REF = "OWASP Top 10 for LLM Applications 2025 (reference names only)"
# rule -> (cwe, owasp llm ids, severity, kind, title en, title ar)
RULES = {
    "ai-output-command": ("CWE-78", ("LLM05", "LLM06"), "HIGH", "vulnerability", "Model-controlled text reaches a shell or process command",
                          "نص يتحكم فيه النموذج يصل إلى أمر نظام أو عملية"),
    "ai-output-argument": ("CWE-88", ("LLM05", "LLM06"), "MEDIUM", "vulnerability", "Model-controlled value is passed as a process argument",
                           "قيمة يتحكم فيها النموذج تُمرَّر وسيطًا لعملية"),
    "ai-output-code": ("CWE-94", ("LLM05",), "HIGH", "vulnerability", "Model-controlled text is evaluated as code", "نص يتحكم فيه النموذج يُنفَّذ كشيفرة"),
    "ai-output-sql": ("CWE-89", ("LLM05",), "HIGH", "vulnerability", "Model-controlled text is built into SQL", "نص يتحكم فيه النموذج يُدمج في نص استعلام SQL"),
    "ai-output-html": ("CWE-79", ("LLM05",), "MEDIUM", "vulnerability", "Model output is rendered as HTML without encoding",
                       "مخرجات النموذج تُعرض بصيغة HTML دون ترميز"),
    "ai-output-template": ("CWE-1336", ("LLM05",), "HIGH", "vulnerability", "Model output is compiled as a server-side template",
                           "مخرجات النموذج تُترجم كقالب على الخادم"),
    "ai-output-fetch": ("CWE-918", ("LLM05", "LLM06"), "MEDIUM", "vulnerability", "Model-controlled URL is fetched by the server",
                        "عنوان يتحكم فيه النموذج يجلبه الخادم"),
    "ai-output-path": ("CWE-22", ("LLM05", "LLM06"), "HIGH", "vulnerability", "Model-controlled path is written or deleted",
                       "مسار يتحكم فيه النموذج تُكتب إليه بيانات أو يُحذف"),
    "ai-dynamic-dispatch": ("CWE-470", ("LLM06",), "HIGH", "vulnerability", "Model-chosen name selects the function to call without an allow-list",
                            "اسم يختاره النموذج يحدد الدالة المستدعاة دون قائمة سماح"),
    "ai-secret-in-prompt": ("CWE-201", ("LLM02", "LLM07"), "HIGH", "vulnerability", "Credential is placed into prompt text sent to the model",
                            "بيانات اعتماد توضع في نص الموجّه المرسل إلى النموذج"),
    "ai-no-output-cap": ("CWE-770", ("LLM10",), "LOW", "hardening", "Model call without an output length cap", "استدعاء نموذج دون حد لطول المخرجات"),
    "ai-unbounded-loop": ("CWE-834", ("LLM10", "LLM06"), "LOW", "hardening", "Agent loop without an iteration bound", "حلقة وكيل دون حد لعدد التكرارات"),
}
SINK_RULE = {"command": "ai-output-command", "argument": "ai-output-argument", "code": "ai-output-code", "sql": "ai-output-sql", "html": "ai-output-html",
             "template": "ai-output-template", "fetch": "ai-output-fetch", "path": "ai-output-path"}
# review-unit attack class -> (owasp llm ids, cwes, trust boundary, own-words guidance)
UNIT_CLASSES = {
    "ai-prompt-injection": (("LLM01",), ("CWE-77", "CWE-1427"), "TB-untrusted-content-to-model",
                            "Untrusted text (user input, retrieved documents, web pages, files, emails, tool results) enters a prompt. Persuasive text alone "
                            "is not a finding: trace whether it can make the model reach a listed capability (tool, sink, another user's data) that the "
                            "author of the text could not use directly, and name the deterministic control that should stop it. A guardrail prompt is not a control."),
    "ai-output-handling": (("LLM05",), ("CWE-78", "CWE-89", "CWE-79", "CWE-94", "CWE-918", "CWE-22"), "TB-model-output",
                           "Model output is attacker-influenced input. For every sink it reaches, check the sink's own control on the final value: "
                           "parameter binding for SQL, an argument list plus allow-list for processes, encoding or sanitising for HTML, a destination "
                           "allow-list for URLs, a confined base directory for paths. Parsing into a schema narrows shape, not meaning."),
    "ai-tool-authorization": (("LLM06",), ("CWE-862", "CWE-470", "CWE-250"), "TB-agent-tools",
                              "Each tool is a privilege the model can use. For tools with side effects, check that the action is bound to the requesting "
                              "user's intent (confirmation of the exact arguments, or an allow-list) and that the handler re-checks the user's own permission "
                              "on the named resource. Check the dispatcher only calls registered tools, and that loops have a step and spend bound."),
    "ai-sensitive-data": (("LLM02", "LLM07"), ("CWE-201", "CWE-532", "CWE-200"), "TB-model-provider",
                          "List what the assembled context contains (credentials, other users' records, internal policy) and every place it goes: the "
                          "provider, logs, traces, tool arguments, the reply. A credential in prompt text is readable by anyone who can steer the reply; "
                          "a system prompt is not a secret store."),
    "ai-rag-retrieval": (("LLM08", "LLM01"), ("CWE-639", "CWE-284"), "TB-retrieval",
                         "Retrieved content is written by someone. Check who can write each indexed source, whether the retrieval query itself filters by "
                         "the requesting user's tenant and permissions, and whether retrieved text can reach a capability or another user's session."),
}
RULE_UNIT = {"ai-dynamic-dispatch": "ai-tool-authorization", "ai-unbounded-loop": "ai-tool-authorization", "ai-secret-in-prompt": "ai-sensitive-data"}
UNTRUSTED = ("user-input", "retrieved-document", "web-page", "file", "email", "tool-result", "model-output")
CONTROLLED = ("model-output", "tool-argument")
GUIDANCE_CAP = 1500

# ------------------------------------------------------------------------------------------------------------------------- python
SDK_PY = (("openai", "openai"), ("anthropic", "anthropic"), ("google.genai", "google-genai"), ("google.generativeai", "google-genai"),
          ("langchain", "langchain"), ("langchain_core", "langchain"), ("langchain_openai", "langchain"), ("langchain_anthropic", "langchain"),
          ("langchain_community", "langchain"), ("langgraph", "langgraph"), ("llama_index", "llamaindex"), ("litellm", "litellm"),
          ("mcp", "mcp"), ("fastmcp", "mcp"), ("agents", "openai-agents"))
DIRECT_CALLS = ("chat.completions.create", "completions.create", "responses.create", "messages.create", "messages.stream", "generate_content",
                "ChatCompletion.create", "Completion.create",
                "litellm.completion", "litellm.acompletion")
GENERIC_TAILS = {"invoke", "ainvoke", "predict", "complete", "acomplete", "chat", "achat", "stream", "run", "run_sync", "kickoff"}
MODELISH = re.compile(r"(?i)llm|model|chain|agent|client|engine|chat|bot|gpt|claude|gemini|runner|graph|crew")
CAP_NAMES = re.compile(r"max_tokens|max_output_tokens|max_completion_tokens|max_new_tokens|maxTokens|maxOutputTokens|max_length")
RETRIEVAL_TAILS = {"similarity_search", "similarity_search_with_score", "max_marginal_relevance_search", "get_relevant_documents",
                   "aget_relevant_documents", "retrieve", "aretrieve"}
INGEST_TAILS = {"add_documents", "from_documents", "add_texts", "from_texts", "upsert", "insert_nodes", "from_documents"}
LOADER_TAILS = {"load", "load_data", "lazy_load", "aload"}
EMAIL_TAILS = {"get_payload", "message_from_bytes", "message_from_string", "get_content"}
WEB_CALLS = {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "httpx.request", "urllib.request.urlopen", "urlopen"}
SANITIZERS = {"escape", "quote", "int", "float", "bool", "model_validate", "model_validate_json", "parse_obj", "parse_raw", "validate_python",
              "sanitize", "clean", "escape_html", "conditional_escape", "bleach.clean"}
SCHEMA_PARSERS = {"model_validate", "model_validate_json", "parse_obj", "parse_raw", "validate_python"}
ALLOW_RX = re.compile(r"(?i)allow|permit|safe|whitelist|registry|^tools$|_tools$|handlers|commands|choices")
GATE_RX = re.compile(r"(?i)confirm|approv|consent|human|ask_user|interrupt|require_review")
BOUND_RX = re.compile(r"(?i)max|limit|step|iter|turn|round|budget|count|attempt")
SECRET_NAME = re.compile(r"(?i)(?:^|_)(?:api_?key|apikey|secret|secret_?key|password|passwd|credentials?|private_?key|access_?token|auth_?token|bearer|token)$")
PROMPT_NAME = re.compile(r"(?i)prompt|system|instruction|messages|template")
PROMPT_KW = {"messages", "system", "prompt", "input", "contents", "instructions", "query", "question"}
ROUTE_TAILS = {"get", "post", "put", "delete", "patch", "route", "websocket", "api_route"}
TOOL_DECOS = {"tool", "function_tool", "kernel_function", "tool_plain"}
SKIP_PARAMS = {"self", "cls", "ctx", "context", "config", "run_manager", "callbacks"}
SEND_TAILS = {"send_mail", "sendmail", "send_message", "send_email", "chat_postMessage", "post_message", "charge", "refund", "transfer", "payout",
              "create_payment", "create_charge"}
MCP_CALLS = {"FastMCP": "mcp-server", "Server": "mcp-server", "ClientSession": "mcp-client", "stdio_client": "mcp-client", "sse_client": "mcp-client",
             "streamablehttp_client": "mcp-client"}


def _id(*parts) -> str:
    return "AI-" + hashlib.sha256("\x1f".join(map(str, parts)).encode("utf-8", "surrogateescape")).hexdigest()[:10]


def _src(n) -> str:
    try:
        return ast.unparse(n)[:80]
    except Exception:  # pragma: no cover - ast.unparse exists on 3.9+
        return type(n).__name__


def _sdk_py(tree) -> List[str]:
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            mods.add(n.module)
            mods |= {n.module + "." + a.name for a in n.names}
    return sorted({fam for m in mods for pfx, fam in SDK_PY if m == pfx or m.startswith(pfx + ".")})


def _own(fn) -> List[ast.AST]:
    """Nodes of one scope, not descending into nested functions or classes."""
    out, stack = [], list(ast.iter_child_nodes(fn)) if not isinstance(fn, list) else list(fn)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        out.append(n)
        stack.extend(ast.iter_child_nodes(n))
    return out


def _deco_tail(d) -> str:
    d = d.func if isinstance(d, ast.Call) else d
    return _dotted(d).rsplit(".", 1)[-1]


class _PyFile:
    def __init__(self, rel: str, tree, sdks: List[str], res: Dict):
        self.rel, self.tree, self.sdks, self.res = rel, tree, sdks, res
        self.tools: Dict[str, int] = {}
        self.prompt_vars = set()

    # -- classification of calls
    def model_call(self, c: ast.Call) -> bool:
        d = _dotted(c.func)
        if not d:
            return False
        if any(d == x or d.endswith("." + x) for x in DIRECT_CALLS):
            return True
        recv, _, tail = d.rpartition(".")
        return tail in GENERIC_TAILS and bool(recv) and bool(MODELISH.search(recv))

    def call_source(self, c: ast.Call) -> Optional[str]:
        d = _dotted(c.func)
        tail = d.rsplit(".", 1)[-1] if d else ""
        if self.model_call(c):
            return "model-output"
        if tail in RETRIEVAL_TAILS or (tail in ("invoke", "query") and re.search(r"(?i)retriever|index|query_engine|vector|store", d)):
            return "retrieved-document"
        if d in WEB_CALLS:
            return "web-page"
        if tail in LOADER_TAILS and isinstance(c.func, ast.Attribute):
            return "web-page" if re.search(r"Web|Url|URL|Sitemap|Browser", _src(c.func.value)) else "file"
        if d == "open" or tail in ("read_text", "read_bytes"):
            return "file"
        if tail in EMAIL_TAILS:
            return "email"
        if d == "input":
            return "user-input"
        if isinstance(c.func, ast.Subscript) or (isinstance(c.func, ast.Call) and _dotted(c.func.func) == "getattr") or \
                tail in ("call_tool", "invoke_tool", "run_tool", "execute_tool") or d in self.tools:
            return "tool-result"
        return None

    def kinds(self, e, taint: Dict[str, Dict[str, int]]) -> Dict[str, int]:
        ks: Dict[str, int] = {}
        stack = [e]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.Call):
                d = _dotted(n.func)
                if d and (d.rsplit(".", 1)[-1] in SANITIZERS or d in SANITIZERS):
                    continue                                    # a sanitiser or schema parse ends model/tool control (the unit still reviews it)
                k = self.call_source(n)
                if k:
                    ks.setdefault(k, n.lineno)
            elif isinstance(n, ast.Name) and n.id in taint:
                for k, ln in taint[n.id].items():
                    ks.setdefault(k, ln)
            elif isinstance(n, ast.Attribute):
                d = _dotted(n)
                if d.startswith("request.") or d == "sys.argv":
                    ks.setdefault("user-input", n.lineno)
            stack.extend(ast.iter_child_nodes(n))
        return ks

    # -- sinks
    @staticmethod
    def sink(c: ast.Call):
        """(sink class, expressions to check) or None. Side-effect-only sinks return class 'side-effect'."""
        d = _dotted(c.func)
        tail = d.rsplit(".", 1)[-1] if d else ""
        a0 = c.args[:1]
        kw = {k.arg: k.value for k in c.keywords if k.arg}
        if d in ("os.system", "os.popen") or d.startswith(("os.exec", "os.spawn")):
            return "command", list(c.args)
        if d.startswith("subprocess.") and tail in ("run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"):
            shell = isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True
            stringy = bool(a0) and not isinstance(a0[0], (ast.List, ast.Tuple))
            return ("command" if shell or stringy else "argument"), list(c.args) + ([kw["args"]] if "args" in kw else [])
        if d in ("eval", "exec", "compile"):
            return "code", a0
        if tail in ("execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query") and isinstance(c.func, ast.Attribute) and \
                re.search(r"(?i)cur|conn|db|sql|session|engine|database|objects|pd|pandas", d.rpartition(".")[0]):
            return "sql", a0
        if d in WEB_CALLS or (tail in ("get", "post", "put", "delete", "patch", "request") and re.match(r"(?i)(requests|httpx|aiohttp)\b", d)):
            return "fetch", a0 + ([kw["url"]] if "url" in kw else [])
        if d == "open":
            mode = c.args[1] if len(c.args) > 1 else kw.get("mode")
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and re.search(r"[wax+]", mode.value):
                return "path", a0
            return None
        if tail in ("write_text", "write_bytes", "unlink", "rmtree", "remove", "rename", "replace", "mkdir") and \
                (d.startswith(("os.", "shutil.")) or isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Call)):
            return "path", a0 + ([c.func.value] if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Call) else [])
        if tail in ("Markup", "mark_safe", "HTMLResponse"):
            return "html", a0 + ([kw["content"]] if "content" in kw else [])
        if tail == "markdown" and isinstance(kw.get("unsafe_allow_html"), ast.Constant) and kw["unsafe_allow_html"].value is True:
            return "html", a0
        if tail in ("render_template_string", "from_string") or d in ("jinja2.Template", "Template"):
            return "template", a0
        if tail in SEND_TAILS or d.startswith("stripe."):
            return "side-effect", []
        return None

    # -- per scope
    def scope(self, nodes: List[ast.AST], params: Dict[str, str], fn_name: str, fn_line: int, is_tool: bool) -> None:
        rel, res = self.rel, self.res
        taint: Dict[str, Dict[str, int]] = {p: {k: fn_line} for p, k in params.items()}
        assigns = sorted([n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor, ast.withitem, ast.NamedExpr))],
                         key=lambda n: getattr(n, "lineno", 0))
        for _ in range(3):                                      # flow-insensitive fixpoint, bounded
            for n in assigns:
                if isinstance(n, (ast.For, ast.AsyncFor)):
                    tgts, val = [n.target], n.iter
                elif isinstance(n, ast.withitem):
                    tgts, val = [n.optional_vars] if n.optional_vars is not None else [], n.context_expr
                elif isinstance(n, ast.Assign):
                    tgts, val = n.targets, n.value
                else:
                    tgts, val = [n.target], n.value
                if val is None:
                    continue
                ks = self.kinds(val, taint)
                if not ks:
                    continue
                for t in tgts:
                    for nm in ast.walk(t):
                        if isinstance(nm, ast.Name):
                            cur = taint.setdefault(nm.id, {})
                            for k, ln in ks.items():
                                cur.setdefault(k, ln)
        guarded = set()
        gate = None
        for n in nodes:
            if isinstance(n, ast.Compare) and isinstance(n.left, ast.Name) and any(isinstance(o, (ast.In, ast.NotIn)) for o in n.ops):
                r = n.comparators[0]
                if isinstance(r, (ast.Set, ast.List, ast.Tuple)) or ALLOW_RX.search(_dotted(r) or ""):
                    guarded.add(n.left.id)
            elif isinstance(n, ast.Call):
                d = _dotted(n.func)
                if d in ("re.fullmatch", "re.match") or d.endswith(".fullmatch"):
                    guarded |= {x.id for a in n.args for x in ast.walk(a) if isinstance(x, ast.Name)}
                if d and (GATE_RX.search(d.rsplit(".", 1)[-1]) or d == "input") and gate is None:
                    gate = n.lineno
        side = []
        for n in nodes:
            if not isinstance(n, ast.Call):
                continue
            d = _dotted(n.func)
            if self.model_call(n):
                res["surfaces"].append({"kind": "model-call", "file": rel, "line": n.lineno, "detail": d[:80]})
                if any(d == x or d.endswith("." + x) for x in DIRECT_CALLS) and not CAP_NAMES.search(ast.unparse(n)) \
                        and not any(k.arg is None for k in n.keywords):
                    self.finding("ai-no-output-cap", n.lineno, None, {"class": "model-call", "call": d[:80], "file": rel, "line": n.lineno},
                                 "no max_tokens/max_output_tokens style limit on this call; a long or repeated output costs money and time")
                self.prompts(n, taint, prompt_call=True)
            tail = d.rsplit(".", 1)[-1] if d else ""
            if tail in MCP_CALLS and "mcp" in self.sdks:
                res["surfaces"].append({"kind": MCP_CALLS[tail], "file": rel, "line": n.lineno, "detail": d[:80]})
            if tail in RETRIEVAL_TAILS or (tail in ("as_retriever", "query") and re.search(r"(?i)retriever|index|vector|store|engine", d)):
                res["surfaces"].append({"kind": "retrieval", "file": rel, "line": n.lineno, "detail": d[:80]})
            elif tail in INGEST_TAILS or (tail in LOADER_TAILS and re.search(r"Loader|Reader", d + (_src(n.func) if isinstance(n.func, ast.Attribute) else ""))):
                res["surfaces"].append({"kind": "ingestion", "file": rel, "line": n.lineno, "detail": d[:80]})
            if tail in SCHEMA_PARSERS and any("model-output" in self.kinds(a, taint) for a in n.args):
                res["surfaces"].append({"kind": "output-schema-parse", "file": rel, "line": n.lineno, "detail": d[:80]})
            elif d == "json.loads" and any("model-output" in self.kinds(a, taint) for a in n.args):
                res["surfaces"].append({"kind": "output-json-parse", "file": rel, "line": n.lineno, "detail": "json.loads without a schema"})
            if (d.startswith(("logging.", "logger.", "log.")) or d == "print") and any(
                    "model-output" in self.kinds(a, taint) or any(isinstance(x, ast.Name) and x.id in self.prompt_vars for x in ast.walk(a)) for a in n.args):
                res["surfaces"].append({"kind": "prompt-or-output-logging", "file": rel, "line": n.lineno, "detail": d[:80]})
            # dynamic dispatch chosen by the model
            sel = None
            if d == "getattr" and len(n.args) >= 2:
                sel = n.args[1]
            elif isinstance(n.func, ast.Subscript) and isinstance(n.func.value, ast.Call) and _dotted(n.func.value.func) in ("globals", "locals", "vars"):
                sel = n.func.slice
            elif isinstance(n.func, ast.Subscript):
                res["surfaces"].append({"kind": "tool-dispatch", "file": rel, "line": n.lineno, "detail": "registry lookup " + _src(n.func)})
            if sel is not None:
                ks = self.kinds(sel, taint)
                names = {x.id for x in ast.walk(sel) if isinstance(x, ast.Name)}
                if set(ks) & set(CONTROLLED) and not (names and names <= guarded):
                    k = next(x for x in CONTROLLED if x in ks)
                    self.finding("ai-dynamic-dispatch", n.lineno, {"kind": k, "file": rel, "line": ks[k], "expression": _src(sel)},
                                 {"class": "dynamic-dispatch", "call": _src(n), "file": rel, "line": n.lineno},
                                 "a function is looked up by a model-chosen name (getattr/globals) instead of a fixed registry or allow-list")
                res["surfaces"].append({"kind": "tool-dispatch", "file": rel, "line": n.lineno, "detail": "dynamic " + _src(n)})
            s = self.sink(n)
            if not s:
                continue
            cls, exprs = s
            side.append({"class": cls, "line": n.lineno, "call": d[:80]})
            if cls == "side-effect":
                continue
            if cls == "sql" and exprs and isinstance(exprs[0], ast.Constant):
                if re.match(r"(?is)\s*(insert|update|delete|drop|alter|create)\b", str(exprs[0].value)):
                    side[-1]["class"] = "db-write"
                continue                                        # constant SQL text: parameters are bound separately
            ks: Dict[str, int] = {}
            names = set()
            for e in exprs:
                ks.update(self.kinds(e, taint))
                names |= {x.id for x in ast.walk(e) if isinstance(x, ast.Name) and x.id in taint}
            hit = [k for k in CONTROLLED if k in ks]
            if not hit:
                continue
            flow = {"file": rel, "line": n.lineno, "sink": cls, "call": d[:80], "source": hit[0], "function": fn_name}
            if names and names <= guarded:
                flow["state"] = "allow-list check seen"
            elif gate is not None:
                flow["state"] = f"confirmation-like call at line {gate}"
            else:
                flow["state"] = "no control seen"
                self.finding(SINK_RULE[cls], n.lineno, {"kind": hit[0], "file": rel, "line": ks[hit[0]], "expression": ", ".join(sorted(names))[:80] or _src(exprs[0])},
                             {"class": cls, "call": d[:80], "file": rel, "line": n.lineno},
                             ("a tool argument chosen by the model" if hit[0] == "tool-argument" else "model output") + f" reaches {d} with no allow-list, "
                             "confirmation, encoding or binding seen in this function")
            res["output_flows"].append(flow)
        if is_tool:
            cred = [p for p in params if SECRET_NAME.search(p)]
            eff = [x for x in side if x["class"] not in ("fetch",) or x["call"].rsplit(".", 1)[-1] != "get"]
            res["tools"].append({"file": rel, "line": fn_line, "name": fn_name, "params": sorted(params)[:12], "side_effects": eff[:8],
                                 "confirmation_or_allowlist": gate is not None or bool(guarded & set(params)), "credential_params": cred,
                                 "gate_line": gate})
        for n in nodes:
            if isinstance(n, ast.While):
                body = [x for b in n.body for x in [b] + _own([b])]
                if not any(isinstance(x, ast.Call) and self.model_call(x) for x in body):
                    continue
                res["surfaces"].append({"kind": "agent-loop", "file": rel, "line": n.lineno, "detail": "while loop around a model call"})
                forever = isinstance(n.test, ast.Constant) and bool(n.test.value)
                bounded = any(isinstance(x, (ast.Name, ast.Attribute)) and BOUND_RX.search(_dotted(x) or "") for x in ast.walk(n.test)) or \
                    any(isinstance(x, ast.Compare) and any(isinstance(y, (ast.Name, ast.Attribute)) and BOUND_RX.search(_dotted(y) or "") for y in ast.walk(x)) for x in body)
                if forever and not bounded:
                    self.finding("ai-unbounded-loop", n.lineno, None, {"class": "agent-loop", "call": "while True", "file": rel, "line": n.lineno},
                                 "the loop calls the model with no visible step, turn or spend bound; a manipulated model can keep it running")
            elif isinstance(n, (ast.For, ast.AsyncFor)) and re.search(r"tool_calls|tool_use", _src(n.iter)):
                res["surfaces"].append({"kind": "agent-loop", "file": rel, "line": n.lineno, "detail": "iterates over model tool calls"})
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                tg = n.targets if isinstance(n, ast.Assign) else [n.target]
                if any(isinstance(t, ast.Name) and PROMPT_NAME.search(t.id) for t in tg) and isinstance(n.value, (ast.JoinedStr, ast.BinOp, ast.Call, ast.List, ast.Dict)) \
                        and not (isinstance(n.value, ast.Call) and self.model_call(n.value)):
                    self.prompt_vars |= {t.id for t in tg if isinstance(t, ast.Name)}
                    self.prompts(n.value, taint, line=n.lineno)

    def prompts(self, e, taint, prompt_call: bool = False, line: int = 0) -> None:
        if prompt_call:
            parts = [k.value for k in e.keywords if k.arg in PROMPT_KW] + list(e.args)
            line = e.lineno
        else:
            parts = [e]
        for p in parts:
            ks = self.kinds(p, taint)
            unt = sorted(k for k in ks if k in UNTRUSTED or k == "tool-argument")
            self.res["prompt_sites"].append({"file": self.rel, "line": getattr(p, "lineno", line), "untrusted_sources": unt,
                                             "variables": sorted({x.id for x in ast.walk(p) if isinstance(x, ast.Name)})[:10]})
            for why, ln in _secrets_in(p):
                self.finding("ai-secret-in-prompt", ln or line, {"kind": "credential", "file": self.rel, "line": ln or line, "expression": why},
                             {"class": "prompt", "call": "prompt text", "file": self.rel, "line": ln or line},
                             f"{why} is interpolated into prompt text; anything that can steer the reply, a log or a trace can read it (value never shown)")

    def finding(self, rule: str, line: int, source: Optional[Dict], sink: Dict, msg: str) -> None:
        _add(self.res, rule, self.rel, line, source, sink, msg, "python-ast")


def _interp(e) -> List[ast.AST]:
    """Sub-expressions that become part of the prompt TEXT (f-string values, + operands, .format/% arguments, a message dict's content)."""
    out = []
    for n in ast.walk(e):
        if isinstance(n, ast.FormattedValue):
            out.append(n.value)
        elif isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod)):
            out += [n.left, n.right]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format":
            out += list(n.args) + [k.value for k in n.keywords]
        elif isinstance(n, ast.Dict):
            out += [v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and k.value in ("content", "text", "system")]
    return out


def _secrets_in(e) -> List[tuple]:
    out = []
    for n in ast.walk(e):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            for fid, rx, _ in SS._FMT:
                m = rx.search(n.value)
                if m and not SS.PLACEHOLDER.search(m.group(1)):
                    out.append((f"a credential-shaped literal ({fid} format)", n.lineno))
                    break
    for x in _interp(e):
        for n in ast.walk(x):
            name = ""
            if isinstance(n, ast.Subscript) and _dotted(n.value) == "os.environ" and isinstance(n.slice, ast.Constant):
                name = "environment variable " + str(n.slice.value)
                key = str(n.slice.value)
            elif isinstance(n, ast.Call) and _dotted(n.func) in ("os.getenv", "os.environ.get") and n.args and isinstance(n.args[0], ast.Constant):
                key = str(n.args[0].value)
                name = "environment variable " + key
            elif isinstance(n, (ast.Name, ast.Attribute)):
                key = (_dotted(n) or "").rsplit(".", 1)[-1]
                name = "credential-named value " + (_dotted(n) or "")[:60]
            else:
                continue
            if SECRET_NAME.search(key):
                out.append((name, getattr(n, "lineno", 0)))
    seen, uniq = set(), []
    for w, ln in out:
        if (w, ln) not in seen:
            seen.add((w, ln))
            uniq.append((w, ln))
    return uniq


def _add(res: Dict, rule: str, rel: str, line: int, source: Optional[Dict], sink: Dict, msg: str, basis: str) -> None:
    cwe, owasp, sev, kind, en, ar = RULES[rule]
    cid = _id(rule, rel, line, (source or {}).get("line"), sink.get("call"))
    if any(c["id"] == cid for c in res["candidates"]):
        return
    res["candidates"].append({"id": cid, "rule_id": rule, "kind": kind, "verdict": "needs_validation", "file": rel, "line": line, "cwe": cwe,
                              "owasp_llm": list(owasp), "severity": sev, "title": en, "title_ar": ar, "message": msg, "source": source, "sink": sink,
                              "evidence": (f"{source['kind']} at {source['file']}:{source['line']} -> {sink['class']} at {sink['file']}:{sink['line']}"
                                           if source else f"{sink['class']} at {sink['file']}:{sink['line']}"),
                              "basis": basis, "confirmed": False})


def _python(rel: str, text: str, res: Dict) -> None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        res["limitations"].append(f"{rel}: not parsed (syntax error); its AI surfaces are unexamined")
        return
    sdks = _sdk_py(tree)
    if not sdks:
        return
    res["sdks"].setdefault(rel, sdks)
    pf = _PyFile(rel, tree, sdks, res)
    fns = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    toolish = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                _deco_tail(d) in TOOL_DECOS or _dotted(d.func if isinstance(d, ast.Call) else d).endswith(".tool") for d in n.decorator_list):
            toolish.add(n)
        elif isinstance(n, ast.ClassDef) and any("Tool" in _dotted(b) for b in n.bases):
            toolish |= {m for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in ("_run", "_arun", "run", "invoke")}
        elif isinstance(n, ast.Call):
            for k in n.keywords:
                if k.arg in ("tools", "functions") and isinstance(k.value, (ast.List, ast.Tuple)):
                    pf.tools.update({e.id: n.lineno for e in k.value.elts if isinstance(e, ast.Name)})
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict) and any(isinstance(t, ast.Name) and re.search(r"(?i)tool|function|handler|dispatch", t.id) for t in n.targets):
            pf.tools.update({v.id: n.lineno for v in n.value.values if isinstance(v, ast.Name)})
    toolish |= {f for f in fns if f.name in pf.tools}
    pf.tools.update({f.name: f.lineno for f in toolish})
    for f in fns:
        a = f.args
        names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + ([a.vararg.arg] if a.vararg else []) + ([a.kwarg.arg] if a.kwarg else [])
        names = [x for x in names if x not in SKIP_PARAMS]
        is_tool = f in toolish
        route = any(_deco_tail(d) in ROUTE_TAILS and re.match(r"(?i)(app|router|bp|api|blueprint)\b", _dotted(d.func if isinstance(d, ast.Call) else d)) for d in f.decorator_list)
        params = {x: "tool-argument" for x in names} if is_tool else ({x: "user-input" for x in names} if route else {})
        if is_tool:
            res["surfaces"].append({"kind": "tool-definition", "file": rel, "line": f.lineno, "detail": f.name})
        pf.scope(_own(f), params, f.name, f.lineno, is_tool)
    mod = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    pf.scope(_own(mod), {}, "<module>", 1, False)


# ------------------------------------------------------------------------------------------------------------------------- javascript / typescript
JS_SDK = re.compile(r"""(?:\bfrom\s+|\brequire\(\s*|\bimport\(\s*)['"](openai|@anthropic-ai/sdk|@google/genai|@google/generative-ai|langchain[\w/-]*|@langchain/[\w/-]+|"""
                    r"""llamaindex[\w/-]*|ai|@ai-sdk/[\w-]+|@modelcontextprotocol/sdk[\w/.-]*)['"]""")
JS_MODEL = re.compile(r"\.(?:chat\.completions\.create|completions\.create|responses\.create|messages\.create|generateContent)\s*\(|"
                      r"\b(?:generateText|streamText|generateObject|streamObject)\s*\(|\b\w*(?:llm|model|chain|agent|graph)\w*\.invoke\s*\(", re.I)
JS_DIRECT = re.compile(r"\.(?:chat\.completions\.create|completions\.create|responses\.create|generateContent)\s*\(|\b(?:generateText|streamText)\s*\(")
JS_CAP = re.compile(r"max_tokens|max_completion_tokens|maxTokens|maxOutputTokens|max_output_tokens|maxCompletionTokens")
JS_TOOL = re.compile(r"\btool\s*\(\s*\{|\.(?:tool|registerTool)\s*\(\s*['\"`]|\bnew\s+(?:DynamicStructuredTool|DynamicTool)\s*\(|\btool\s*\(\s*async\b")
JS_PARAMS = re.compile(r"async\s*\(\s*\{([^}]*)\}|async\s*\(\s*([A-Za-z_$][\w$]*)|execute\s*\(\s*\{([^}]*)\}|func\s*:\s*async\s*\(\s*([A-Za-z_$][\w$]*)")
JS_SAN = re.compile(r"DOMPurify\.sanitize\s*\(|\bescape\w*\s*\(|encodeURIComponent\s*\(|\bparseInt\s*\(|\bNumber\s*\(|\.(?:safeParse|parse)\s*\(")
JS_GATE = re.compile(r"\b(?:confirm\w*|approv\w*|needsApproval|requireApproval|askUser|humanInTheLoop)\b|\bALLOW\w*\s*\.\s*(?:includes|has)\s*\(|\ballow[Ll]ist\b")
JS_SRC = [("user-input", JS.SOURCE), ("retrieved-document", re.compile(r"\bsimilaritySearch\w*\s*\(|\bgetRelevantDocuments\s*\(|\bretriever\.invoke\s*\(|\.asRetriever\s*\(|\bqueryEngine\.query\s*\(")),
          ("web-page", re.compile(r"\bfetch\s*\(|\.text\s*\(\s*\)|\baxios\.get\s*\(")), ("file", re.compile(r"\breadFile(?:Sync)?\s*\(")),
          ("email", re.compile(r"\bsimpleParser\s*\(|\bimap\w*\.|\bgmail\.users\.messages\b")), ("tool-result", re.compile(r"\bcallTool\s*\(|\btools\[[^\]]+\]\s*\("))]
JS_PROMPT = re.compile(r"\brole\s*:\s*['\"](?:system|user|developer)['\"]|\b(?:system|prompt|instructions|content)\s*:\s*[`'\"\w]")
JS_ENV_SECRET = re.compile(r"(?:\$\{[^}]*|\+\s*)process\.env\.([A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)")
JS_DISPATCH = re.compile(r"\b(?:globalThis|window|global|this|module\.exports)\s*\[\s*([^\]]+)\]\s*\(")
JS_SINKS = [(c, rx) for c, rx in JS.SINKS if c in ("command-exec", "code-exec", "sql", "filesystem", "outbound-http", "client-xss")]
JS_CLASS = {"command-exec": "command", "code-exec": "code", "sql": "sql", "filesystem": "path", "outbound-http": "fetch", "client-xss": "html"}
JS_FS_WRITE = re.compile(r"\b(?:writeFile|writeFileSync|unlink|rm|appendFile|appendFileSync)\s*\(")
JS_RAG = re.compile(r"\b(?:similaritySearch\w*|getRelevantDocuments|asRetriever|addDocuments|fromDocuments|upsert)\s*\(|\bnew\s+\w*(?:Loader|Reader)\s*\(")
JS_FOR_OF = re.compile(r"\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s+of\s+([^)]+)\)")
JS_MCP = re.compile(r"\bnew\s+(McpServer|Server|Client)\s*\(")


def _js_names(decl: str) -> List[str]:
    out = []
    for part in decl.split(","):
        part = part.strip().split("=")[0].strip()
        if ":" in part:
            part = part.split(":", 1)[1].strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", part or ""):
            out.append(part)
    return out


def _js_range(lines: List[str], i: int, cap: int = 300) -> int:
    depth, opened = 0, False
    for j in range(i, min(len(lines), i + cap)):
        for ch in lines[j]:
            if ch in "({":
                depth += 1
                opened = True
            elif ch in ")}":
                depth -= 1
        if opened and depth <= 0:
            return j
    return min(len(lines), i + cap) - 1


def _javascript(rel: str, text: str, res: Dict) -> None:
    clean = JS._strip_comments(text)
    sdks = sorted({m.group(1) for m in JS_SDK.finditer(clean)})
    if not sdks:
        return
    res["sdks"].setdefault(rel, sdks)
    lines = clean.splitlines()
    if any(len(ln) > JS.MINIFIED_LINE for ln in lines):
        res["limitations"].append(f"{rel}: minified or generated line; AI surfaces not examined")
        return
    taint: Dict[str, Dict[str, int]] = {}
    tool_ranges = []
    for i, ln in enumerate(lines):
        if JS_TOOL.search(ln):
            end = _js_range(lines, i)
            body = "\n".join(lines[i:end + 1])
            ps = []
            for m in JS_PARAMS.finditer(body):
                ps += _js_names(m.group(1) or m.group(3) or "") + [x for x in (m.group(2), m.group(4)) if x]
            ps = [p for p in ps if p not in ("ctx", "context", "extra", "options")]
            gate = bool(JS_GATE.search(body))
            tool_ranges.append((i, end, ps, gate))
            res["surfaces"].append({"kind": "tool-definition", "file": rel, "line": i + 1, "detail": ln.strip()[:80]})
    for _ in range(3):
        for i, ln in enumerate(lines):
            m = JS_FOR_OF.search(ln) or JS.ASSIGN.search(ln) or re.search(r"^\s*([A-Za-z_$][\w$]*)\s*=\s*([^=;][^;]*)", ln)
            if not m:
                continue
            if m.re is JS_FOR_OF:
                names, rhs = _js_names(m.group(1).strip("{} ")), m.group(2)
            elif m.re is JS.ASSIGN:
                names, rhs = (_js_names(m.group(1)) if m.group(1) else [m.group(2)]), m.group(3)
            else:
                names, rhs = [m.group(1)], m.group(2)
            ks: Dict[str, int] = {}
            if JS_MODEL.search(rhs):
                ks["model-output"] = i + 1
            for k, rx in JS_SRC:
                if rx.search(rhs):
                    ks.setdefault(k, i + 1)
            if not JS_SAN.search(rhs):
                for nm, kk in list(taint.items()):
                    if re.search(r"(?<![\w$.])" + re.escape(nm) + r"\b", rhs):
                        for k, l0 in kk.items():
                            ks.setdefault(k, l0)
            for nm in names:
                cur = taint.setdefault(nm, {})
                for k, l0 in ks.items():
                    cur.setdefault(k, l0)
    taint = {k: v for k, v in taint.items() if v}
    guarded = {nm for nm in taint for ln in lines if re.search(r"\b(?:ALLOW\w*|allow\w*)\s*\.\s*(?:includes|has)\s*\(\s*" + re.escape(nm) + r"\b", ln)}

    def at(i):
        loc = dict(taint)
        gate = False
        for s, e, ps, g in tool_ranges:
            if s <= i <= e:
                loc.update({p: {"tool-argument": s + 1} for p in ps})
                gate = gate or g
        return loc, gate
    for i, ln in enumerate(lines):
        n = i + 1
        if JS_MODEL.search(ln):
            res["surfaces"].append({"kind": "model-call", "file": rel, "line": n, "detail": ln.strip()[:80]})
            if JS_DIRECT.search(ln) and not JS_CAP.search("\n".join(lines[i:_js_range(lines, i, 40) + 1])):
                _add(res, "ai-no-output-cap", rel, n, None, {"class": "model-call", "call": JS_DIRECT.search(ln).group(0)[:60], "file": rel, "line": n},
                     "no maxTokens/max_tokens style limit on this call; a long or repeated output costs money and time", "lexical")
        if JS_RAG.search(ln):
            res["surfaces"].append({"kind": "retrieval" if re.search(r"similarity|Relevant|Retriever", ln) else "ingestion", "file": rel, "line": n, "detail": ln.strip()[:80]})
        m = JS_MCP.search(ln)
        if m and "modelcontextprotocol" in " ".join(sdks):
            res["surfaces"].append({"kind": "mcp-server" if m.group(1) != "Client" else "mcp-client", "file": rel, "line": n, "detail": ln.strip()[:80]})
        if re.search(r"\btools\s*\[[^\]]+\]\s*\(", ln):
            res["surfaces"].append({"kind": "tool-dispatch", "file": rel, "line": n, "detail": "registry lookup"})
        if re.search(r"\bwhile\s*\(\s*true\s*\)", ln):
            end = _js_range(lines, i, 120)
            body = "\n".join(lines[i:end + 1])
            if JS_MODEL.search(body):
                res["surfaces"].append({"kind": "agent-loop", "file": rel, "line": n, "detail": "while (true) around a model call"})
                if not re.search(r"(?i)\b\w*(?:max|limit|step|iter|turn|round|budget|attempt)\w*\s*(?:[<>]=?|===?)", body):
                    _add(res, "ai-unbounded-loop", rel, n, None, {"class": "agent-loop", "call": "while (true)", "file": rel, "line": n},
                         "the loop calls the model with no visible step, turn or spend bound; a manipulated model can keep it running", "lexical")
        loc, gate = at(i)
        if JS_PROMPT.search(ln):
            ma = JS.ASSIGN.search(ln)
            rhs = ma.group(3) if ma else ln                     # the variable being assigned is not a source of its own prompt
            unt = sorted({k for nm, kk in loc.items() if re.search(r"(?<![\w$.])" + re.escape(nm) + r"\b", rhs) for k in kk}
                         | {k for k, rx in JS_SRC[:1] if rx.search(rhs)})
            res["prompt_sites"].append({"file": rel, "line": n, "untrusted_sources": unt, "variables": []})
            for me in JS_ENV_SECRET.finditer(ln):
                _add(res, "ai-secret-in-prompt", rel, n, {"kind": "credential", "file": rel, "line": n, "expression": "environment variable " + me.group(1)},
                     {"class": "prompt", "call": "prompt text", "file": rel, "line": n},
                     f"environment variable {me.group(1)} is interpolated into prompt text (value never shown)", "lexical")
            for fid, rx, _ in SS._FMT:
                mm = rx.search(ln)
                if mm and not SS.PLACEHOLDER.search(mm.group(1)):
                    _add(res, "ai-secret-in-prompt", rel, n, {"kind": "credential", "file": rel, "line": n, "expression": f"a credential-shaped literal ({fid} format)"},
                         {"class": "prompt", "call": "prompt text", "file": rel, "line": n}, f"a credential-shaped literal ({fid} format) is in prompt text (value never shown)", "lexical")
                    break
        if re.search(r"\bconsole\.(?:log|info|debug)\s*\(", ln) and any(
                "model-output" in kk and re.search(r"(?<![\w$.])" + re.escape(nm) + r"\b", ln) for nm, kk in loc.items()):
            res["surfaces"].append({"kind": "prompt-or-output-logging", "file": rel, "line": n, "detail": ln.strip()[:80]})
        md = JS_DISPATCH.search(ln)
        if md:
            hit = [(nm, kk) for nm, kk in loc.items() if re.search(r"(?<![\w$.])" + re.escape(nm) + r"\b", md.group(1)) and set(kk) & set(CONTROLLED)]
            if hit and not all(nm in guarded for nm, _ in hit):
                k = next(x for x in CONTROLLED if x in hit[0][1])
                _add(res, "ai-dynamic-dispatch", rel, n, {"kind": k, "file": rel, "line": hit[0][1][k], "expression": hit[0][0]},
                     {"class": "dynamic-dispatch", "call": md.group(0)[:60], "file": rel, "line": n},
                     "a function is looked up by a model-chosen name instead of a fixed registry or allow-list", "lexical")
        for scls, rx in JS_SINKS:
            ms = rx.search(ln)
            if not ms or (scls == "filesystem" and not JS_FS_WRITE.search(ln)):
                continue
            after = ln[ms.start():]
            if scls == "sql":
                hits = [(nm, kk) for nm, kk in loc.items() if re.search(r"\$\{[^}]*(?<![\w$.])" + re.escape(nm) + r"\b|\+\s*" + re.escape(nm) + r"\b", after)]
            else:
                hits = [(nm, kk) for nm, kk in loc.items() if re.search(r"(?<![\w$.])" + re.escape(nm) + r"\b", after)]
            hits = [(nm, kk) for nm, kk in hits if set(kk) & set(CONTROLLED)]
            if not hits:
                continue
            cls = JS_CLASS[scls]
            src = next(x for x in CONTROLLED if any(x in kk for _, kk in hits))
            names = {nm for nm, _ in hits}
            flow = {"file": rel, "line": n, "sink": cls, "call": ms.group(0)[:60], "source": src, "function": ""}
            sanitized = cls in ("html", "fetch", "path") and JS_SAN.search(after)
            if names <= guarded:
                flow["state"] = "allow-list check seen"
            elif gate:
                flow["state"] = "confirmation or allow-list in the tool body"
            elif sanitized:
                flow["state"] = "sanitiser or encoder on the sink line"
            else:
                flow["state"] = "no control seen"
                l0 = next(kk[src] for _, kk in hits if src in kk)
                _add(res, SINK_RULE[cls], rel, n, {"kind": src, "file": rel, "line": l0, "expression": ", ".join(sorted(names))[:80]},
                     {"class": cls, "call": ms.group(0)[:60], "file": rel, "line": n},
                     ("a tool argument chosen by the model" if src == "tool-argument" else "model output") +
                     f" reaches {ms.group(0).strip()[:40]} with no allow-list, confirmation, encoding or binding seen", "lexical")
            res["output_flows"].append(flow)
    for s, e, ps, g in tool_ranges:
        body = "\n".join(lines[s:e + 1])
        eff = [{"class": JS_CLASS[c], "line": s + 1, "call": rx.search(body).group(0)[:40]} for c, rx in JS_SINKS if rx.search(body)
               and (c != "filesystem" or JS_FS_WRITE.search(body))]
        eff += [{"class": "side-effect", "line": s + 1, "call": "send/pay"}] if re.search(r"\b(?:sendMail|sendEmail|send_message|charges?\.create|transfers?\.create|refunds?\.create)\b", body) else []
        res["tools"].append({"file": rel, "line": s + 1, "name": "", "params": ps[:12], "side_effects": eff[:8], "confirmation_or_allowlist": g,
                             "credential_params": [p for p in ps if SECRET_NAME.search(p)], "gate_line": None})


# ------------------------------------------------------------------------------------------------------------------------- analysis and units
def analyze(root: str, files: List[str]) -> Dict:
    res = {"schema": SCHEMA, "level": LEVEL, "sdks": {}, "surfaces": [], "tools": [], "prompt_sites": [], "output_flows": [], "candidates": [],
           "limitations": [], "owasp_llm_reference": OWASP_LLM_REF}
    for rel in files:
        ext = os.path.splitext(rel)[1].lower()
        if ext != ".py" and ext not in JS.EXT or any(s in rel.split("/") for s in SKIP_SEGS):
            continue
        try:
            with _io.open_regular(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_BYTES + 1)
        except OSError:
            continue
        if len(text) > MAX_BYTES:
            res["limitations"].append(f"{rel}: over {MAX_BYTES} bytes; AI surfaces not examined")
            continue
        (_python if ext == ".py" else _javascript)(rel, text, res)
    for k in ("surfaces", "prompt_sites", "output_flows", "tools", "candidates"):
        if len(res[k]) > CAP:
            res["limitations"].append(f"{k}: {len(res[k]) - CAP} item(s) over the cap of {CAP} not kept")
            res[k] = res[k][:CAP]
    res["counts"] = {"files": len(res["sdks"]), "surfaces": len(res["surfaces"]), "tools": len(res["tools"]),
                     "candidates": sum(1 for c in res["candidates"] if c["kind"] == "vulnerability"),
                     "hardening": sum(1 for c in res["candidates"] if c["kind"] == "hardening")}
    if res["sdks"]:
        res["limitations"].append("AI analysis is single-file and heuristic: data passed between files, through containers or via framework callbacks is "
                                  "not followed; a confirmation enforced outside the function is not seen; a missing item is not evidence of safety")
    return res


def _sub(rel: str) -> str:
    return rel.split("/")[0] if "/" in rel else "(root)"


def review_units(ai: Dict) -> List[Dict]:
    """Unit specs (attack class, subsystem, files, context) per subsystem and AI attack class. Deterministic and capped by the caller."""
    by: Dict[str, Dict[str, List]] = {}

    def put(cls, rel, ev):
        by.setdefault(_sub(rel), {}).setdefault(cls, []).append((rel, ev))
    caps = {}
    for t in ai.get("tools", []):
        caps.setdefault(_sub(t["file"]), []).append(t["file"])
    for f in ai.get("output_flows", []):
        caps.setdefault(_sub(f["file"]), []).append(f["file"])
    for s in ai.get("surfaces", []):
        k, rel = s["kind"], s["file"]
        if k in ("tool-definition", "tool-dispatch", "agent-loop", "mcp-server", "mcp-client"):
            put("ai-tool-authorization", rel, s)
            if k != "tool-definition":
                caps.setdefault(_sub(rel), []).append(rel)
        elif k in ("retrieval", "ingestion"):
            put("ai-rag-retrieval", rel, s)
        elif k == "prompt-or-output-logging":
            put("ai-sensitive-data", rel, s)
        elif k in ("output-json-parse", "output-schema-parse"):
            put("ai-output-handling", rel, s)
    for p in ai.get("prompt_sites", []):
        if p["untrusted_sources"]:
            put("ai-prompt-injection", p["file"], {"kind": "prompt-site", "file": p["file"], "line": p["line"], "detail": "untrusted: " + ", ".join(p["untrusted_sources"])})
    for f in ai.get("output_flows", []):
        put("ai-tool-authorization" if f["source"] == "tool-argument" else "ai-output-handling", f["file"],
            {"kind": "output-flow", "file": f["file"], "line": f["line"], "detail": f"{f['source']} -> {f['sink']} ({f['call']}); {f['state']}"})
    for t in ai.get("tools", []):
        if t["side_effects"] and not t["confirmation_or_allowlist"]:
            put("ai-tool-authorization", t["file"], {"kind": "side-effect-tool-without-gate", "file": t["file"], "line": t["line"],
                                                     "detail": f"{t['name'] or 'tool'}: " + ", ".join(sorted({e['class'] for e in t['side_effects']}))})
        if t["credential_params"]:
            put("ai-sensitive-data", t["file"], {"kind": "credential-tool-parameter", "file": t["file"], "line": t["line"], "detail": ", ".join(t["credential_params"])})
    for c in ai.get("candidates", []):
        put(RULE_UNIT.get(c["rule_id"]) or ("ai-tool-authorization" if (c.get("source") or {}).get("kind") == "tool-argument" else "ai-output-handling"),
            c["file"], {"kind": "candidate", "id": c["id"], "file": c["file"], "line": c["line"], "detail": c["rule_id"]})
    out = []
    for sub in sorted(by):
        for cls in sorted(by[sub]):
            items = by[sub][cls]
            files = {rel for rel, _ in items}
            if cls == "ai-prompt-injection":
                files |= set(caps.get(sub, []))                  # pair the untrusted sources with the capabilities they could reach
            ids = sorted({ev["id"] for _, ev in items if ev.get("id")})
            cands = [c for c in ai.get("candidates", []) if c["id"] in ids]
            owasp, cwes, tb, guide = UNIT_CLASSES[cls]
            ctx = {"basis": LEVEL, "evidence": [ev for _, ev in items if ev["kind"] != "candidate"][:25], "capabilities": sorted(set(caps.get(sub, [])))[:20],
                   "deterministic_candidates": [{k: c[k] for k in ("id", "rule_id", "kind", "file", "line", "cwe", "severity", "owasp_llm", "evidence")} for c in cands][:20],
                   "owasp_llm": [f"{x} {OWASP_LLM[x]}" for x in owasp], "cwes": list(cwes), "guidance": guide[:GUIDANCE_CAP],
                   "rule": "deterministic candidates are needs_validation leads; kind hardening is a missing optional limit, not a vulnerability; "
                           "an allow-list or confirmation found by name must be read, not assumed to work"}
            out.append({"attack_class": cls, "subsystem": sub, "files": sorted(files), "trust_boundary": tb, "lead_refs": ids, "pass_context": ctx})
    return out
