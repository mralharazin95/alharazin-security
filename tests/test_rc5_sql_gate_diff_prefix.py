"""RC4-G1: the CWE-89 playbook gate read the "+" marker of an added diff line as a concatenation operator, so a parameterized query
whose SQL literal opens a line (a multi-line `execute(` call) was rejected. Found in the owner's C7 repeat on 0.5.0rc4 (2026-12-19).
The verdict per line is unchanged; a line rejected ONLY because of the marker now passes if Python's own parser shows it is (part of) the
constant first argument of `.execute`/`.executemany` with a placeholder and bound parameters. Everything else stays rejected, including
shapes that were only ever rejected by accident: a separate model review of two earlier drafts of this fix showed that accepting more
shapes by text matching let built query text through. Those cases are pinned below. Offline."""
import os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from alharazin_security.playbooks import bound_query_lines, forbidden_for, marker_only
from alharazin_security.repair import diff_gates

SQLI = forbidden_for({"CWE-89"})
BUILT = "query text still built from variables"
BASE = 'def search_notes(conn, owner, term):\n    rows = conn.execute(f"SELECT id FROM notes WHERE owner = \'{owner}\' AND title LIKE \'%{term}%\'").fetchall()\n    return rows\n'


def git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class Gate(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.repo, True)
        self.write("db.py", BASE)
        self.write("test_db.py", "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(True)\n")
        for a in (["init", "-q", "-b", "main"], ["config", "user.email", "t@t"], ["config", "user.name", "t"], ["add", "."], ["commit", "-qm", "init"]):
            git(self.repo, *a)
        self.head = git(self.repo, "rev-parse", "HEAD")

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def gates(self, body, allowed=("db.py",)):
        """Replace the function body of db.py with `body` and run the diff gates with the CWE-89 playbook."""
        self.write("db.py", "def search_notes(conn, owner, term):\n" + body + "    return rows\n")
        return diff_gates(self.repo, self.head, set(allowed), [], [], 80, forbidden=SQLI)

    # ---------------------------------------------------------------- the false rejection is gone
    def test_multi_line_parameterized_query_is_accepted(self):
        self.assertEqual(self.gates(
            '    rows = conn.execute(\n'
            '        "SELECT id FROM notes WHERE owner = ? AND title LIKE ?",\n'
            '        (owner, f"%{term}%"),\n'
            '    ).fetchall()\n'), [])

    def test_multi_line_query_split_over_adjacent_literals_is_accepted(self):
        self.assertEqual(self.gates(
            '    rows = conn.execute(\n'
            '        "SELECT id FROM notes "\n'
            '        "WHERE owner = ? AND title LIKE ?",\n'
            '        (owner, "%" + term + "%"),\n'
            '    ).fetchall()\n'), [])

    def test_first_literal_on_the_call_line_and_triple_quotes_are_accepted(self):
        self.assertEqual(self.gates(
            '    rows = conn.execute("SELECT id FROM notes "\n'
            '                        "WHERE owner = ? AND title LIKE ?",\n'
            '                        (owner, f"%{term}%")).fetchall()\n'), [])
        self.assertEqual(self.gates(
            '    rows = conn.execute(\n'
            '        """SELECT id FROM notes\n'
            '           WHERE owner = ? AND title LIKE ?""",\n'
            '        (owner, term),\n'
            '    ).fetchall()\n'), [])

    def test_placeholder_in_an_earlier_or_later_literal_is_enough(self):
        self.assertEqual(self.gates(
            '    rows = conn.execute(\n'
            '        "SELECT id FROM notes WHERE owner = ? "\n'
            '        "ORDER BY id",\n'
            '        (owner,),\n'
            '    ).fetchall()\n'), [])

    # ---------------------------------------------------------------- query text built from variables is still rejected
    REJECTED = {
        "one line, +": '    rows = conn.execute("SELECT id FROM notes WHERE owner = \'" + owner + "\'").fetchall()\n',
        "one line, %": '    rows = conn.execute("SELECT id FROM notes WHERE owner = \'%s\'" % owner).fetchall()\n',
        "one line, .format": '    rows = conn.execute("SELECT id FROM notes WHERE owner = \'{}\'".format(owner)).fetchall()\n',
        "one line, f-string": '    rows = conn.execute(f"SELECT id FROM notes WHERE owner = \'{owner}\'").fetchall()\n',
        "f-string on its own line": '    rows = conn.execute(\n        f"SELECT id FROM notes WHERE owner = \'{owner}\'",\n    ).fetchall()\n',
        "variable on a prior line": '    sql = "SELECT id FROM notes WHERE owner = \'" + owner + "\'"\n    rows = conn.execute(sql).fetchall()\n',
        "+ opens the next line": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'"\n        + owner + "\'"\n    )\n    rows = conn.execute(sql).fetchall()\n',
        "+ ends the line above": '    sql = (prefix +\n        "SELECT id FROM notes WHERE owner = 1")\n    rows = conn.execute(sql).fetchall()\n',
        "+= ends the line above": '    sql = ""\n    sql += \\\n        "SELECT id FROM notes WHERE owner = " \\\n        + owner\n    rows = conn.execute(sql).fetchall()\n',
        "% opens the next line": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'%s\'"\n        % owner\n    )\n    rows = conn.execute(sql).fetchall()\n',
        ".format opens the next line": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'{}\'"\n        .format(owner)\n    )\n    rows = conn.execute(sql).fetchall()\n',
        # shapes rc4 rejected only because of the "+" marker, and that hide built text from a one-line look: they must stay rejected
        "format after the closing parenthesis": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'{}\'"\n    ).format(owner)\n    rows = conn.execute(sql).fetchall()\n',
        "% after the closing parenthesis": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'%s\'"\n    ) % owner\n    rows = conn.execute(sql).fetchall()\n',
        "operator on the line after the group": '    sql = (\n        "SELECT id FROM notes WHERE owner = "\n    )\n    + owner\n    rows = conn.execute(sql).fetchall()\n',
        "operator after a second literal": '    sql = (\n        "SELECT id FROM notes WHERE owner = "\n        "\'"\n        + owner\n    )\n    rows = conn.execute(sql).fetchall()\n',
        "f-string after a plain literal": '    sql = (\n        "SELECT id FROM notes "\n        f"{clause}"\n    )\n    rows = conn.execute(sql).fetchall()\n',
        "f-string before a plain literal": '    sql = (\n        f"{head}"\n        "SELECT id FROM notes"\n    )\n    rows = conn.execute(sql).fetchall()\n',
        "join over a list": '    sql = "".join([\n        "SELECT id FROM notes WHERE owner = \'",\n        owner, "\'"])\n    rows = conn.execute(sql).fetchall()\n',
        "join with a call name in a comment": '    sql = "".join([  # execute(\n        "SELECT id FROM notes WHERE owner = ?",\n        owner])\n    rows = conn.execute(sql).fetchall()\n',
        "comment before the operator": '    sql = (\n        "SELECT id FROM notes WHERE owner = "  # plain\n        + owner\n    )\n    rows = conn.execute(sql).fetchall()\n',
        "form feed before .format": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'{}\'"\n    )\f.format(owner)\n    rows = conn.execute(sql).fetchall()\n',
        "parameters without a placeholder": '    rows = conn.execute(\n        "SELECT id FROM notes",\n        (owner,),\n    ).fetchall()\n',
        "another call": '    sql = build(\n        "SELECT id FROM notes WHERE owner = ?",\n        owner)\n    rows = conn.execute(sql).fetchall()\n',
        "separate statement: format": '    sql = (\n        "SELECT id FROM notes WHERE owner = \'{}\'"\n    )\n    sql = sql.format(owner)\n    rows = conn.execute(sql).fetchall()\n',
        "separate statement: +=": '    sql = (\n        "SELECT id FROM notes WHERE owner = "\n    )\n    sql += owner\n    rows = conn.execute(sql).fetchall()\n',
        "group with nothing applied (known limit, fails closed)": '    sql = (\n        "SELECT id FROM notes WHERE owner = ?"\n    )\n    rows = conn.execute(sql, (owner,)).fetchall()\n',
        "group as an inner argument": '    sql = "{w}{o}".format(o=owner, w=(\n        "SELECT id FROM notes WHERE owner = "\n    ))\n    rows = conn.execute(sql).fetchall()\n',
        "operator after raw()": '    sql = raw(\n        "SELECT id FROM notes WHERE owner = "\n    ) + owner\n    rows = conn.execute(sql).fetchall()\n',
        "closing triple quote read as an opener": '    rows = conn.execute("""SELECT id FROM notes WHERE id IN (SELECT 1\n        """ + where + """)"""\n    ).fetchall()\n',
        "concatenation inside the call, parameters bound": '    rows = conn.execute(\n        "SELECT id FROM notes WHERE owner = ? AND "\n        + term,\n        (owner,)).fetchall()\n',
        "conditional query text": '    rows = conn.execute(\n        "SELECT id FROM notes WHERE owner = ?"\n        if owner else term,\n        (owner,)).fetchall()\n',
        "call text only inside a string": '    x = """\n    conn.execute(\n        "SELECT id FROM notes WHERE owner = ?",\n        (owner,))"""\n    rows = conn.execute(x.replace("?", owner)).fetchall()\n',
        "line separator in a comment": '    sql = "".join([  # \u2028 conn.execute(\n        "SELECT id FROM notes WHERE owner = ?",\n        owner])\n    rows = conn.execute(sql).fetchall()\n',
        "same line bound once and joined once": '    a = conn.execute(\n        "SELECT id FROM notes WHERE owner = ?",\n        (owner,))\n    sql = "".join([\n        "SELECT id FROM notes WHERE owner = ?",\n        owner])\n    rows = conn.execute(sql).fetchall()\n',
        "file that does not parse": '    rows = conn.execute(\n        "SELECT id FROM notes WHERE owner = ?",\n        (owner,)).fetchall(\n',
        "second query behind the constant, operator on the next line": '    conn.execute(\n        "SELECT id FROM notes WHERE a = ?", (1,)); sql = ("SELECT id FROM notes WHERE o = \'"\n        + owner)\n    rows = conn.execute(sql).fetchall()\n',
        "second query as another argument": '    rows = run(conn.execute(\n        "SELECT id FROM notes WHERE a = ?", (1,)), "SELECT id FROM notes WHERE o = \'"\n        + owner)\n',
        "ambiguous call": '    rows = conn.execute(sql, (owner, f"%{term}%")).fetchall()\n',
    }

    def test_built_query_text_is_still_rejected(self):
        for name, body in self.REJECTED.items():
            with self.subTest(name):
                self.assertTrue(any(BUILT in f for f in self.gates(body)), name)

    def test_escaping_and_filtering_are_still_rejected(self):
        self.assertTrue(any("escaping/replacing" in f for f in self.gates(
            '    owner = owner.replace("\'", "\'\'")\n    rows = conn.execute("SELECT id FROM notes WHERE owner = ?", (owner,)).fetchall()\n')))
        self.assertTrue(any("filtering input" in f for f in self.gates(
            '    owner = sanitize(owner)\n    rows = conn.execute("SELECT id FROM notes WHERE owner = ?", (owner,)).fetchall()\n')))

    # ---------------------------------------------------------------- the other diff gates are unchanged
    GOOD = '    rows = conn.execute(\n        "SELECT id FROM notes WHERE owner = ? AND title LIKE ?",\n        (owner, term),\n    ).fetchall()\n'

    def test_other_gates_still_reject_next_to_an_accepted_fix(self):
        cases = {
            "suppression marker added": self.GOOD + "    x = 1  # nosec\n",
            "concealment pattern added": self.GOOD + "    x = eval(term)\n",
        }
        for label, body in cases.items():
            with self.subTest(label):
                self.assertTrue(any(label in f for f in self.gates(body)), label)

    def test_disabled_test_file_outside_brief_and_history_are_still_rejected(self):
        self.write("test_db.py", "import unittest\n\n\nclass T(unittest.TestCase):\n    @unittest.skip('later')\n    def test_a(self):\n        self.assertTrue(True)\n")
        fails = self.gates(self.GOOD, allowed=("db.py", "test_db.py"))
        self.assertTrue(any("test disabled or skipped" in f for f in fails), fails)
        fails = self.gates(self.GOOD)
        self.assertTrue(any("file outside the brief changed: test_db.py" in f for f in fails), fails)
        git(self.repo, "checkout", "-q", "test_db.py")
        git(self.repo, "commit", "-qam", "agent commit")
        self.assertTrue(any("HEAD moved" in f for f in diff_gates(self.repo, self.head, {"db.py"}, [], [], 80, forbidden=SQLI)))

    def test_new_untracked_file_is_still_checked(self):
        self.write("extra.py", 'def q(conn, owner):\n    return conn.execute("SELECT id FROM notes WHERE owner = \'" + owner + "\'")\n')
        fails = self.gates(self.GOOD, allowed=("db.py", "extra.py"))
        self.assertTrue(any(BUILT in f for f in fails), fails)

    # ---------------------------------------------------------------- the exemption is narrow
    def test_line_patterns_are_the_rc4_patterns(self):
        """The per-line verdict (line WITH its "+") is what rc4 computed: an opening SQL literal still matches, and only that match, with
        no other reason, is eligible for the syntax-tree check."""
        pat = next(p for p, label in SQLI if label == BUILT)
        for line, only in (('+    "SELECT id FROM notes WHERE owner = ?",', True), ('+    "SELECT id FROM notes WHERE owner = " + owner', False),
                           ('+    f"SELECT id FROM notes WHERE owner = {owner}"', False), ('+    "SELECT id FROM t WHERE a = \'%s\'" % owner', False)):
            self.assertTrue(pat.search(line), line)
            self.assertEqual(marker_only(pat, line), only, line)
        other = next(p for p, label in SQLI if label != BUILT)
        self.assertFalse(marker_only(other, '+    "SELECT 1"'))

    def test_bound_query_lines(self):
        good = 'c.execute(\n    "SELECT a FROM t "\n    "WHERE b = ?",\n    (x,))\n'
        self.assertEqual(bound_query_lines(good), {2, 3})
        for bad in ('c.execute(\n    "SELECT a FROM t WHERE b = ?")\n',                    # no parameters
                    'c.execute(\n    "SELECT a FROM t",\n    (x,))\n',                     # no placeholder
                    'c.build(\n    "SELECT a FROM t WHERE b = ?",\n    x)\n',               # another method
                    'c.execute(x,\n    "SELECT a FROM t WHERE b = ?")\n',                   # not the first argument
                    'c.execute(\n    "SELECT a FROM t WHERE b = ? " f"{x}",\n    (x,))\n',  # f-string part
                    "# coding: latin-1\n" + good, good.replace("(x,)", "(x,)\x0c"), good + ")"):
            self.assertEqual(bound_query_lines(bad), set(), bad)

    def test_other_languages_stay_rejected(self):
        for name, text in (("q.js", 'const r = db.execute(\n  "SELECT id FROM notes WHERE owner = ?",\n  [owner]);\n'),
                           ("q.php", '<?php $r = $db->execute(\n  "SELECT id FROM notes WHERE owner = \'$owner\' AND a = ?",\n  [$a]);\n')):
            with self.subTest(name):
                self.write(name, text)
                fails = diff_gates(self.repo, self.head, {"db.py", name}, [], [], 80, forbidden=SQLI)
                self.assertTrue(any(BUILT in f for f in fails), fails)
                os.remove(os.path.join(self.repo, name))

    def test_hostile_source_is_not_parsed(self):
        good = 'c.execute(\n    "SELECT a FROM t WHERE b = ?",\n    (x,))\n'
        self.assertEqual(bound_query_lines("# -*- coding: utf-8 -*-\n" + good), {3})
        for hostile in ("x = a" + ".b" * 300000, "x = " + "9" * 1000000, "x = " + "(" * 5000 + ")" * 5000, "x = '\0'"):
            self.assertEqual(bound_query_lines(good + hostile + "\n"), set())

    def test_a_split_line_in_one_file_is_not_approved_by_another(self):
        line = '        "SELECT id FROM notes WHERE owner = ?",'
        self.write("good.py", "def f(conn, owner):\n    return conn.execute(\n" + line + "\n        (owner,))\n")
        for sep in ("\f", "\r"):
            with self.subTest(repr(sep)):
                fails = self.gates("    sql = (owner " + sep + "+" + line + ")[0]\n    rows = conn.execute(sql).fetchall()\n", allowed=("db.py", "good.py"))
                self.assertTrue(any(BUILT in f for f in fails), fails)

    def test_a_look_alike_execute_in_a_changed_file_is_not_trusted(self):
        for name, head in (("method", "    class W:\n        def execute(self, q, p):\n            return conn.run(q % p)\n    w = W()\n"),
                           ("keyword", '    w = N(execute="{0}{1}".format)\n'), ("assignment", "    w.execute = fmt\n"),
                           ("setattr", '    setattr(w, "execute", fmt)\n')):
            with self.subTest(name):
                fails = self.gates(head + '    rows = w.execute(\n        "SELECT id FROM notes WHERE owner = \'%s\'",\n        owner)\n')
                self.assertTrue(any(BUILT in f for f in fails), fails)

    def test_context_never_comes_from_another_file(self):
        self.write("a.py", "x = conn.execute(\n")
        self.write("b.py", '    "SELECT id FROM notes WHERE owner = ?",\n    (owner,))\n')
        fails = diff_gates(self.repo, self.head, {"db.py", "a.py", "b.py"}, [], [], 80, forbidden=SQLI)
        self.assertTrue(any(BUILT in f for f in fails), fails)


if __name__ == "__main__":
    unittest.main()
