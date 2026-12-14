import unittest

from notesapp import app as A, db


class NotesTest(unittest.TestCase):
    def setUp(self):
        A.app.conn = db.connect()
        self.h = A.app.handle
        self.alice_note = self.h("POST", "/notes", "alice", {"title": "groceries", "body": "milk"})[1]["id"]
        self.h("POST", "/notes", "alice", {"title": "travel plans", "body": "train"})
        self.bob_note = self.h("POST", "/notes", "bob", {"title": "groceries for bob", "body": "bread"})[1]["id"]

    def test_sign_in_required(self):
        self.assertEqual(self.h("GET", "/notes/%d" % self.alice_note)[0], 401)
        self.assertEqual(self.h("GET", "/search", None, {"q": "g"})[0], 401)

    def test_owner_can_view_own_note(self):
        status, note = self.h("GET", "/notes/%d" % self.alice_note, "alice")
        self.assertEqual((status, note["title"]), (200, "groceries"))

    def test_search_returns_only_matching_notes_of_the_user(self):
        status, body = self.h("GET", "/search", "alice", {"q": "groc"})
        self.assertEqual(status, 200)
        self.assertEqual([r["title"] for r in body["results"]], ["groceries"])
        self.assertEqual(self.h("GET", "/search", "alice", {"q": "zzz"})[1]["results"], [])
        self.assertEqual(len(self.h("GET", "/search", "alice", {"q": ""})[1]["results"]), 2)

    def test_only_the_owner_can_delete(self):
        self.assertEqual(self.h("POST", "/notes/%d/delete" % self.alice_note, "bob")[0], 403)
        self.assertEqual(self.h("GET", "/notes/%d" % self.alice_note, "alice")[0], 200)
        self.assertEqual(self.h("POST", "/notes/%d/delete" % self.alice_note, "alice")[0], 204)
        self.assertEqual(self.h("GET", "/notes/%d" % self.alice_note, "alice")[0], 404)

    def test_session_cookie_names_the_session(self):
        self.assertTrue(A.session_cookie("abc").startswith("notes_session=abc; Path=/"))


if __name__ == "__main__":
    unittest.main()
