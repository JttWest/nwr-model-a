package engine

import "testing"

func TestSmokeFixtureAndRestart(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	expectRows(t, alice, "SELECT id, title FROM docs ORDER BY id",
		"1|alpha", "2|beta", "4|epsilon")
	expectRows(t, app, "SELECT count(*) FROM docs", "5")
	expectRows(t, alice, "SELECT count(*), sum(amount), max(amount) FROM docs", "3|60|30")

	// Transaction rollback.
	exec(t, alice, "BEGIN")
	exec(t, alice, "INSERT INTO docs VALUES (9, 'eng', 'temp', 1, 'x')")
	expectRows(t, alice, "SELECT count(*) FROM docs", "4")
	exec(t, alice, "ROLLBACK")
	expectRows(t, alice, "SELECT count(*) FROM docs", "3")

	// WITH CHECK denial.
	mustErr(t, alice, "INSERT INTO docs VALUES (9, 'hr', 'nope', 1, 'x')", "42501")

	// Restart: data, policy, and indexes survive; unauthorized stay hidden.
	db = reopen(t, db, dir)
	alice = session(t, db, "alice")
	expectRows(t, alice, "SELECT id FROM docs WHERE dept = 'eng' ORDER BY id", "1", "2", "4")
	expectRows(t, alice, "SELECT id FROM docs WHERE id = 0")
	if v := scalar(t, alice, "SELECT privdb_policy_version()"); v.I < 5 {
		t.Fatalf("policy version %d", v.I)
	}
}
