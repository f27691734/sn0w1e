def _maintenance(db, value):
    return db.execute("SELECT name FROM items WHERE key='" + value + "'").fetchall()
