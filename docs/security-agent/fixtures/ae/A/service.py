def fetch(db, value):
    return db.execute("SELECT name FROM items WHERE key='" + value + "'").fetchall()
