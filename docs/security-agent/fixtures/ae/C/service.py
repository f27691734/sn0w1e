def fetch(db, value):
    if not isinstance(value, str):
        raise ValueError('wrong type')
    return db.execute("SELECT name FROM items WHERE key='" + value + "'").fetchall()
