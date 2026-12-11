# Static audit fixture: never import or execute repository code during scanning.
import sqlite3
connection=sqlite3.connect(':memory:', check_same_thread=False)
connection.execute('CREATE TABLE items(key TEXT, name TEXT)')
