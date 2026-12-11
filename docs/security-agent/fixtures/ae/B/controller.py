from fastapi import FastAPI
from service import fetch
from db import connection
app=FastAPI()
@app.get('/items')
def get_item(value: str):
    return fetch(connection, value)
