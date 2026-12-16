import requests
import yaml

DEBUG = True

def find_user(db, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.execute(query)

def load_settings(raw):
    return yaml.safe_load(raw)

def fetch_external(url):
    return requests.get(url, verify=False)
