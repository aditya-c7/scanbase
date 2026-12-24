import os
import pickle
import subprocess
import yaml
import requests

def handle(user, blob, doc):
    eval(user)
    exec(user)
    pickle.loads(blob)
    yaml.load(doc)
    subprocess.call("ls " + user, shell=True)
    requests.get("https://example.com", verify=False)
    cursor = None
    cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")
    cursor.execute("SELECT * FROM users WHERE id = %s" % user)
