/** Exemplos de código vulnerável incluídos no workspace para avaliação rápida do scanner. */
export const sampleSources = {
  python: {
    filename: "app.py",
    source: `import os
import pickle
import subprocess
import hashlib
import yaml
import requests

DEBUG = True
SECRET_KEY = "replace-me-with-a-real-secret"
password = "admin12345"

def find_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return db.execute(query)

def calculate(expression):
    return eval(expression)

def ping(host):
    return subprocess.check_output("ping " + host, shell=True)

def restore_session(payload):
    return pickle.loads(payload)

def load_config(raw):
    return yaml.load(raw)

def fetch_url(url):
    return requests.get(url, verify=False)

def download(filename):
    return open(BASE_DIR + filename, "rb")

def hash_password(value):
    return hashlib.md5(value.encode()).hexdigest()
`,
  },
  javascript: {
    filename: "server.js",
    source: `const express = require("express");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");
const app = express();

const password = "example-secret-password";
const secret = "replace-this-jwt-secret";

function hashPassword(value) {
  return crypto.createHash("md5").update(value).digest("hex");
}

app.get("/users/:id", (req, res) => {
  const query = "SELECT * FROM users WHERE id = " + req.params.id;
  db.query(query);
});

function authenticate(token) {
  return jwt.verify(token, secret);
}

app.post("/convert", (req, res) => {
  exec(\`convert \${req.body.file} output.png\`);
});

const resetToken = Math.random().toString(36);
res.cookie("session", token, { httpOnly: true });
results.innerHTML = new URLSearchParams(location.search).get("q");
`,
  },
} as const;
