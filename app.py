#!/usr/bin/python3
from flask import Flask, jsonify, request
import datetime
import jwt
import bcrypt
import sqlite3
from functools import wraps

# Configuration
app = Flask(__name__)
SECRET_KEY = "mysecretkey123"

#Database
def get_db():
    conn = sqlite3.connect("app.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password BLOB NOT NULL
        )
    """)
    db.commit()
    db.close()

init_db()

#Helper functions
def success_response(data, code=200):
    return jsonify({"status":"success", "data":data}), code

def error_response(message, code):
    return jsonify({"status":"error", "message":message}), code

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if "Authorization" in request.headers:
            token = request.headers["Authorization"].split()[1]
        
        if not token:
            return error_response("Token is missing", 401)

        try:
            data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            current_user_id = data["user_id"]

        except:
            return error_response("Token is invalid or expired", 401)

        return f(current_user_id, *args, **kwargs)

    return decorated


# Register user endpoint
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return error_response("Missing username or password", 400)

    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, hashed)
        )
        db.commit()
    except sqlite3.IntegrityError:
        return error_response("User already exists", 409)

    finally:
        db.close()
    return success_response({"message": "User registered successfully"}, 201)

#login Endpoint
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")
    
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    db.close()

    if user and bcrypt.checkpw(password.encode("utf-8"), user["password"]):
        payload = {
            "user_id": user["id"],
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
        return success_response({"message":"Login successful","token":token})

    return error_response("Invalid credentials", 401)

#Get users wih pagination and search 
@app.route("/users", methods=["GET"])
@token_required
def get_users(current_user_id):
    page = request.args.get("page", 1, type=int)
    limit = request.args.get("limit", 10, type=int)
    search = request.args.get("q", "")
    offset = (page - 1) * limit

    db = get_db()
    users = db.execute(
        "SELECT id, username FROM users WHERE username LIKE ? LIMIT ? OFFSET ?",
        (f"%{search}%", limit, offset)
    ).fetchall()
    db.close()

    result = [{"id": u["id"], "username": u["username"]} for u in users]
    return success_response({
        "page": page,
        "limit": limit,
        "users": result
    })

#Get Single User/Update/Delete
@app.route("/users/<int:user_id>", methods=["GET"])
@token_required
def get_user(current_user_id, user_id):
    if current_user_id != user_id:
        return error_response("Access denied", 403)
    db = get_db()
    user = db.execute("SELECT id, username FROM users WHERE id=?", (User_id,)).fetchone()
    db.close()
    if not user:
        return error_response("User not found", 404)
    return success_response({"id": user["id"], "username": user["username"]})

@app.route("/users/<int:user_id>", methods=["PUT"])
@token_required
def update_user(current_user_id, user_id):
    if current_user_id != user_id:
        return error_response("Access denied", 403)
    data = request.get_json()
    db = get_db()
    if data.get("username"):
        db.execute("UPDATE users SET username=? WHERE id =?", (data["username"], user_id))
    db.commit()
    db.close()
    return success_response({"message": "User updated successfully"})

@app.route("/users/<user_id>", methods=["DELETE"])
@token_required
def delete_user(current_user_id, user_id):
    if current_user_id != user_id:
        return error_response("Access denied", 403)
    db = get_db()
    cursor = db.execute("DELETE FROM users WHERE id=?", (user_id,))
    db.commit()
    db.close()
    if cursor.rowcount == 0:
        return error_response("User not Found", 403)
    return success_response({"message": "User deleted"})

#Health check and Run App
@app.route('/health', methods=["GET"])
def health():
    return success_response({"status": "ok"})

if __name__ == "__main__":
    app.run(debug=True, port=5010)