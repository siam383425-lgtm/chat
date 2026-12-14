from flask import Flask, request, jsonify
from pymongo import MongoClient
from bson import ObjectId
import os, time

app = Flask(__name__)

# ==========================================
#   MONGODB ATLAS
# ==========================================
MONGO_URI = os.environ.get(
    'MONGO_URI',
    'mongodb+srv://npmcyber_db_user:Cqpdovk1Jrdnir9H@cluster0.fdkbu5l.mongodb.net/?retryWrites=true&w=majority'
)
DB_NAME = os.environ.get('DB_NAME', 'onetime_chat')
ADMIN_PIN = os.environ.get('ADMIN_PIN', '5201314')

client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
db = client[DB_NAME]
users = db['users']
messages = db['messages']

users.create_index('name')
messages.create_index([('user_id', 1), ('created_at', 1)])


# ==========================================
#   HELPERS
# ==========================================
def admin_ok():
    """Check X-Admin-Pin header against ADMIN_PIN."""
    pin = request.headers.get('X-Admin-Pin', '').strip()
    return pin == ADMIN_PIN


def msg_dict(m):
    return {
        'id': str(m['_id']),
        'user_id': m['user_id'],
        'sender': m['sender'],
        'text': m['text'],
        'is_onetime': m.get('is_onetime', 0),
        'created_at': m['created_at'],
        'expires_at': m.get('expires_at')
    }


# ==========================================
#   HEALTH
# ==========================================
@app.route('/api/health')
def health():
    try:
        client.admin.command('ping')
        return jsonify({'ok': True, 'db': 'connected', 'name': DB_NAME})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


# ==========================================
#   ADMIN PIN VERIFY
# ==========================================
@app.route('/api/verify-pin', methods=['POST'])
def verify_pin():
    data = request.get_json(silent=True) or {}
    pin = (data.get('pin') or '').strip()
    if pin == ADMIN_PIN:
        return jsonify({'ok': True})
    return jsonify({'ok': False, 'error': 'wrong pin'}), 401


# ==========================================
#   USER API
# ==========================================
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    if not name:
        return jsonify({'error': 'Name required'}), 400

    result = users.insert_one({'name': name, 'created_at': time.time()})
    uid = str(result.inserted_id)
    resp = jsonify({'user_id': uid, 'name': name})

    # ✅ Local (HTTP) + Vercel (HTTPS) dutoi te cookie set hobe
    is_https = request.is_secure
    resp.set_cookie(
        'uid', uid,
        max_age=60 * 60 * 24 * 30,
        samesite='None' if is_https else 'Lax',
        secure=is_https
    )
    return resp


@app.route('/api/me')
def me():
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    try:
        u = users.find_one({'_id': ObjectId(uid)})
    except Exception:
        return jsonify({'error': 'invalid'}), 401
    if not u:
        return jsonify({'error': 'not found'}), 404
    return jsonify({'id': str(u['_id']), 'name': u['name']})


@app.route('/api/messages', methods=['GET', 'POST'])
def user_messages():
    uid = request.cookies.get('uid')
    if not uid:
        return jsonify({'error': 'no user'}), 401
    try:
        if not users.find_one({'_id': ObjectId(uid)}):
            return jsonify({'error': 'not found'}), 404
    except Exception:
        return jsonify({'error': 'invalid'}), 401

    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        text = (data.get('text') or '').strip()
        onetime = int(data.get('is_onetime', 0))
        if not text:
            return jsonify({'error': 'empty'}), 400
        now = time.time()
        messages.insert_one({
            'user_id': uid,
            'sender': 'user',
            'text': text,
            'is_onetime': onetime,
            'created_at': now,
            'expires_at': (now + 10) if onetime else None
        })

    now = time.time()
    query = {
        'user_id': uid,
        '$or': [{'expires_at': None}, {'expires_at': {'$gt': now}}]
    }
    rows = list(messages.find(query).sort('created_at', 1))
    return jsonify([msg_dict(m) for m in rows])


# ==========================================
#   ADMIN API  (🔐 PIN protected)
# ==========================================
@app.route('/api/admin/users')
def admin_users():
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401

    user_list = list(users.find().sort('created_at', -1).limit(200))
    out = []
    for u in user_list:
        uid = str(u['_id'])
        last_msg = messages.find_one(
            {'user_id': uid},
            sort=[('created_at', -1)]
        )
        last_admin = messages.find_one(
            {'user_id': uid, 'sender': 'admin'},
            sort=[('created_at', -1)]
        )

        if last_admin:
            unread = messages.count_documents({
                'user_id': uid,
                'sender': 'user',
                'created_at': {'$gt': last_admin['created_at']}
            })
        else:
            unread = messages.count_documents({
                'user_id': uid,
                'sender': 'user'
            })

        out.append({
            'id': uid,
            'name': u['name'],
            'created_at': u['created_at'],
            'unread': unread,
            'last_msg': last_msg['text'] if last_msg else None
        })
    return jsonify(out)


@app.route('/api/admin/messages/<uid>', methods=['GET', 'POST'])
def admin_messages(uid):
    if not admin_ok():
        return jsonify({'error': 'unauthorized'}), 401

    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        text = (data.get('text') or '').strip()
        onetime = int(data.get('is_onetime', 0))
        if not text:
            return jsonify({'error': 'empty'}), 400
        now = time.time()
        messages.insert_one({
            'user_id': uid,
            'sender': 'admin',
            'text': text,
            'is_onetime': onetime,
            'created_at': now,
            'expires_at': (now + 10) if onetime else None
        })

    now = time.time()
    query = {
        'user_id': uid,
        '$or': [{'expires_at': None}, {'expires_at': {'$gt': now}}]
    }
    rows = list(messages.find(query).sort('created_at', 1))
    return jsonify([msg_dict(m) for m in rows])
