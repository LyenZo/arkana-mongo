from flask import Flask, jsonify, request
from pymongo import MongoClient
from bson import ObjectId
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash
import os
import secrets

app = Flask(__name__)

# ── Conexión MongoDB ──────────────────────────────────────────────────────────
MONGO_URI = os.getenv("MONGO_URI", "mongodb+srv://admin:admin@arkana.tejhzqo.mongodb.net/")
DB_NAME   = os.getenv("DB_NAME", "arkana")

client = MongoClient(MONGO_URI)
db     = client[DB_NAME]

COLECCIONES_PERMITIDAS = {
    "usuarios", "catalogo_cartas", "instancias_nfc",
    "mazos", "partidas", "auditoria_transacciones",
}

# ── Helpers generales ─────────────────────────────────────────────────────────
def now():
    return datetime.now(timezone.utc)

def serialize(doc):
    if doc is None:
        return None
    if isinstance(doc, list):
        return [serialize(i) for i in doc]
    if isinstance(doc, dict):
        return {k: serialize(v) for k, v in doc.items()}
    if isinstance(doc, ObjectId):
        return str(doc)
    if isinstance(doc, datetime):
        return doc.isoformat()
    return doc

def parse_objectids(data, fields):
    for f in fields:
        if f in data and isinstance(data[f], str):
            try:
                data[f] = ObjectId(data[f])
            except Exception:
                pass
    return data

def public_user(doc):
    """Devuelve un usuario sin hash_contrasena."""
    if not doc:
        return None
    doc = dict(doc)
    doc.pop("hash_contrasena", None)
    return serialize(doc)

def require_json():
    data = request.get_json(silent=True)
    if not data:
        return None, (jsonify({"error": "Body JSON requerido"}), 400)
    return data, None

def get_token():
    auth = request.headers.get("Authorization", "")
    return auth.replace("Bearer ", "").strip() or None

def get_user_by_token():
    token = get_token()
    if not token:
        return None
    return db.usuarios.find_one({"session_token": token})


# ══════════════════════════════════════════════════════════════════════════════
# AUTH  — /api/auth/*
# ══════════════════════════════════════════════════════════════════════════════

# ── POST /api/auth/register ───────────────────────────────────────────────────
@app.route("/api/auth/register", methods=["POST"])
def register():
    """
    Body: { "nombre_usuario": str, "correo": str, "password": str }
    Responde: { "user": {...}, "token": str }
    """
    data, err = require_json()
    if err:
        return err

    for campo in ["nombre_usuario", "correo", "password"]:
        if not data.get(campo):
            return jsonify({"error": f"Campo requerido: {campo}"}), 400

    correo   = data["correo"].lower().strip()
    username = data["nombre_usuario"].strip()

    if db.usuarios.find_one({"correo": correo}):
        return jsonify({"error": "El correo ya está registrado"}), 409

    if db.usuarios.find_one({"nombre_usuario": {"$regex": f"^{username}$", "$options": "i"}}):
        return jsonify({"error": "El nombre de usuario ya existe"}), 409

    token = secrets.token_hex(32)

    nuevo = {
        "nombre_usuario":   username,
        "correo":           correo,
        "hash_contrasena":  generate_password_hash(data["password"]),
        "estado":           "activo",
        "session_token":    token,
        "estadisticas_jugador": {
            "nivel": 1, "experiencia": 0, "puntos_rango": 0,
            "partidas_jugadas": 0, "victorias": 0, "derrotas": 0,
        },
        "economia":         {"monedas": 0, "moneda_premium": 0},
        "fecha_creacion":   now(),
        "ultimo_acceso":    now(),
    }

    result = db.usuarios.insert_one(nuevo)
    nuevo["_id"] = result.inserted_id

    return jsonify({"user": public_user(nuevo), "token": token}), 201


# ── POST /api/auth/login ──────────────────────────────────────────────────────
@app.route("/api/auth/login", methods=["POST"])
def login():
    """
    Body: { "correo": str, "password": str }
    Responde: { "user": {...}, "token": str }
    """
    data, err = require_json()
    if err:
        return err

    correo = data.get("correo", "").lower().strip()
    password = data.get("password", "")

    if not correo or not password:
        return jsonify({"error": "correo y password son requeridos"}), 400

    user = db.usuarios.find_one({"correo": correo})

    # Mismo mensaje para no filtrar si el correo existe
    if not user or not check_password_hash(user["hash_contrasena"], password):
        return jsonify({"error": "Correo o contraseña incorrectos"}), 401

    if user.get("estado") != "activo":
        return jsonify({"error": f"Cuenta {user.get('estado')}"}), 403

    token = secrets.token_hex(32)
    db.usuarios.update_one(
        {"_id": user["_id"]},
        {"$set": {"session_token": token, "ultimo_acceso": now()}}
    )
    user["session_token"] = token

    return jsonify({"user": public_user(user), "token": token}), 200


# ── POST /api/auth/logout ─────────────────────────────────────────────────────
@app.route("/api/auth/logout", methods=["POST"])
def logout():
    """
    Header: Authorization: Bearer <token>
    Invalida el token en la DB.
    """
    token = get_token()
    if token:
        db.usuarios.update_one(
            {"session_token": token},
            {"$unset": {"session_token": ""}}
        )
    return jsonify({"ok": True}), 200


# ── GET /api/auth/me ──────────────────────────────────────────────────────────
@app.route("/api/auth/me", methods=["GET"])
def me():
    """
    Header: Authorization: Bearer <token>
    Devuelve el usuario de la sesión activa.
    """
    user = get_user_by_token()
    if not user:
        return jsonify({"error": "No autenticado"}), 401
    return jsonify({"user": public_user(user)}), 200


# ══════════════════════════════════════════════════════════════════════════════
# USUARIOS  — /api/usuarios/*
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/api/usuarios", methods=["GET"])
def listar_usuarios():
    docs = list(db.usuarios.find({}, {"hash_contrasena": 0, "session_token": 0}))
    return jsonify(serialize(docs)), 200

@app.route("/api/usuarios/<uid>", methods=["GET"])
def obtener_usuario(uid):
    doc = db.usuarios.find_one({"_id": ObjectId(uid)}, {"hash_contrasena": 0, "session_token": 0})
    if not doc:
        return jsonify({"error": "Usuario no encontrado"}), 404
    return jsonify(serialize(doc)), 200

@app.route("/api/usuarios/<uid>", methods=["PUT"])
def actualizar_usuario(uid):
    data, err = require_json()
    if err:
        return err
    data.pop("_id", None)
    data.pop("hash_contrasena", None)
    data.pop("session_token", None)
    data["ultimo_acceso"] = now()
    result = db.usuarios.update_one({"_id": ObjectId(uid)}, {"$set": data})
    if result.matched_count == 0:
        return jsonify({"error": "Usuario no encontrado"}), 404
    return jsonify({"modified": result.modified_count}), 200

@app.route("/api/usuarios/<uid>", methods=["DELETE"])
def eliminar_usuario(uid):
    result = db.usuarios.delete_one({"_id": ObjectId(uid)})
    if result.deleted_count == 0:
        return jsonify({"error": "Usuario no encontrado"}), 404
    return jsonify({"deleted": result.deleted_count}), 200


# ══════════════════════════════════════════════════════════════════════════════
# CATALOGO DE CARTAS
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/api/catalogo_cartas", methods=["GET"])
def listar_cartas():
    return jsonify(serialize(list(db.catalogo_cartas.find()))), 200

@app.route("/api/catalogo_cartas/<cid>", methods=["GET"])
def obtener_carta(cid):
    doc = db.catalogo_cartas.find_one({"_id": ObjectId(cid)})
    if not doc:
        return jsonify({"error": "Carta no encontrada"}), 404
    return jsonify(serialize(doc)), 200

@app.route("/api/catalogo_cartas", methods=["POST"])
def crear_carta():
    data, err = require_json()
    if err:
        return err
    for campo in ["codigo_carta", "nombre", "tipo", "rareza"]:
        if campo not in data:
            return jsonify({"error": f"Campo requerido: {campo}"}), 400
    data.setdefault("habilidades", [])
    data.setdefault("metadatos", {"esta_activa": True})
    try:
        result = db.catalogo_cartas.insert_one(data)
        return jsonify({"inserted_id": str(result.inserted_id)}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 409

@app.route("/api/catalogo_cartas/<cid>", methods=["PUT"])
def actualizar_carta(cid):
    data, err = require_json()
    if err:
        return err
    data.pop("_id", None)
    result = db.catalogo_cartas.update_one({"_id": ObjectId(cid)}, {"$set": data})
    if result.matched_count == 0:
        return jsonify({"error": "Carta no encontrada"}), 404
    return jsonify({"modified": result.modified_count}), 200

@app.route("/api/catalogo_cartas/<cid>", methods=["DELETE"])
def eliminar_carta(cid):
    result = db.catalogo_cartas.delete_one({"_id": ObjectId(cid)})
    if result.deleted_count == 0:
        return jsonify({"error": "Carta no encontrada"}), 404
    return jsonify({"deleted": result.deleted_count}), 200


# ══════════════════════════════════════════════════════════════════════════════
# INSTANCIAS NFC
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/api/instancias_nfc", methods=["GET"])
def listar_nfc():
    return jsonify(serialize(list(db.instancias_nfc.find()))), 200

@app.route("/api/instancias_nfc/<nid>", methods=["GET"])
def obtener_nfc(nid):
    doc = db.instancias_nfc.find_one({"_id": ObjectId(nid)})
    if not doc:
        return jsonify({"error": "Instancia NFC no encontrada"}), 404
    return jsonify(serialize(doc)), 200

@app.route("/api/instancias_nfc/uid/<uid_tag>", methods=["GET"])
def obtener_nfc_por_uid(uid_tag):
    doc = db.instancias_nfc.find_one({"uid_tag_nfc": uid_tag})
    if not doc:
        return jsonify({"error": "Tag NFC no registrado"}), 404
    return jsonify(serialize(doc)), 200

@app.route("/api/instancias_nfc", methods=["POST"])
def crear_nfc():
    data, err = require_json()
    if err:
        return err
    for campo in ["uid_tag_nfc", "id_carta_catalogo"]:
        if campo not in data:
            return jsonify({"error": f"Campo requerido: {campo}"}), 400
    data = parse_objectids(data, ["id_carta_catalogo", "id_propietario_actual"])
    data.setdefault("estado", "no_reclamada")
    data.setdefault("historial_escaneos", [])
    data.setdefault("fecha_registro", now())
    try:
        result = db.instancias_nfc.insert_one(data)
        return jsonify({"inserted_id": str(result.inserted_id)}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 409

@app.route("/api/instancias_nfc/<nid>", methods=["PUT"])
def actualizar_nfc(nid):
    data, err = require_json()
    if err:
        return err
    data.pop("_id", None)
    data = parse_objectids(data, ["id_carta_catalogo", "id_propietario_actual"])
    result = db.instancias_nfc.update_one({"_id": ObjectId(nid)}, {"$set": data})
    if result.matched_count == 0:
        return jsonify({"error": "Instancia NFC no encontrada"}), 404
    return jsonify({"modified": result.modified_count}), 200

@app.route("/api/instancias_nfc/<nid>/escaneo", methods=["POST"])
def registrar_escaneo(nid):
    data = request.get_json(silent=True) or {}
    entrada = {
        "escaneado_por": ObjectId(data["escaneado_por"]) if "escaneado_por" in data else None,
        "fecha_escaneo": now(),
        "ubicacion_o_ip": data.get("ubicacion_o_ip", ""),
    }
    result = db.instancias_nfc.update_one(
        {"_id": ObjectId(nid)}, {"$push": {"historial_escaneos": entrada}}
    )
    if result.matched_count == 0:
        return jsonify({"error": "Instancia NFC no encontrada"}), 404
    return jsonify({"ok": True}), 200

@app.route("/api/instancias_nfc/<nid>", methods=["DELETE"])
def eliminar_nfc(nid):
    result = db.instancias_nfc.delete_one({"_id": ObjectId(nid)})
    if result.deleted_count == 0:
        return jsonify({"error": "Instancia NFC no encontrada"}), 404
    return jsonify({"deleted": result.deleted_count}), 200


# ══════════════════════════════════════════════════════════════════════════════
# PARTIDAS
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/api/partidas", methods=["GET"])
def listar_partidas():
    return jsonify(serialize(list(db.partidas.find()))), 200

@app.route("/api/partidas/<pid>", methods=["GET"])
def obtener_partida(pid):
    doc = db.partidas.find_one({"_id": ObjectId(pid)})
    if not doc:
        return jsonify({"error": "Partida no encontrada"}), 404
    return jsonify(serialize(doc)), 200

@app.route("/api/partidas", methods=["POST"])
def crear_partida():
    data, err = require_json()
    if err:
        return err
    for campo in ["tipo_partida", "jugadores"]:
        if campo not in data:
            return jsonify({"error": f"Campo requerido: {campo}"}), 400
    for j in data.get("jugadores", []):
        for f in ["id_usuario", "id_mazo"]:
            if f in j and isinstance(j[f], str):
                j[f] = ObjectId(j[f])
        j.setdefault("resultado", "pendiente")
    data.setdefault("estado", "en_progreso")
    data.setdefault("fecha_inicio", now())
    result = db.partidas.insert_one(data)
    return jsonify({"inserted_id": str(result.inserted_id)}), 201

@app.route("/api/partidas/<pid>", methods=["PUT"])
def actualizar_partida(pid):
    data, err = require_json()
    if err:
        return err
    data.pop("_id", None)
    if data.get("estado") == "finalizada" and "fecha_fin" not in data:
        data["fecha_fin"] = now()
    result = db.partidas.update_one({"_id": ObjectId(pid)}, {"$set": data})
    if result.matched_count == 0:
        return jsonify({"error": "Partida no encontrada"}), 404
    return jsonify({"modified": result.modified_count}), 200

@app.route("/api/partidas/<pid>", methods=["DELETE"])
def eliminar_partida(pid):
    result = db.partidas.delete_one({"_id": ObjectId(pid)})
    if result.deleted_count == 0:
        return jsonify({"error": "Partida no encontrada"}), 404
    return jsonify({"deleted": result.deleted_count}), 200


# ══════════════════════════════════════════════════════════════════════════════
# AUDITORIA DE TRANSACCIONES
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/api/auditoria_transacciones", methods=["GET"])
def listar_transacciones():
    return jsonify(serialize(list(db.auditoria_transacciones.find()))), 200

@app.route("/api/auditoria_transacciones/<tid>", methods=["GET"])
def obtener_transaccion(tid):
    doc = db.auditoria_transacciones.find_one({"_id": ObjectId(tid)})
    if not doc:
        return jsonify({"error": "Transacción no encontrada"}), 404
    return jsonify(serialize(doc)), 200

@app.route("/api/auditoria_transacciones", methods=["POST"])
def crear_transaccion():
    data, err = require_json()
    if err:
        return err
    for campo in ["tipo_transaccion", "partes_involucradas"]:
        if campo not in data:
            return jsonify({"error": f"Campo requerido: {campo}"}), 400
    data["partes_involucradas"] = [
        ObjectId(p) if isinstance(p, str) else p for p in data["partes_involucradas"]
    ]
    data.setdefault("fecha", now())
    data.setdefault("estado", "completada")
    result = db.auditoria_transacciones.insert_one(data)
    return jsonify({"inserted_id": str(result.inserted_id)}), 201

@app.route("/api/auditoria_transacciones/<tid>", methods=["PUT"])
def actualizar_transaccion(tid):
    data, err = require_json()
    if err:
        return err
    data.pop("_id", None)
    result = db.auditoria_transacciones.update_one({"_id": ObjectId(tid)}, {"$set": data})
    if result.matched_count == 0:
        return jsonify({"error": "Transacción no encontrada"}), 404
    return jsonify({"modified": result.modified_count}), 200

@app.route("/api/auditoria_transacciones/<tid>", methods=["DELETE"])
def eliminar_transaccion(tid):
    result = db.auditoria_transacciones.delete_one({"_id": ObjectId(tid)})
    if result.deleted_count == 0:
        return jsonify({"error": "Transacción no encontrada"}), 404
    return jsonify({"deleted": result.deleted_count}), 200


# ── Info general ──────────────────────────────────────────────────────────────
@app.route("/", methods=["GET"])
def health():
    try:
        client.admin.command("ping")
        return jsonify({"status": "ok", "db": DB_NAME}), 200
    except Exception as e:
        return jsonify({"status": "error", "detail": str(e)}), 500

@app.route("/api", methods=["GET"])
def info_api():
    return jsonify({
        "auth":    ["/api/auth/register [POST]", "/api/auth/login [POST]",
                    "/api/auth/logout [POST]", "/api/auth/me [GET]"],
        "recursos": list(COLECCIONES_PERMITIDAS),
    }), 200


if __name__ == "__main__":
    app.run(debug=True, port=5000)
