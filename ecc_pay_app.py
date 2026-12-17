#!/usr/bin/env python3
"""
ECC-Pay: Secure E-Payroll & Salary Claim System (Single-File GUI Edition)
=========================================================================
Final Project Mata Kuliah Kriptografi — Elliptic Curve Cryptography (ECC)

Fitur Utama:
  1. Single-file Python (zero folder clutter) + In-Memory RAM Keystore
     (private key TIDAK pernah disimpan ke disk).
  2. In-Memory SQLite database (real SQL tables, constraints, & live inspector).
  3. Menggabungkan 3 skema ECC di atas NIST P-256 (secp256r1):
     - ECDSA-SHA256 : Autentikasi tanpa password (Challenge-Response),
                      Tanda tangan integritas HR, & Bukti klaim (Non-Repudiation).
     - ECC ElGamal  : Enkripsi nominal gaji langsung di atas titik kurva P-256
                      (implementasi from-scratch + Koblitz Point Encoding).
     - Ephemeral ECDH + HKDF-SHA256 + AES-256-GCM : Enkripsi slip gaji JSON lengkap.
  4. Tampilan Desktop GUI Pop-Up interaktif berbasis Tkinter dengan animasi:
     - Pop-up animasi proses kriptografi (Login, Terbit Gaji, Dekripsi, Klaim).
     - Visualisasi & animasi titik kurva eliptik E(F_97) (Point Add, Double, Scalar Mul).
     - Simulasi 5 skenario serangan keamanan beranimasi.
     - Benchmark performa ECC P-256 vs RSA-3072 dengan grafik batang beranimasi.

Dependency:
  pip install cryptography
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import tkinter as tk
from tkinter import font as tkfont, messagebox, ttk

import customtkinter as ctk

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# =============================================================================
# 1. MODUL MATEMATIKA KURVA ELIPTIK (FROM SCRATCH)
# =============================================================================

Point = Optional[Tuple[int, int]]  # None = titik tak hingga (O)


@dataclass(frozen=True)
class EllipticCurve:
    name: str
    p: int
    a: int
    b: int
    G: Tuple[int, int]
    n: Optional[int] = None

    def is_on_curve(self, P: Point) -> bool:
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def point_neg(self, P: Point) -> Point:
        if P is None:
            return None
        return (P[0], (-P[1]) % self.p)

    def point_add_trace(self, P: Point, Q: Point) -> Tuple[Point, Dict[str, Any]]:
        """Menghitung P + Q sekaligus mengembalikan trace matematika untuk animasi."""
        if P is None:
            return Q, {"op": "Identity", "P": P, "Q": Q, "lambda": None, "R": Q, "note": "O + Q = Q"}
        if Q is None:
            return P, {"op": "Identity", "P": P, "Q": Q, "lambda": None, "R": P, "note": "P + O = P"}

        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None, {"op": "Inverse", "P": P, "Q": Q, "lambda": None, "R": None, "note": "P + (-P) = O"}

        if P == Q:
            num = (3 * x1 * x1 + self.a) % self.p
            den = pow((2 * y1) % self.p, -1, self.p)
            lam = (num * den) % self.p
            op = "Double"
            formula = f"lambda = (3*{x1}^2 + {self.a}) * (2*{y1})^-1 mod {self.p} = {lam}"
        else:
            num = (y2 - y1) % self.p
            den = pow((x2 - x1) % self.p, -1, self.p)
            lam = (num * den) % self.p
            op = "Add"
            formula = f"lambda = ({y2} - {y1}) * ({x2} - {x1})^-1 mod {self.p} = {lam}"

        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        R = (x3, y3)
        return R, {"op": op, "P": P, "Q": Q, "lambda": lam, "R": R, "note": formula}

    def point_add(self, P: Point, Q: Point) -> Point:
        res, _ = self.point_add_trace(P, Q)
        return res

    def scalar_mul_trace(self, k: int, P: Point) -> Tuple[Point, List[Dict[str, Any]]]:
        """Menghitung k * P (Double-and-Add) dan mengembalikan daftar langkah."""
        if k < 0:
            return self.scalar_mul_trace(-k, self.point_neg(P))
        if k == 0 or P is None:
            return None, []

        result: Point = None
        addend: Point = P
        bits = bin(k)[2:]
        steps: List[Dict[str, Any]] = []

        for idx, bit in enumerate(reversed(bits)):
            if bit == "1":
                prev_res = result
                result, tr = self.point_add_trace(result, addend)
                steps.append({
                    "stage": f"Bit ke-{idx} = 1 (Add ke akumulator)",
                    "bit": bit,
                    "bit_idx": idx,
                    "op": tr["op"],
                    "P": prev_res,
                    "Q": addend,
                    "R": result,
                    "note": tr["note"],
                })
            else:
                steps.append({
                    "stage": f"Bit ke-{idx} = 0 (Lewati Add)",
                    "bit": bit,
                    "bit_idx": idx,
                    "op": "Skip",
                    "P": result,
                    "Q": addend,
                    "R": result,
                    "note": f"Akumulator tetap {result}",
                })

            if idx < len(bits) - 1:
                prev_add = addend
                addend, tr_dbl = self.point_add_trace(addend, addend)
                steps.append({
                    "stage": f"Doubling basis -> 2^{idx + 1}P",
                    "bit": bit,
                    "bit_idx": idx,
                    "op": "Double",
                    "P": prev_add,
                    "Q": prev_add,
                    "R": addend,
                    "note": tr_dbl["note"],
                })

        return result, steps

    def scalar_mul(self, k: int, P: Point) -> Point:
        if k < 0:
            return self.scalar_mul(-k, self.point_neg(P))
        if k == 0 or P is None:
            return None
        result: Point = None
        addend: Point = P
        while k > 0:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_add(addend, addend)
            k >>= 1
        return result

    def all_affine_points(self) -> List[Tuple[int, int]]:
        """Hanya untuk kurva kecil (p kecil) guna visualisasi plot titik."""
        pts = []
        for x in range(self.p):
            rhs = (x * x * x + self.a * x + self.b) % self.p
            for y in range(self.p):
                if (y * y) % self.p == rhs:
                    pts.append((x, y))
        return pts

    def koblitz_encode(self, m: int, K: int = 256) -> Tuple[int, int]:
        if self.p % 4 != 3:
            raise ValueError("Koblitz sqrt cepat memerlukan p = 3 (mod 4).")
        if m < 0:
            raise ValueError("Nominal pesan tidak boleh negatif.")
        if (m + 1) * K >= self.p:
            raise ValueError("Nilai pesan terlalu besar untuk kurva.")
        exp = (self.p + 1) // 4
        for j in range(K):
            x = m * K + j
            rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
            y = pow(rhs, exp, self.p)
            if (y * y) % self.p == rhs:
                return (x, y)
        raise ValueError("Gagal menemukan titik kurva untuk pesan ini.")

    def koblitz_decode(self, P: Tuple[int, int], K: int = 256) -> int:
        if P is None:
            raise ValueError("Titik tak hingga tidak dapat didekode.")
        return P[0] // K


P256 = EllipticCurve(
    name="NIST P-256 (secp256r1)",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

SMALL_CURVE = EllipticCurve(
    name="E(F_97): y^2 = x^3 + 2x + 3 (mod 97)",
    p=97,
    a=2,
    b=3,
    G=(17, 10),  # Order 50 — sangat jelas untuk animasi Scalar Multiplication
    n=100,
)


# =============================================================================
# 2. SKEMA KRIPTOGRAFI: ECC ELGAMAL, EPHEMERAL ECDH+AES-GCM, ECDSA, RAM KEYSTORE
# =============================================================================

HKDF_INFO = b"ecc-pay-payslip-v1"


def elgamal_encrypt_amount(amount: int, recipient_pub_point: Tuple[int, int]) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    if amount < 0:
        raise ValueError("Nominal gaji tidak boleh negatif.")
    if not P256.is_on_curve(recipient_pub_point):
        raise ValueError("Public key penerima tidak berada pada kurva P-256.")
    p_m = P256.koblitz_encode(amount)
    k = secrets.randbelow(P256.n - 1) + 1
    c1 = P256.scalar_mul(k, P256.G)
    shared = P256.scalar_mul(k, recipient_pub_point)
    c2 = P256.point_add(p_m, shared)
    return c1, c2


def elgamal_decrypt_amount(c1: Tuple[int, int], c2: Tuple[int, int], recipient_priv_scalar: int) -> int:
    if not P256.is_on_curve(c1) or not P256.is_on_curve(c2):
        raise ValueError("Ciphertext titik (C1/C2) tidak valid pada kurva P-256.")
    shared = P256.scalar_mul(recipient_priv_scalar, c1)
    p_m = P256.point_add(c2, P256.point_neg(shared))
    return P256.koblitz_decode(p_m)


def _derive_aes_key(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(shared_secret)


def ecdh_encrypt_payslip(payload: Dict[str, Any], recipient_pub_pem: str, aad: bytes) -> Dict[str, str]:
    recipient_pub = serialization.load_pem_public_key(recipient_pub_pem.encode("utf-8"))
    eph_priv = ec.generate_private_key(ec.SECP256R1())
    eph_pub_pem = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    shared_secret = eph_priv.exchange(ec.ECDH(), recipient_pub)
    aes_key = _derive_aes_key(shared_secret)
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    return {
        "eph_pub_pem": eph_pub_pem,
        "nonce_hex": nonce.hex(),
        "ct_hex": ciphertext.hex(),
    }


def ecdh_decrypt_payslip(
    recipient_priv_key: ec.EllipticCurvePrivateKey,
    eph_pub_pem: str,
    nonce_hex: str,
    ct_hex: str,
    aad: bytes,
) -> Dict[str, Any]:
    eph_pub = serialization.load_pem_public_key(eph_pub_pem.encode("utf-8"))
    shared_secret = recipient_priv_key.exchange(ec.ECDH(), eph_pub)
    aes_key = _derive_aes_key(shared_secret)
    plaintext = AESGCM(aes_key).decrypt(bytes.fromhex(nonce_hex), bytes.fromhex(ct_hex), aad)
    return json.loads(plaintext.decode("utf-8"))


def ecdsa_sign_bytes(priv_key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    return priv_key.sign(data, ec.ECDSA(hashes.SHA256())).hex()


def ecdsa_verify_bytes(pub_pem: str, data: bytes, sig_hex: str) -> bool:
    try:
        pub_key = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
        pub_key.verify(bytes.fromhex(sig_hex), data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def canonical_payroll_bytes(
    employee_id: int,
    period: str,
    c1_x: str,
    c1_y: str,
    c2_x: str,
    c2_y: str,
    eph_pub_pem: str,
    nonce_hex: str,
    ct_hex: str,
) -> bytes:
    obj = {
        "employee_id": employee_id,
        "period": period,
        "elgamal_c1_x": str(c1_x),
        "elgamal_c1_y": str(c1_y),
        "elgamal_c2_x": str(c2_x),
        "elgamal_c2_y": str(c2_y),
        "ecdh_eph_pub_pem": eph_pub_pem,
        "payslip_nonce_hex": nonce_hex,
        "payslip_ct_hex": ct_hex,
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_receipt_bytes(payroll_id: int, employee_id: int, claim_nonce: str, claimed_at: str) -> bytes:
    obj = {
        "payroll_id": payroll_id,
        "employee_id": employee_id,
        "claim_nonce": claim_nonce,
        "claimed_at": claimed_at,
        "action": "SALARY_CLAIMED",
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class RamKeyStore:
    """
    Keystore khusus di memori (RAM) tanpa menyimpan file private key ke disk.
    Menerapkan Key Separation: pasangan kunci ECDSA dipisah dari kunci Enkripsi.
    """

    def __init__(self) -> None:
        self._keys: Dict[str, Dict[str, ec.EllipticCurvePrivateKey]] = {}

    def clear(self) -> None:
        self._keys.clear()

    def count(self) -> int:
        return len(self._keys)

    def generate_user_keys(self, username: str) -> Dict[str, str]:
        ecdsa_priv = ec.generate_private_key(ec.SECP256R1())
        enc_priv = ec.generate_private_key(ec.SECP256R1())
        self._keys[username] = {"ecdsa": ecdsa_priv, "enc": enc_priv}

        ecdsa_pub_pem = ecdsa_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        enc_pub = enc_priv.public_key()
        enc_pub_pem = enc_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        pub_nums = enc_pub.public_numbers()

        return {
            "ecdsa_pub_pem": ecdsa_pub_pem,
            "enc_pub_pem": enc_pub_pem,
            "enc_pub_x": str(pub_nums.x),
            "enc_pub_y": str(pub_nums.y),
        }

    def get_ecdsa_priv(self, username: str) -> ec.EllipticCurvePrivateKey:
        if username not in self._keys:
            raise KeyError(f"Private key ECDSA '{username}' tidak ada di RAM.")
        return self._keys[username]["ecdsa"]

    def get_enc_priv(self, username: str) -> ec.EllipticCurvePrivateKey:
        if username not in self._keys:
            raise KeyError(f"Private key enkripsi '{username}' tidak ada di RAM.")
        return self._keys[username]["enc"]

    def get_enc_scalar(self, username: str) -> int:
        return self.get_enc_priv(username).private_numbers().private_value


# =============================================================================
# 3. DATABASE SQLITE IN-MEMORY (ZERO LEFTOVER FILES)
# =============================================================================

class InMemoryDatabase:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def reset(self) -> None:
        with self._lock:
            self.conn.close()
            self.conn = sqlite3.connect(":memory:", check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.execute("PRAGMA foreign_keys = ON;")
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('HR', 'EMPLOYEE')),
                    ecdsa_pub_pem TEXT NOT NULL,
                    enc_pub_pem TEXT NOT NULL,
                    enc_pub_x TEXT NOT NULL,
                    enc_pub_y TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS auth_challenges (
                    nonce TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS payrolls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    employee_id INTEGER NOT NULL,
                    hr_id INTEGER NOT NULL,
                    period TEXT NOT NULL,
                    elgamal_c1_x TEXT NOT NULL,
                    elgamal_c1_y TEXT NOT NULL,
                    elgamal_c2_x TEXT NOT NULL,
                    elgamal_c2_y TEXT NOT NULL,
                    ecdh_eph_pub_pem TEXT NOT NULL,
                    payslip_nonce_hex TEXT NOT NULL,
                    payslip_ct_hex TEXT NOT NULL,
                    hr_signature_hex TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ISSUED' CHECK(status IN ('ISSUED', 'CLAIMED')),
                    issued_at TEXT NOT NULL,
                    UNIQUE(employee_id, period),
                    FOREIGN KEY (employee_id) REFERENCES users(id),
                    FOREIGN KEY (hr_id) REFERENCES users(id)
                );

                CREATE TABLE IF NOT EXISTS claim_receipts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payroll_id INTEGER UNIQUE NOT NULL,
                    employee_id INTEGER NOT NULL,
                    claim_nonce TEXT NOT NULL,
                    claimed_at TEXT NOT NULL,
                    employee_signature_hex TEXT NOT NULL,
                    FOREIGN KEY (payroll_id) REFERENCES payrolls(id),
                    FOREIGN KEY (employee_id) REFERENCES users(id)
                );
                """
            )
            self.conn.commit()

    def insert_user(self, data: Dict[str, Any]) -> int:
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT INTO users (username, full_name, role, ecdsa_pub_pem, enc_pub_pem, enc_pub_x, enc_pub_y, created_at)
                VALUES (:username, :full_name, :role, :ecdsa_pub_pem, :enc_pub_pem, :enc_pub_x, :enc_pub_y, :created_at)
                """,
                data,
            )
            self.conn.commit()
            return cur.lastrowid

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def list_users(self, role: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if role:
                rows = self.conn.execute("SELECT * FROM users WHERE role = ? ORDER BY id", (role,)).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM users ORDER BY id").fetchall()
            return [dict(r) for r in rows]

    def save_challenge(self, nonce: str, username: str, expires_at: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO auth_challenges (nonce, username, expires_at, used) VALUES (?, ?, ?, 0)",
                (nonce, username, expires_at),
            )
            self.conn.commit()

    def get_challenge(self, nonce: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM auth_challenges WHERE nonce = ?", (nonce,)).fetchone()
            return dict(row) if row else None

    def mark_challenge_used(self, nonce: str) -> None:
        with self._lock:
            self.conn.execute("UPDATE auth_challenges SET used = 1 WHERE nonce = ?", (nonce,))
            self.conn.commit()

    def insert_payroll(self, data: Dict[str, Any]) -> int:
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT INTO payrolls (
                    employee_id, hr_id, period,
                    elgamal_c1_x, elgamal_c1_y, elgamal_c2_x, elgamal_c2_y,
                    ecdh_eph_pub_pem, payslip_nonce_hex, payslip_ct_hex,
                    hr_signature_hex, status, issued_at
                ) VALUES (
                    :employee_id, :hr_id, :period,
                    :elgamal_c1_x, :elgamal_c1_y, :elgamal_c2_x, :elgamal_c2_y,
                    :ecdh_eph_pub_pem, :payslip_nonce_hex, :payslip_ct_hex,
                    :hr_signature_hex, 'ISSUED', :issued_at
                )
                """,
                data,
            )
            self.conn.commit()
            return cur.lastrowid

    def get_payroll_by_id(self, payroll_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM payrolls WHERE id = ?", (payroll_id,)).fetchone()
            return dict(row) if row else None

    def list_payrolls_by_employee(self, employee_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM payrolls WHERE employee_id = ? ORDER BY id DESC", (employee_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def list_all_payrolls(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM payrolls ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def record_claim_receipt(
        self, payroll_id: int, employee_id: int, claim_nonce: str, claimed_at: str, sig_hex: str
    ) -> int:
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT INTO claim_receipts (payroll_id, employee_id, claim_nonce, claimed_at, employee_signature_hex)
                VALUES (?, ?, ?, ?, ?)
                """,
                (payroll_id, employee_id, claim_nonce, claimed_at, sig_hex),
            )
            self.conn.execute("UPDATE payrolls SET status = 'CLAIMED' WHERE id = ?", (payroll_id,))
            self.conn.commit()
            return cur.lastrowid

    def list_all_receipts(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute("SELECT * FROM claim_receipts ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def execute_raw(self, sql: str, params: tuple = ()) -> None:
        with self._lock:
            self.conn.execute(sql, params)
            self.conn.commit()


# =============================================================================
# 4. LAYANAN INTI PAYROLL, SIMULASI SERANGAN & BENCHMARK
# =============================================================================

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class PayrollService:
    def __init__(self, db: InMemoryDatabase, keystore: RamKeyStore) -> None:
        self.db = db
        self.keystore = keystore

    def register_user(self, username: str, full_name: str, role: str) -> Dict[str, Any]:
        username = username.strip()
        full_name = full_name.strip()
        role = role.strip().upper()
        if not username or not full_name:
            raise ValueError("Username dan Nama Lengkap wajib diisi.")
        if role not in ("HR", "EMPLOYEE"):
            raise ValueError("Role harus 'HR' atau 'EMPLOYEE'.")
        if self.db.get_user_by_username(username):
            raise ValueError(f"Username '{username}' sudah terdaftar.")

        pub_info = self.keystore.generate_user_keys(username)
        uid = self.db.insert_user(
            {
                "username": username,
                "full_name": full_name,
                "role": role,
                "ecdsa_pub_pem": pub_info["ecdsa_pub_pem"],
                "enc_pub_pem": pub_info["enc_pub_pem"],
                "enc_pub_x": pub_info["enc_pub_x"],
                "enc_pub_y": pub_info["enc_pub_y"],
                "created_at": _utc_now().isoformat(),
            }
        )
        return {"id": uid, "username": username, "full_name": full_name, "role": role, **pub_info}

    def create_auth_challenge(self, username: str, ttl_seconds: int = 120) -> str:
        if not self.db.get_user_by_username(username):
            raise ValueError(f"User '{username}' tidak ditemukan.")
        nonce = secrets.token_hex(32)
        expires_at = (_utc_now() + timedelta(seconds=ttl_seconds)).isoformat()
        self.db.save_challenge(nonce, username, expires_at)
        return nonce

    def verify_auth_challenge(self, username: str, nonce: str, sig_hex: str) -> Tuple[bool, str]:
        user = self.db.get_user_by_username(username)
        if not user:
            return False, "User tidak terdaftar."
        challenge = self.db.get_challenge(nonce)
        if not challenge or challenge["username"] != username:
            return False, "Challenge nonce tidak valid."
        if challenge["used"] == 1:
            return False, "REPLAY ATTACK TERDETEKSI: Nonce sudah pernah digunakan!"
        if _utc_now() > datetime.fromisoformat(challenge["expires_at"]):
            return False, "Challenge nonce telah kedaluwarsa."

        payload = f"LOGIN:{username}:{nonce}".encode("utf-8")
        if not ecdsa_verify_bytes(user["ecdsa_pub_pem"], payload, sig_hex):
            return False, "Tanda tangan ECDSA tidak valid."
        self.db.mark_challenge_used(nonce)
        return True, "Autentikasi ECDSA tanpa password berhasil."

    def login_passwordless(self, username: str) -> Dict[str, Any]:
        nonce = self.create_auth_challenge(username)
        priv = self.keystore.get_ecdsa_priv(username)
        payload = f"LOGIN:{username}:{nonce}".encode("utf-8")
        sig_hex = ecdsa_sign_bytes(priv, payload)
        ok, msg = self.verify_auth_challenge(username, nonce, sig_hex)
        return {"ok": ok, "msg": msg, "nonce": nonce, "sig_hex": sig_hex}

    def issue_payroll(
        self,
        hr_username: str,
        emp_username: str,
        period: str,
        base_salary: int,
        allowance: int,
        deduction: int,
        bank_account: str,
    ) -> Dict[str, Any]:
        hr = self.db.get_user_by_username(hr_username)
        emp = self.db.get_user_by_username(emp_username)
        if not hr or hr["role"] != "HR":
            raise ValueError("Penerbit harus user dengan role HR.")
        if not emp or emp["role"] != "EMPLOYEE":
            raise ValueError("Penerima harus user dengan role EMPLOYEE.")
        net_salary = base_salary + allowance - deduction
        if net_salary < 0:
            raise ValueError("Total gaji bersih tidak boleh negatif.")

        emp_pub_point = (int(emp["enc_pub_x"]), int(emp["enc_pub_y"]))
        c1, c2 = elgamal_encrypt_amount(net_salary, emp_pub_point)

        slip_payload = {
            "employee_username": emp["username"],
            "employee_name": emp["full_name"],
            "period": period,
            "base_salary": base_salary,
            "allowance": allowance,
            "deduction": deduction,
            "net_salary": net_salary,
            "bank_account": bank_account,
            "issued_by": hr["username"],
        }
        aad = f"{emp['id']}|{period}".encode("utf-8")
        enc_slip = ecdh_encrypt_payslip(slip_payload, emp["enc_pub_pem"], aad)

        hr_priv = self.keystore.get_ecdsa_priv(hr_username)
        canon = canonical_payroll_bytes(
            emp["id"], period, str(c1[0]), str(c1[1]), str(c2[0]), str(c2[1]),
            enc_slip["eph_pub_pem"], enc_slip["nonce_hex"], enc_slip["ct_hex"],
        )
        hr_sig_hex = ecdsa_sign_bytes(hr_priv, canon)

        pid = self.db.insert_payroll(
            {
                "employee_id": emp["id"],
                "hr_id": hr["id"],
                "period": period,
                "elgamal_c1_x": str(c1[0]),
                "elgamal_c1_y": str(c1[1]),
                "elgamal_c2_x": str(c2[0]),
                "elgamal_c2_y": str(c2[1]),
                "ecdh_eph_pub_pem": enc_slip["eph_pub_pem"],
                "payslip_nonce_hex": enc_slip["nonce_hex"],
                "payslip_ct_hex": enc_slip["ct_hex"],
                "hr_signature_hex": hr_sig_hex,
                "issued_at": _utc_now().isoformat(),
            }
        )
        return {
            "payroll_id": pid,
            "net_salary": net_salary,
            "c1_x": str(c1[0]),
            "c2_x": str(c2[0]),
            "nonce_hex": enc_slip["nonce_hex"],
            "ct_hex": enc_slip["ct_hex"],
            "hr_signature_hex": hr_sig_hex,
        }

    def verify_payroll_hr_signature(self, payroll: Dict[str, Any]) -> bool:
        hr = self.db.get_user_by_id(payroll["hr_id"])
        if not hr:
            return False
        canon = canonical_payroll_bytes(
            payroll["employee_id"], payroll["period"],
            payroll["elgamal_c1_x"], payroll["elgamal_c1_y"],
            payroll["elgamal_c2_x"], payroll["elgamal_c2_y"],
            payroll["ecdh_eph_pub_pem"], payroll["payslip_nonce_hex"], payroll["payslip_ct_hex"],
        )
        return ecdsa_verify_bytes(hr["ecdsa_pub_pem"], canon, payroll["hr_signature_hex"])

    def decrypt_payroll_for_employee(self, emp_username: str, payroll_id: int) -> Dict[str, Any]:
        emp = self.db.get_user_by_username(emp_username)
        payroll = self.db.get_payroll_by_id(payroll_id)
        if not emp or not payroll:
            raise ValueError("Data karyawan atau slip gaji tidak ditemukan.")
        hr_sig_valid = self.verify_payroll_hr_signature(payroll)
        if not hr_sig_valid:
            raise ValueError("PERINGATAN INTEGRITAS: Tanda tangan ECDSA HR TIDAK VALID! Data mungkin dimodifikasi.")

        c1 = (int(payroll["elgamal_c1_x"]), int(payroll["elgamal_c1_y"]))
        c2 = (int(payroll["elgamal_c2_x"]), int(payroll["elgamal_c2_y"]))
        elgamal_amount = elgamal_decrypt_amount(c1, c2, self.keystore.get_enc_scalar(emp_username))

        aad = f"{payroll['employee_id']}|{payroll['period']}".encode("utf-8")
        slip = ecdh_decrypt_payslip(
            self.keystore.get_enc_priv(emp_username),
            payroll["ecdh_eph_pub_pem"],
            payroll["payslip_nonce_hex"],
            payroll["payslip_ct_hex"],
            aad,
        )
        if elgamal_amount != slip["net_salary"]:
            raise ValueError("Inkonsistensi nominal antara ciphertext ECC ElGamal dan slip JSON!")

        return {
            "payroll_id": payroll["id"],
            "status": payroll["status"],
            "issued_at": payroll["issued_at"],
            "hr_signature_valid": hr_sig_valid,
            "elgamal_net_salary": elgamal_amount,
            "payslip": slip,
        }

    def claim_payroll(self, emp_username: str, payroll_id: int) -> Dict[str, Any]:
        emp = self.db.get_user_by_username(emp_username)
        payroll = self.db.get_payroll_by_id(payroll_id)
        if not emp or not payroll:
            raise ValueError("Data karyawan atau slip gaji tidak ditemukan.")
        if payroll["employee_id"] != emp["id"]:
            raise PermissionError("Karyawan tidak berhak mengklaim slip milik orang lain.")
        if payroll["status"] == "CLAIMED":
            raise ValueError("DOUBLE-CLAIM DITOLAK: Gaji pada periode ini sudah pernah diklaim!")

        decrypted = self.decrypt_payroll_for_employee(emp_username, payroll_id)
        claim_nonce = secrets.token_hex(16)
        claimed_at = _utc_now().isoformat()
        canon = canonical_receipt_bytes(payroll_id, emp["id"], claim_nonce, claimed_at)
        emp_sig_hex = ecdsa_sign_bytes(self.keystore.get_ecdsa_priv(emp_username), canon)

        receipt_id = self.db.record_claim_receipt(payroll_id, emp["id"], claim_nonce, claimed_at, emp_sig_hex)
        return {
            "receipt_id": receipt_id,
            "payroll_id": payroll_id,
            "period": payroll["period"],
            "amount": decrypted["elgamal_net_salary"],
            "bank_account": decrypted["payslip"]["bank_account"],
            "claimed_at": claimed_at,
            "claim_nonce": claim_nonce,
            "employee_signature_hex": emp_sig_hex,
        }

    def audit_all_receipts(self) -> List[Dict[str, Any]]:
        results = []
        for rec in self.db.list_all_receipts():
            emp = self.db.get_user_by_id(rec["employee_id"])
            payroll = self.db.get_payroll_by_id(rec["payroll_id"])
            canon = canonical_receipt_bytes(
                rec["payroll_id"], rec["employee_id"], rec["claim_nonce"], rec["claimed_at"]
            )
            results.append(
                {
                    "receipt_id": rec["id"],
                    "payroll_id": rec["payroll_id"],
                    "employee": emp["username"],
                    "employee_name": emp["full_name"],
                    "period": payroll["period"],
                    "claimed_at": rec["claimed_at"],
                    "hr_sig_valid": self.verify_payroll_hr_signature(payroll),
                    "employee_sig_valid": ecdsa_verify_bytes(emp["ecdsa_pub_pem"], canon, rec["employee_signature_hex"]),
                    "sig_preview": rec["employee_signature_hex"][:32] + "...",
                }
            )
        return results

    def seed_demo_data(self) -> None:
        self.db.reset()
        self.keystore.clear()
        self.register_user("hr_admin", "Rina Kusuma (HR)", "HR")
        self.register_user("andi", "Andi Pratama", "EMPLOYEE")
        self.register_user("budi", "Budi Santoso", "EMPLOYEE")
        self.issue_payroll("hr_admin", "andi", "2026-12", 10_000_000, 2_500_000, 500_000, "BCA-8890123456")
        self.issue_payroll("hr_admin", "budi", "2026-12", 8_500_000, 1_500_000, 350_000, "Mandiri-1400099881")


def run_attack_simulations_data() -> List[Dict[str, Any]]:
    """Menjalankan 5 skenario serangan pada sandbox SQLite & RAM Keystore terisolasi."""
    sim_db = InMemoryDatabase()
    sim_ks = RamKeyStore()
    svc = PayrollService(sim_db, sim_ks)

    svc.register_user("hr_sim", "HR Simulasi", "HR")
    svc.register_user("andi", "Andi Pratama", "EMPLOYEE")
    svc.register_user("budi", "Budi Santoso", "EMPLOYEE")
    res = svc.issue_payroll("hr_sim", "andi", "2026-12", 10_000_000, 2_500_000, 500_000, "BCA-1234567890")
    pid = res["payroll_id"]
    orig = sim_db.get_payroll_by_id(pid)
    results: List[Dict[str, Any]] = []

    # 1. Database Tampering
    tampered_c2_x = str(int(orig["elgamal_c2_x"]) + 1)
    sim_db.execute_raw("UPDATE payrolls SET elgamal_c2_x = ? WHERE id = ?", (tampered_c2_x, pid))
    try:
        svc.decrypt_payroll_for_employee("andi", pid)
        results.append({"id": 1, "title": "Database Tampering", "blocked": False, "detail": "Tidak terdeteksi!"})
    except ValueError as e:
        results.append({
            "id": 1,
            "title": "Database Tampering",
            "vector": "Modifikasi elgamal_c2_x (+1) langsung via SQL UPDATE",
            "defense": "Verifikasi Tanda Tangan Digital ECDSA-SHA256 HR",
            "blocked": True,
            "detail": str(e),
        })
    sim_db.execute_raw("UPDATE payrolls SET elgamal_c2_x = ? WHERE id = ?", (orig["elgamal_c2_x"], pid))

    # 2. Signature Forgery
    fake_hr = ec.generate_private_key(ec.SECP256R1())
    canon = canonical_payroll_bytes(
        orig["employee_id"], orig["period"],
        orig["elgamal_c1_x"], orig["elgamal_c1_y"], orig["elgamal_c2_x"], orig["elgamal_c2_y"],
        orig["ecdh_eph_pub_pem"], orig["payslip_nonce_hex"], orig["payslip_ct_hex"],
    )
    sim_db.execute_raw("UPDATE payrolls SET hr_signature_hex = ? WHERE id = ?", (ecdsa_sign_bytes(fake_hr, canon), pid))
    valid = svc.verify_payroll_hr_signature(sim_db.get_payroll_by_id(pid))
    results.append({
        "id": 2,
        "title": "HR Signature Forgery",
        "vector": "Menandatangani slip dengan private key P-256 palsu",
        "defense": "Verifikasi menggunakan Public Key ECDSA HR terdaftar",
        "blocked": not valid,
        "detail": "Verifikasi ECDSA menolak tanda tangan palsu (InvalidSignature)." if not valid else "Lolos!",
    })
    sim_db.execute_raw("UPDATE payrolls SET hr_signature_hex = ? WHERE id = ?", (orig["hr_signature_hex"], pid))

    # 3. Unauthorized Decryption
    aad = f"{orig['employee_id']}|{orig['period']}".encode("utf-8")
    ecdh_blocked = False
    try:
        ecdh_decrypt_payslip(
            sim_ks.get_enc_priv("budi"), orig["ecdh_eph_pub_pem"], orig["payslip_nonce_hex"], orig["payslip_ct_hex"], aad
        )
    except InvalidTag:
        ecdh_blocked = True
    c1 = (int(orig["elgamal_c1_x"]), int(orig["elgamal_c1_y"]))
    c2 = (int(orig["elgamal_c2_x"]), int(orig["elgamal_c2_y"]))
    wrong_val = elgamal_decrypt_amount(c1, c2, sim_ks.get_enc_scalar("budi"))
    results.append({
        "id": 3,
        "title": "Unauthorized Decryption",
        "vector": "Karyawan 'budi' mencoba mendekripsi slip milik 'andi'",
        "defense": "Ephemeral ECDH+AES-256-GCM & ECC ElGamal (ECDLP)",
        "blocked": ecdh_blocked and (wrong_val != 12_000_000),
        "detail": f"AES-GCM melempar InvalidTag; ElGamal keluar angka acak ({str(wrong_val)[:16]}...), bukan Rp12.000.000.",
    })

    # 4. Login Replay Attack
    nonce = svc.create_auth_challenge("andi")
    sig = ecdsa_sign_bytes(sim_ks.get_ecdsa_priv("andi"), f"LOGIN:andi:{nonce}".encode("utf-8"))
    ok1, _ = svc.verify_auth_challenge("andi", nonce, sig)
    ok2, msg2 = svc.verify_auth_challenge("andi", nonce, sig)
    results.append({
        "id": 4,
        "title": "Login Replay Attack",
        "vector": "Mengirim ulang paket signature challenge login yang sudah sah",
        "defense": "Single-Use Nonce Challenge-Response (used=1 di SQLite)",
        "blocked": ok1 and (not ok2),
        "detail": f"Login #1 sah -> Login #2 ditolak: {msg2}",
    })

    # 5. Double-Claim Attack
    rec = svc.claim_payroll("andi", pid)
    try:
        svc.claim_payroll("andi", pid)
        results.append({"id": 5, "title": "Double-Claim Attack", "blocked": False, "detail": "Klaim ganda lolos!"})
    except ValueError as e:
        results.append({
            "id": 5,
            "title": "Double-Claim Attack",
            "vector": "Karyawan mengklaim ulang Payroll ID yang berstatus CLAIMED",
            "defense": "Status Guard + Unique Constraint + ECDSA Signed Receipt",
            "blocked": True,
            "detail": f"Klaim #1 sukses (Receipt #{rec['receipt_id']}) -> Klaim #2 ditolak: {e}",
        })

    return results


def _avg_ms(fn: Callable[[], Any], iterations: int) -> float:
    t0 = time.perf_counter()
    for _ in range(iterations):
        fn()
    return ((time.perf_counter() - t0) * 1000.0) / iterations


def run_benchmark_data() -> Dict[str, Any]:
    sample_msg = b"ECC-Pay benchmark payload untuk pengujian integritas tanda tangan digital."
    sample_slip = {
        "employee": "andi", "period": "2026-12", "base_salary": 10_000_000,
        "allowance": 2_500_000, "deduction": 500_000, "net_salary": 12_000_000,
        "bank_account": "BCA-1234567890",
    }
    aad = b"1|2026-12"

    ecc_priv = ec.generate_private_key(ec.SECP256R1())
    ecc_pub = ecc_priv.public_key()
    ecc_sig = ecc_priv.sign(sample_msg, ec.ECDSA(hashes.SHA256()))

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    rsa_pub = rsa_priv.public_key()
    rsa_sig = rsa_priv.sign(
        sample_msg,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    ecc_pub_der = ecc_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    rsa_pub_der = rsa_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    ecc_keygen_ms = _avg_ms(lambda: ec.generate_private_key(ec.SECP256R1()), 40)
    rsa_keygen_ms = _avg_ms(lambda: rsa.generate_private_key(65537, 3072), 4)
    ecc_sign_ms = _avg_ms(lambda: ecc_priv.sign(sample_msg, ec.ECDSA(hashes.SHA256())), 40)
    rsa_sign_ms = _avg_ms(
        lambda: rsa_priv.sign(
            sample_msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        ),
        30,
    )
    ecc_ver_ms = _avg_ms(lambda: ecc_pub.verify(ecc_sig, sample_msg, ec.ECDSA(hashes.SHA256())), 40)
    rsa_ver_ms = _avg_ms(
        lambda: rsa_pub.verify(
            rsa_sig,
            sample_msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        ),
        40,
    )

    ecc_pub_pem = ecc_pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    enc_res = ecdh_encrypt_payslip(sample_slip, ecc_pub_pem, aad)
    ecdh_enc_ms = _avg_ms(lambda: ecdh_encrypt_payslip(sample_slip, ecc_pub_pem, aad), 40)
    ecdh_dec_ms = _avg_ms(
        lambda: ecdh_decrypt_payslip(ecc_priv, enc_res["eph_pub_pem"], enc_res["nonce_hex"], enc_res["ct_hex"], aad),
        40,
    )

    pub_nums = ecc_pub.public_numbers()
    pub_pt = (pub_nums.x, pub_nums.y)
    priv_scalar = ecc_priv.private_numbers().private_value
    c1, c2 = elgamal_encrypt_amount(12_000_000, pub_pt)
    elg_enc_ms = _avg_ms(lambda: elgamal_encrypt_amount(12_000_000, pub_pt), 8)
    elg_dec_ms = _avg_ms(lambda: elgamal_decrypt_amount(c1, c2, priv_scalar), 8)

    return {
        "ecc_bits": 256, "rsa_bits": 3072,
        "ecc_pub_bytes": len(ecc_pub_der), "rsa_pub_bytes": len(rsa_pub_der),
        "ecc_sig_bytes": len(ecc_sig), "rsa_sig_bytes": len(rsa_sig),
        "ecc_keygen_ms": ecc_keygen_ms, "rsa_keygen_ms": rsa_keygen_ms,
        "ecc_sign_ms": ecc_sign_ms, "rsa_sign_ms": rsa_sign_ms,
        "ecc_ver_ms": ecc_ver_ms, "rsa_ver_ms": rsa_ver_ms,
        "ecdh_enc_ms": ecdh_enc_ms, "ecdh_dec_ms": ecdh_dec_ms,
        "elg_enc_ms": elg_enc_ms, "elg_dec_ms": elg_dec_ms,
    }


# =============================================================================
# 5. ANTARMUKA DESKTOP GUI POP-UP & ANIMASI (TKINTER)
# =============================================================================

ctk.set_appearance_mode("dark")

# ---- Palet: hitam / cerah / hijau / biru / kuning -------------------------------
COLORS = {
    "bg": "#0B0F14",          # hitam (latar jendela)
    "sidebar": "#0F151C",
    "card": "#151D27",        # permukaan "kaca"
    "card_alt": "#1B2531",    # kaca yang lebih terang
    "border": "#2B3846",      # tepi kaca (highlight 1px)
    "text": "#F4FFF6",        # cerah
    "muted": "#8EA397",
    "green": "#C0FF3E",       # hijau lime (aksen utama)
    "blue": "#4361EE",        # biru
    "amber": "#F1C40F",       # kuning
    "red": "#FF5A6E",         # di luar palet: khusus status gagal / serangan
    # alias nama lama -> kode halaman tidak perlu diubah
    "cyan": "#C0FF3E",
    "indigo": "#4361EE",
    "btn_hover": "#A6E22E",
    # tint gelap untuk badge / latar status
    "tint_green": "#26340F",
    "tint_blue": "#1A2556",
    "tint_red": "#3A1620",
    "tint_amber": "#3A2F08",
}

# ---- Font: SF Pro -> Plus Jakarta Sans -> Segoe UI (otomatis pilih yang terpasang)
FONT_CANDIDATES = ("SF Pro Display", "SF Pro Text", "Plus Jakarta Sans", "PlusJakartaSans",
                   "Segoe UI Variable Display", "Segoe UI")
UI_FONT = FONT_CANDIDATES[-1]   # ditimpa otomatis saat EccPayApp dibuat
MONO_FONT = "Consolas"          # tetap monospace untuk hex / ciphertext


def pick_ui_font(root: tk.Misc) -> str:
    installed = set(tkfont.families(root))
    return next((f for f in FONT_CANDIDATES if f in installed), FONT_CANDIDATES[-1])


def _blend(c1: str, c2: str, t: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02X%02X%02X" % tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def _to_ctkfont(font: Any) -> Any:
    """('Font', 9, 'bold') gaya tk -> CTkFont (px). CTkFont / None dikembalikan apa adanya."""
    if font is None or isinstance(font, ctk.CTkFont):
        return font
    family, size, *style = font
    return ctk.CTkFont(family=family, size=round(float(size) * 1.34), weight="bold" if "bold" in style else "normal")


# ---- Widget pengganti (API mirip tk.Button / tk.Entry / ttk.Combobox) -------------
class PillButton(ctk.CTkButton):
    """Pengganti tk.Button berbentuk pill. Argumen gaya tk (bg, fg, padx, pady, relief...) tetap diterima."""

    def __init__(self, master: Any, text: str = "", font: Any = None, bg: Optional[str] = None,
                 fg: Optional[str] = None, activebackground: Optional[str] = None, padx: int = 16,
                 pady: int = 7, command: Any = None, state: str = "normal", anchor: str = "center", **_ignored: Any) -> None:
        bg = bg or COLORS["green"]
        fnt = _to_ctkfont(font) or ctk.CTkFont(family=UI_FONT, size=13, weight="bold")
        h = max(32, int(pady * 2 + 24))
        ghost = bg in (COLORS["card"], COLORS["card_alt"], COLORS["sidebar"], COLORS["border"])
        self._pad_w = padx * 2 + 16
        self._fnt = fnt
        super().__init__(
            master, text=text, font=fnt, command=command, state=state, anchor=anchor,
            fg_color=bg, text_color=fg or COLORS["bg"], text_color_disabled=COLORS["muted"],
            hover_color=activebackground or _blend(bg, "#FFFFFF", 0.16),
            corner_radius=h // 2, height=h, width=fnt.measure(text) + self._pad_w,
            border_width=1 if ghost else 0, border_color=COLORS["border"],
        )

    def configure(self, require_redraw: bool = False, **kw: Any) -> None:
        if "bg" in kw:
            kw["fg_color"] = kw.pop("bg")
        if "fg" in kw:
            kw["text_color"] = kw.pop("fg")
        if "activebackground" in kw:
            kw["hover_color"] = kw.pop("activebackground")
        elif isinstance(kw.get("fg_color"), str) and kw["fg_color"].startswith("#"):
            kw["hover_color"] = _blend(kw["fg_color"], "#FFFFFF", 0.16)
        if "text" in kw:
            kw["width"] = self._fnt.measure(kw["text"]) + self._pad_w
        for k in ("relief", "cursor", "padx", "pady", "activeforeground", "bd", "borderwidth"):
            kw.pop(k, None)
        super().configure(require_redraw=require_redraw, **kw)

    config = configure   # tk.Button.config(...) tetap jalan


class PillEntry(ctk.CTkEntry):
    """Pengganti tk.Entry (kolom input berbentuk pill)."""

    def __init__(self, master: Any, textvariable: Any = None, font: Any = None, width: int = 30, **_ignored: Any) -> None:
        fnt = _to_ctkfont(font) or ctk.CTkFont(family=UI_FONT, size=14)
        super().__init__(
            master, textvariable=textvariable, font=fnt, width=fnt.measure("0") * width + 28, height=40,
            corner_radius=20, fg_color=COLORS["card_alt"], border_color=COLORS["border"], border_width=1,
            text_color=COLORS["text"],
        )

    def pack(self, **kw: Any) -> None:
        kw.pop("ipady", None)
        super().pack(**kw)

    def grid(self, **kw: Any) -> None:
        kw.pop("ipady", None)
        kw.setdefault("pady", 3)
        super().grid(**kw)


class PillCombo(ctk.CTkComboBox):
    """Pengganti combobox readonly (ttk)."""

    def __init__(self, master: Any, textvariable: Any = None, values: Any = (), state: str = "readonly",
                 width: int = 20, **_ignored: Any) -> None:
        super().__init__(
            master, variable=textvariable, values=list(values), state=state, width=width * 9 + 44, height=38,
            corner_radius=19, font=ctk.CTkFont(family=UI_FONT, size=14), dropdown_font=ctk.CTkFont(family=UI_FONT, size=14),
            fg_color=COLORS["card_alt"], border_color=COLORS["border"], border_width=1,
            button_color=COLORS["border"], button_hover_color=COLORS["blue"], text_color=COLORS["text"],
            dropdown_fg_color=COLORS["card_alt"], dropdown_hover_color=COLORS["blue"], dropdown_text_color=COLORS["text"],
        )


class PillTag(ctk.CTkLabel):
    """Label pill (badge). .config(text=, fg=, bg=) gaya tk tetap bisa dipakai."""

    def configure(self, require_redraw: bool = False, **kw: Any) -> None:
        if "bg" in kw:
            kw["fg_color"] = kw.pop("bg")
        if "fg" in kw:
            kw["text_color"] = kw.pop("fg")
        super().configure(require_redraw=require_redraw, **kw)

    config = configure


class _CardBody(ctk.CTkFrame):
    """Isi kartu kaca: pack/grid/place/destroy diteruskan ke bingkai luar (yang bulat)."""
    _outer: Any = None
    _dying = False

    def pack(self, **kw: Any) -> None:
        self._outer.pack(**kw)

    def grid(self, **kw: Any) -> None:
        self._outer.grid(**kw)

    def place(self, **kw: Any) -> None:
        self._outer.place(**kw)

    def pack_forget(self) -> None:
        self._outer.pack_forget()

    def grid_forget(self) -> None:
        self._outer.grid_forget()

    def pack_propagate(self, flag: Any = None) -> Any:
        return self._outer.pack_propagate(flag) if flag is not None else None

    def destroy(self) -> None:
        if self._outer is not None and not self._dying:
            self._dying = True
            self._outer.destroy()       # menghancurkan body juga (lewat cabang else di bawah)
        else:
            super().destroy()


def GlassCard(master: Any, padx: int = 16, pady: int = 12, width: Optional[int] = None, fg: Optional[str] = None) -> _CardBody:
    """Pengganti tk.Frame(bg=card, padx, pady, highlightthickness=1): kartu rounded bergaya kaca."""
    outer = ctk.CTkFrame(master, corner_radius=26, fg_color=fg or COLORS["card"], border_width=1, border_color=COLORS["border"])
    if width:
        outer.configure(width=width)
    body = _CardBody(outer, fg_color="transparent", corner_radius=0)
    body._outer = outer
    ctk.CTkFrame.pack(body, fill="both", expand=True, padx=padx + 6, pady=pady + 4)
    return body


class CryptoProcessPopup(ctk.CTkToplevel):
    """
    Pop-up modal beranimasi (glass card): alur kriptografi step-by-step
    (paket data bergerak di Canvas + progress pill + daftar langkah).
    """
    CW = 612  # lebar canvas pipeline

    def __init__(
        self,
        parent: tk.Widget,
        title: str,
        subtitle: str,
        nodes: List[str],
        steps: List[Tuple[str, Callable[[], str]]],
        on_complete: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent, fg_color=COLORS["bg"])
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)

        w, h = 680, 560
        parent.update_idletasks()
        px = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        py = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry(f"{w}x{h}+{max(40, px)}+{max(40, py)}")
        self.after(150, self._grab)

        self.nodes = nodes
        self.steps = steps
        self.on_complete = on_complete
        self.current_step = 0
        self.packet_t = 0.0
        self.running = True
        self.failed = False

        def glass(**kw: Any) -> ctk.CTkFrame:
            return ctk.CTkFrame(self, corner_radius=26, fg_color=COLORS["card"], border_width=1, border_color=COLORS["border"], **kw)

        # Header
        hdr = glass()
        hdr.pack(fill="x", padx=18, pady=(18, 10))
        ctk.CTkLabel(hdr, text=title, font=ctk.CTkFont(UI_FONT, 19, "bold"), text_color=COLORS["green"]).pack(anchor="w", padx=22, pady=(14, 0))
        ctk.CTkLabel(hdr, text=subtitle, font=ctk.CTkFont(UI_FONT, 12), text_color=COLORS["muted"]).pack(anchor="w", padx=22, pady=(0, 14))

        # Pipeline animasi + progress pill
        pipe = glass()
        pipe.pack(fill="x", padx=18, pady=(0, 10))
        self.canvas = tk.Canvas(pipe, width=self.CW, height=104, bg=COLORS["card"], highlightthickness=0)
        self.canvas.pack(padx=14, pady=(10, 4))
        self.progress = ctk.CTkProgressBar(pipe, height=10, corner_radius=5, fg_color=COLORS["border"], progress_color=COLORS["green"])
        self.progress.set(0)
        self.progress.pack(fill="x", padx=24, pady=(0, 14))

        # Daftar langkah
        list_frame = ctk.CTkFrame(self, fg_color="transparent")
        list_frame.pack(fill="both", expand=True, padx=18)
        self.step_labels: List[Tuple[ctk.CTkLabel, ctk.CTkLabel, ctk.CTkLabel]] = []
        for idx, (label_text, _) in enumerate(self.steps):
            row = ctk.CTkFrame(list_frame, corner_radius=20, fg_color=COLORS["card_alt"])
            row.pack(fill="x", pady=3)
            icon_lbl = ctk.CTkLabel(row, text="○", width=28, font=ctk.CTkFont(UI_FONT, 15, "bold"), text_color=COLORS["muted"])
            icon_lbl.pack(side="left", padx=(12, 0), pady=8)
            title_lbl = ctk.CTkLabel(row, text=f"{idx + 1}. {label_text}", font=ctk.CTkFont(UI_FONT, 12, "bold"), text_color=COLORS["text"])
            title_lbl.pack(side="left", padx=(4, 8))
            detail_lbl = ctk.CTkLabel(row, text="Menunggu...", font=ctk.CTkFont(MONO_FONT, 11), text_color=COLORS["muted"])
            detail_lbl.pack(side="right", padx=14)
            self.step_labels.append((icon_lbl, title_lbl, detail_lbl))

        # Footer
        ftr = ctk.CTkFrame(self, fg_color="transparent")
        ftr.pack(fill="x", padx=18, pady=14)
        self.status_lbl = ctk.CTkLabel(ftr, text="Menjalankan operasi kriptografi ECC...", font=ctk.CTkFont(UI_FONT, 12), text_color=COLORS["amber"])
        self.status_lbl.pack(side="left", padx=6)
        self.close_btn = PillButton(
            ftr, text="Tutup & Lanjutkan", font=(UI_FONT, 9, "bold"), bg=COLORS["border"], fg=COLORS["muted"],
            state="disabled", padx=18, pady=6, command=self._close,
        )
        self.close_btn.pack(side="right")

        self._draw_pipeline()
        self.after(40, self._animate_canvas)
        self.after(280, self._run_next_step)

    def _grab(self) -> None:
        try:
            self.grab_set()
            self.focus_force()
        except tk.TclError:
            if self.winfo_exists():
                self.after(100, self._grab)

    def _draw_pipeline(self) -> None:
        cv = self.canvas
        cv.delete("all")
        n = len(self.nodes)
        xs = [64 + i * ((self.CW - 128) / max(1, n - 1)) for i in range(n)]
        y = 46

        for i in range(n - 1):
            col = COLORS["green"] if i < self.current_step else COLORS["border"]
            cv.create_line(xs[i] + 28, y, xs[i + 1] - 28, y, fill=col, width=4, capstyle="round")

        if self.running and not self.failed and n > 1:
            seg = min(self.current_step, n - 2)
            x1, x2 = xs[seg] + 28, xs[seg + 1] - 28
            px = x1 + (x2 - x1) * self.packet_t
            cv.create_oval(px - 14, y - 14, px + 14, y + 14, outline=COLORS["blue"], width=2)
            cv.create_oval(px - 7, y - 7, px + 7, y + 7, fill=COLORS["amber"], outline="")

        for i, name in enumerate(self.nodes):
            x = xs[i]
            bad = self.failed and i == min(self.current_step, n - 1)
            if bad:
                fill, outline, fg = COLORS["tint_red"], COLORS["red"], COLORS["red"]
            elif i < self.current_step or (not self.running and not self.failed):
                fill, outline, fg = COLORS["green"], COLORS["green"], COLORS["bg"]
            elif i == self.current_step:
                fill, outline, fg = COLORS["tint_blue"], COLORS["blue"], COLORS["text"]
            else:
                fill, outline, fg = COLORS["card_alt"], COLORS["border"], COLORS["muted"]
            cv.create_oval(x - 24, y - 24, x + 24, y + 24, fill=fill, outline=outline, width=2)
            short = "✕" if bad else (str(i + 1) if (i >= self.current_step and self.running) else "✓")
            cv.create_text(x, y, text=short, fill=fg, font=(UI_FONT, 11, "bold"))
            cv.create_text(x, y + 40, text=name, fill=COLORS["muted"], font=(UI_FONT, 8, "bold"))

    def _animate_canvas(self) -> None:
        if not self.winfo_exists():
            return
        if self.running:
            self.packet_t = (self.packet_t + 0.08) % 1.0
            self._draw_pipeline()
            self.after(35, self._animate_canvas)

    def _run_next_step(self) -> None:
        if not self.winfo_exists():
            return
        if self.current_step >= len(self.steps):
            self.running = False
            self.progress.set(1)
            self._draw_pipeline()
            self.status_lbl.configure(text="Seluruh proses kriptografi berhasil diverifikasi!", text_color=COLORS["green"])
            self.close_btn.configure(state="normal", bg=COLORS["green"], fg=COLORS["bg"])
            return

        icon_lbl, _, detail_lbl = self.step_labels[self.current_step]
        icon_lbl.configure(text="◉", text_color=COLORS["blue"])
        detail_lbl.configure(text="Memproses...", text_color=COLORS["blue"])
        self.update_idletasks()

        _, fn = self.steps[self.current_step]
        try:
            summary = fn()
            icon_lbl.configure(text="✓", text_color=COLORS["green"])
            detail_lbl.configure(text=summary[:46], text_color=COLORS["green"])
            self.current_step += 1
            self.progress.set(self.current_step / max(1, len(self.steps)))
            self.after(320, self._run_next_step)
        except Exception as exc:
            self.failed = True
            self.running = False
            icon_lbl.configure(text="✕", text_color=COLORS["red"])
            detail_lbl.configure(text=str(exc)[:46], text_color=COLORS["red"])
            self.progress.configure(progress_color=COLORS["red"])
            self._draw_pipeline()
            self.status_lbl.configure(text=f"Gagal: {str(exc)[:60]}", text_color=COLORS["red"])
            self.close_btn.configure(state="normal", bg=COLORS["red"], fg="#FFFFFF")

    def _close(self) -> None:
        cb = self.on_complete if not self.failed else None
        self.destroy()
        if cb:
            cb()


class EccPayApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__(fg_color=COLORS["bg"])
        global UI_FONT
        UI_FONT = pick_ui_font(self)

        self.title("ECC-Pay — Secure E-Payroll & Salary Claim System (NIST P-256)")
        sc = self._get_window_scaling()
        w = min(1240, int(self.winfo_screenwidth() / sc) - 40)
        h = min(780, int(self.winfo_screenheight() / sc) - 90)
        self.geometry(f"{w}x{h}")
        # Keep the window freely resizable; page content can scroll as needed.
        self.minsize(640, 480)

        self.db = InMemoryDatabase()
        self.keystore = RamKeyStore()
        self.service = PayrollService(self.db, self.keystore)
        self.service.seed_demo_data()

        self.logged_hr: Optional[str] = None
        self.logged_emp: Optional[str] = None
        self.header_phase = 0.0
        self.math_anim_job: Optional[str] = None
        self.attack_anim_job: Optional[str] = None
        self._responsive_callbacks: List[Callable[[int], None]] = []
        self._resize_job: Optional[str] = None

        self._configure_ttk_styles()
        self._build_layout()
        self._show_page("dashboard")
        self._animate_header_logo()
        self.bind("<Configure>", self._on_window_resize, add="+")

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        edge = COLORS["card_alt"]
        style.configure(
            "Dark.Treeview", background=edge, foreground=COLORS["text"], fieldbackground=edge,
            rowheight=32, borderwidth=0, bordercolor=edge, lightcolor=edge, darkcolor=edge, font=(MONO_FONT, 9),
        )
        style.configure(
            "Dark.Treeview.Heading", background=COLORS["card"], foreground=COLORS["green"], relief="flat",
            borderwidth=0, padding=(10, 8), font=(UI_FONT, 9, "bold"),
        )
        style.map("Dark.Treeview", background=[("selected", COLORS["green"])], foreground=[("selected", COLORS["bg"])])
        style.map("Dark.Treeview.Heading", background=[("active", COLORS["card_alt"])])
        style.configure("Vertical.TScrollbar", background=COLORS["border"], troughcolor=COLORS["card"], borderwidth=0, arrowsize=12)

    def _build_layout(self) -> None:
        self.shell = ctk.CTkFrame(self, fg_color="transparent")
        self.shell.pack(fill="both", expand=True, padx=16, pady=16)

        # ===== SIDEBAR: panel kaca melayang, sudut membulat =====
        sidebar = ctk.CTkFrame(self.shell, width=256, corner_radius=32, fg_color=COLORS["sidebar"], border_width=1, border_color=COLORS["border"])
        sidebar.pack(side="left", fill="y", padx=(0, 16))
        sidebar.pack_propagate(False)
        self.sidebar = sidebar

        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=20, pady=(22, 4))
        self.logo_canvas = tk.Canvas(brand, width=48, height=44, bg=COLORS["sidebar"], highlightthickness=0)
        self.logo_canvas.pack(side="left")
        title_box = ctk.CTkFrame(brand, fg_color="transparent")
        title_box.pack(side="left", padx=8)
        ctk.CTkLabel(title_box, text="ECC-Pay", font=ctk.CTkFont(UI_FONT, 22, "bold"), text_color=COLORS["text"]).pack(anchor="w")
        ctk.CTkLabel(title_box, text="NIST P-256 • E-Payroll", font=ctk.CTkFont(UI_FONT, 11), text_color=COLORS["muted"]).pack(anchor="w")

        ctk.CTkLabel(sidebar, text="NAVIGASI SISTEM", font=ctk.CTkFont(UI_FONT, 11, "bold"), text_color=COLORS["muted"]).pack(anchor="w", padx=28, pady=(20, 6))

        self.nav_buttons: Dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("dashboard", "📊  Dashboard & SQLite"),
            ("register", "🔑  Registrasi User"),
            ("hr", "💼  Portal HR (Terbit Gaji)"),
            ("employee", "💳  Portal Karyawan (Klaim)"),
            ("audit", "🛡️  Audit Struk Klaim"),
            ("math", "📐  Demo Matematika ECC"),
            ("attacks", "⚔️  Simulasi 5 Serangan"),
            ("benchmark", "⚡  Benchmark ECC vs RSA"),
        ]
        for key, label in nav_items:
            btn = ctk.CTkButton(
                sidebar, text=label, anchor="w", height=42, corner_radius=21, font=ctk.CTkFont(UI_FONT, 13, "bold"),
                fg_color="transparent", text_color=COLORS["text"], hover_color=COLORS["card_alt"],
                command=lambda k=key: self._show_page(k),
            )
            btn.pack(fill="x", padx=14, pady=2)
            self.nav_buttons[key] = btn

        info_card = ctk.CTkFrame(sidebar, corner_radius=26, fg_color=COLORS["green"])
        info_card.pack(side="bottom", fill="x", padx=14, pady=14)
        ctk.CTkLabel(info_card, text="Arsitektur Zero-Clutter", font=ctk.CTkFont(UI_FONT, 13, "bold"), text_color=COLORS["bg"]).pack(anchor="w", padx=18, pady=(14, 2))
        ctk.CTkLabel(
            info_card, text="• 1 file Python tunggal\n• Private key hanya di RAM\n• Akun demo siap uji:\n   HR: hr_admin\n   Karyawan: andi, budi",
            font=ctk.CTkFont(UI_FONT, 11), text_color=COLORS["bg"], justify="left",
        ).pack(anchor="w", padx=18, pady=(0, 14))

        # ===== KOLOM KANAN: top bar pill + konten =====
        main = ctk.CTkFrame(self.shell, fg_color="transparent")
        main.pack(side="left", fill="both", expand=True)

        topbar = ctk.CTkFrame(main, height=64, corner_radius=32, fg_color=COLORS["card"], border_width=1, border_color=COLORS["border"])
        topbar.pack(fill="x", pady=(0, 16))
        topbar.pack_propagate(False)
        self.topbar = topbar
        self.topbar_title = ctk.CTkLabel(
            topbar, text="Secure E-Payroll  •  P-256",
            font=ctk.CTkFont(UI_FONT, 12), text_color=COLORS["muted"],
        )
        self.topbar_title.pack(side="left", padx=26)

        right_hdr = ctk.CTkFrame(topbar, fg_color="transparent")
        right_hdr.pack(side="right", padx=14)
        self.right_hdr = right_hdr
        self.ram_pill = PillTag(
            right_hdr, text="RAM Keystore: 3 Users (0 Disk Files)", width=262, height=34, corner_radius=17,
            font=ctk.CTkFont(MONO_FONT, 11, "bold"), text_color=COLORS["bg"], fg_color=COLORS["green"],
        )
        self.ram_pill.pack(side="left", padx=5)
        PillTag(
            right_hdr, text="SQLite :memory:", width=140, height=34, corner_radius=17,
            font=ctk.CTkFont(MONO_FONT, 11, "bold"), text_color="#FFFFFF", fg_color=COLORS["blue"],
        ).pack(side="left", padx=5)
        PillButton(
            right_hdr, text="↻ Reset Demo", font=(UI_FONT, 8, "bold"), bg=COLORS["card_alt"], fg=COLORS["amber"],
            padx=10, pady=5, command=self._reset_demo,
        ).pack(side="left", padx=(5, 0))

        self.content = ctk.CTkScrollableFrame(
            main, fg_color="transparent", scrollbar_button_color=COLORS["border"],
            scrollbar_button_hover_color=COLORS["green"],
        )
        self.content.pack(fill="both", expand=True, padx=4)

    def _on_window_resize(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        if self._resize_job:
            self.after_cancel(self._resize_job)
        self._resize_job = self.after(80, self._apply_responsive_layout)

    def _apply_responsive_layout(self) -> None:
        self._resize_job = None
        width = self.winfo_width()
        compact = width < 980
        very_compact = width < 780
        self.sidebar.configure(width=190 if compact else 256)
        self.topbar.configure(height=198 if very_compact else (106 if compact else 64))
        self.topbar_title.pack_forget()
        self.right_hdr.pack_forget()
        for child in self.right_hdr.winfo_children():
            child.pack_forget()
        if compact:
            self.topbar_title.pack(side="top", anchor="w", padx=20, pady=(10, 0))
            self.right_hdr.pack(side="top", anchor="w", padx=12, pady=(3, 8))
            if very_compact:
                for child in self.right_hdr.winfo_children():
                    child.pack(anchor="w", pady=2)
            else:
                for child in self.right_hdr.winfo_children():
                    child.pack(side="left", padx=5)
        else:
            self.topbar_title.pack(side="left", padx=26)
            self.right_hdr.pack(side="right", padx=14)
            for child in self.right_hdr.winfo_children():
                child.pack(side="left", padx=5)
        for callback in tuple(self._responsive_callbacks):
            callback(width)

    def _register_responsive(self, callback: Callable[[int], None]) -> None:
        self._responsive_callbacks.append(callback)
        callback(self.winfo_width())

    def _animate_header_logo(self) -> None:
        if not self.winfo_exists():
            return
        c = self.logo_canvas
        c.delete("all")
        self.header_phase += 0.14
        pts = []
        for i in range(24):
            t = -1.6 + (i / 23.0) * 3.2
            x = 24 + t * 11
            val = max(0.0, t * t * t - 1.2 * t + 1.1)
            y_off = math.sqrt(val) * 6.5
            pts.append((x, 22 - y_off))
        for i in range(len(pts) - 1):
            c.create_line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], fill=COLORS["cyan"], width=2)
            c.create_line(pts[i][0], 44 - pts[i][1], pts[i + 1][0], 44 - pts[i + 1][1], fill=COLORS["indigo"], width=2)
        idx = int((math.sin(self.header_phase) * 0.5 + 0.5) * (len(pts) - 1))
        px, py = pts[idx]
        c.create_oval(px - 3.5, py - 3.5, px + 3.5, py + 3.5, fill=COLORS["amber"], outline="#FFFFFF")
        self.after(60, self._animate_header_logo)

    def _update_pills(self) -> None:
        self.ram_pill.config(text=f"RAM Keystore: {self.keystore.count()} Users (0 Disk Files)")

    def _reset_demo(self) -> None:
        self.service.seed_demo_data()
        self.logged_hr = None
        self.logged_emp = None
        self._update_pills()
        self._show_page("dashboard")
        messagebox.showinfo("Reset Berhasil", "Data demo & RAM Keystore berhasil di-reset.\nAkun siap pakai: hr_admin, andi, budi.")

    def _clear_content(self) -> None:
        self._responsive_callbacks.clear()
        if self.math_anim_job:
            try:
                self.after_cancel(self.math_anim_job)
            except Exception:
                pass
            self.math_anim_job = None
        if self.attack_anim_job:
            try:
                self.after_cancel(self.attack_anim_job)
            except Exception:
                pass
            self.attack_anim_job = None
        for w in self.content.winfo_children():
            w.destroy()

    def _show_page(self, page_key: str) -> None:
        self._clear_content()
        self._update_pills()
        for k, btn in self.nav_buttons.items():
            if k == page_key:
                btn.configure(fg_color=COLORS["green"], text_color=COLORS["bg"], hover_color=COLORS["green"])
            else:
                btn.configure(fg_color="transparent", text_color=COLORS["text"], hover_color=COLORS["card_alt"])

        pages = {
            "dashboard": self._render_dashboard,
            "register": self._render_register,
            "hr": self._render_hr_portal,
            "employee": self._render_employee_portal,
            "audit": self._render_audit,
            "math": self._render_math_demo,
            "attacks": self._render_attacks,
            "benchmark": self._render_benchmark,
        }
        pages[page_key]()

    def _page_header(self, title: str, subtitle: str) -> None:
        title_lbl = tk.Label(self.content, text=title, font=(UI_FONT, 20, "bold"), fg=COLORS["text"], bg=COLORS["bg"], justify="left")
        title_lbl.pack(anchor="w")
        subtitle_lbl = tk.Label(self.content, text=subtitle, font=(UI_FONT, 10), fg=COLORS["muted"], bg=COLORS["bg"], justify="left", wraplength=900)
        subtitle_lbl.pack(anchor="w", pady=(2, 14))

        def wrap_header(window_width: int) -> None:
            available = max(300, window_width - (240 if window_width < 980 else 330))
            title_lbl.configure(wraplength=available)
            subtitle_lbl.configure(wraplength=available)

        self._register_responsive(wrap_header)

    # -------------------------------------------------------------------------
    # PAGE 1: DASHBOARD & LIVE SQLITE INSPECTOR
    # -------------------------------------------------------------------------
    def _render_dashboard(self) -> None:
        self._page_header(
            "Dashboard & Live Encrypted SQLite Inspector",
            "Pantau statistik sistem dan buktikan bahwa data gaji di SQLite tersimpan dalam bentuk ciphertext ECC.",
        )

        users = self.db.list_users()
        payrolls = self.db.list_all_payrolls()
        claimed_cnt = sum(1 for p in payrolls if p["status"] == "CLAIMED")

        kpi_frame = tk.Frame(self.content, bg=COLORS["bg"])
        kpi_frame.pack(fill="x", pady=(0, 14))
        kpis = [
            ("Total Pengguna", str(len(users)), "HR & Karyawan terdaftar", COLORS["green"], COLORS["bg"]),
            ("Slip Diterbitkan", str(len(payrolls)), "Terenkripsi ElGamal + ECDH", COLORS["blue"], "#FFFFFF"),
            ("Gaji Diklaim", f"{claimed_cnt} / {len(payrolls)}", "Memiliki ECDSA Receipt sah", COLORS["amber"], COLORS["bg"]),
            ("Kunci Privat di RAM", f"{self.keystore.count() * 2} Keys", "Key Separation (0 file disk)", COLORS["text"], COLORS["bg"]),
        ]
        for title, val, sub, card_bg, fg in kpis:
            card = ctk.CTkFrame(kpi_frame, corner_radius=28, fg_color=card_bg)
            card.pack(side="left", fill="x", expand=True, padx=6)
            ctk.CTkLabel(card, text=title, font=ctk.CTkFont(UI_FONT, 12, "bold"), text_color=fg).pack(anchor="w", padx=20, pady=(16, 0))
            ctk.CTkLabel(card, text=val, font=ctk.CTkFont(UI_FONT, 30, "bold"), text_color=fg).pack(anchor="w", padx=20)
            ctk.CTkLabel(card, text=sub, font=ctk.CTkFont(UI_FONT, 11), text_color=fg).pack(anchor="w", padx=20, pady=(0, 16))

        def layout_kpis(window_width: int) -> None:
            for child in kpi_frame.winfo_children():
                child.pack_forget()
            if window_width < 980:
                for child in kpi_frame.winfo_children():
                    child.pack(fill="x", padx=6, pady=3)
            else:
                for child in kpi_frame.winfo_children():
                    child.pack(side="left", fill="x", expand=True, padx=6)

        self._register_responsive(layout_kpis)

        insp_card = GlassCard(self.content, padx=14, pady=12)
        insp_card.pack(fill="both", expand=True)

        top_row = tk.Frame(insp_card, bg=COLORS["card"])
        top_row.pack(fill="x", pady=(0, 8))
        tk.Label(top_row, text="Inspeksi Tabel SQLite (Ciphertext & Public Keys)", font=(UI_FONT, 11, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(side="left")

        tree_container = tk.Frame(insp_card, bg=COLORS["card"])
        tree_container.pack(fill="both", expand=True)

        def load_table(tname: str) -> None:
            for w in tree_container.winfo_children():
                w.destroy()

            if tname == "payrolls":
                cols = ("id", "emp", "period", "status", "elgamal_c2_x", "aes_gcm_ct", "hr_ecdsa_sig")
                headers = ("ID", "Emp ID", "Periode", "Status", "ECC ElGamal C2.x (Ciphertext)", "AES-256-GCM Ciphertext", "HR ECDSA Sig")
                rows = [
                    (p["id"], p["employee_id"], p["period"], p["status"], p["elgamal_c2_x"][:24] + "...", p["payslip_ct_hex"][:24] + "...", p["hr_signature_hex"][:24] + "...")
                    for p in self.db.list_all_payrolls()
                ]
            elif tname == "users":
                cols = ("id", "username", "full_name", "role", "enc_pub_x", "ecdsa_pub")
                headers = ("ID", "Username", "Nama Lengkap", "Role", "Enc Public Key Q.x (P-256)", "ECDSA Public Key")
                rows = [
                    (u["id"], u["username"], u["full_name"], u["role"], u["enc_pub_x"][:26] + "...", u["ecdsa_pub_pem"].splitlines()[1][:26] + "...")
                    for u in self.db.list_users()
                ]
            else:
                cols = ("id", "payroll_id", "emp_id", "claim_nonce", "claimed_at", "emp_sig")
                headers = ("ID", "Payroll ID", "Emp ID", "Claim Nonce", "Claimed At (UTC)", "Employee ECDSA Receipt Sig")
                rows = [
                    (r["id"], r["payroll_id"], r["employee_id"], r["claim_nonce"][:20] + "...", r["claimed_at"][:19], r["employee_signature_hex"][:26] + "...")
                    for r in self.db.list_all_receipts()
                ]

            tree = ttk.Treeview(tree_container, columns=cols, show="headings", style="Dark.Treeview")
            for c, h in zip(cols, headers):
                tree.heading(c, text=h)
                tree.column(c, width=120 if c not in ("id", "emp", "emp_id", "payroll_id", "period", "status", "role") else 75, anchor="w")
            for r in rows:
                tree.insert("", "end", values=r)
            tree.pack(fill="both", expand=True)

        for tname, label in [("payrolls", "Tabel payrolls (Ciphertext)"), ("users", "Tabel users (Public Keys)"), ("claim_receipts", "Tabel claim_receipts")]:
            PillButton(
                top_row, text=label, font=(UI_FONT, 8, "bold"),
                bg=COLORS["card_alt"], fg=COLORS["cyan"], relief="flat", padx=10, pady=4,
                cursor="hand2", command=lambda t=tname: load_table(t),
            ).pack(side="right", padx=4)

        load_table("payrolls")

    # -------------------------------------------------------------------------
    # PAGE 2: REGISTRASI USER & RAM KEYGEN POP-UP
    # -------------------------------------------------------------------------
    def _render_register(self) -> None:
        self._page_header(
            "Registrasi Pengguna & Generasi Kunci ECC (In-Memory)",
            "Membangkitkan 2 pasang kunci NIST P-256 terpisah (ECDSA & Enkripsi) langsung ke RAM Keystore.",
        )
        card = GlassCard(self.content, padx=22, pady=20)
        card.pack(fill="x")

        u_var = tk.StringVar()
        n_var = tk.StringVar()
        r_var = tk.StringVar(value="EMPLOYEE")

        for lbl, var in [("Username (tanpa spasi)", u_var), ("Nama Lengkap", n_var)]:
            tk.Label(card, text=lbl, font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(anchor="w", pady=(6, 2))
            PillEntry(card, textvariable=var, font=(UI_FONT, 10), bg=COLORS["card_alt"], fg=COLORS["text"], insertbackground=COLORS["cyan"], relief="flat", width=40).pack(anchor="w", ipady=6)

        tk.Label(card, text="Role Pengguna", font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(anchor="w", pady=(10, 4))
        ctk.CTkSegmentedButton(
            card, values=["EMPLOYEE", "HR"], variable=r_var, height=38, corner_radius=19,
            font=ctk.CTkFont(UI_FONT, 12, "bold"), fg_color=COLORS["card_alt"], unselected_color=COLORS["card_alt"],
            unselected_hover_color=COLORS["border"], selected_color=COLORS["blue"], selected_hover_color=COLORS["blue"],
            text_color="#FFFFFF",
        ).pack(anchor="w")

        def do_register() -> None:
            uname, fname, role = u_var.get().strip(), n_var.get().strip(), r_var.get()
            if not uname or not fname:
                messagebox.showwarning("Input Kurang", "Isi Username dan Nama Lengkap terlebih dahulu.")
                return
            reg_holder: Dict[str, Any] = {}

            def step1() -> str:
                if self.db.get_user_by_username(uname):
                    raise ValueError(f"Username '{uname}' sudah terdaftar!")
                return f"Validasi user '{uname}' ({role}) OK"

            def step2() -> str:
                reg_holder["data"] = self.service.register_user(uname, fname, role)
                return "2 pasang kunci P-256 disimpan di RAM"

            def step3() -> str:
                x_prev = reg_holder["data"]["enc_pub_x"][:18]
                return f"Public Key Q.x={x_prev}... tersimpan di SQLite"

            CryptoProcessPopup(
                self,
                title="Generasi Kunci ECC NIST P-256",
                subtitle="Key Separation: ECDSA Keypair + Encryption Keypair (RAM Only)",
                nodes=["Validasi", "KeyGen P-256", "RAM Vault", "SQLite PubKey"],
                steps=[
                    ("Validasi identitas & keunikan username", step1),
                    ("Bangkitkan kunci ECDSA & ECDH/ElGamal ke RAM", step2),
                    ("Simpan Public Key ke database SQLite", step3),
                ],
                on_complete=lambda: (u_var.set(""), n_var.set(""), self._update_pills(), self._show_page("register")),
            )

        PillButton(
            card, text="🔑  Daftar & Bangkitkan Kunci ECC", font=(UI_FONT, 10, "bold"),
            bg=COLORS["cyan"], fg=COLORS["bg"], relief="flat", padx=18, pady=9, cursor="hand2", command=do_register,
        ).pack(anchor="w", pady=(16, 0))

        list_card = GlassCard(self.content, padx=16, pady=12)
        list_card.pack(fill="both", expand=True, pady=(14, 0))
        tk.Label(list_card, text="Pengguna Aktif di Sesi Ini", font=(UI_FONT, 10, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(anchor="w", pady=(0, 8))
        tree = ttk.Treeview(list_card, columns=("id", "u", "n", "r", "qx"), show="headings", style="Dark.Treeview")
        for c, h, w in [("id", "ID", 50), ("u", "Username", 130), ("n", "Nama Lengkap", 200), ("r", "Role", 100), ("qx", "Encryption PubKey Q.x (P-256)", 340)]:
            tree.heading(c, text=h)
            tree.column(c, width=w)
        for u in self.db.list_users():
            tree.insert("", "end", values=(u["id"], u["username"], u["full_name"], u["role"], u["enc_pub_x"][:42] + "..."))
        tree.pack(fill="both", expand=True)

    # -------------------------------------------------------------------------
    # PAGE 3: PORTAL HR (PASSWORDLESS LOGIN + ISSUE PAYROLL)
    # -------------------------------------------------------------------------
    def _render_hr_portal(self) -> None:
        self._page_header(
            "Portal HR — Autentikasi ECDSA & Penerbitan Slip Gaji Aman",
            "Login tanpa password via Challenge-Response ECDSA, lalu terbitkan slip terenkripsi ElGamal + ECDH/AES-GCM.",
        )

        auth_card = GlassCard(self.content, padx=16, pady=12)
        auth_card.pack(fill="x", pady=(0, 12))

        hrs = [u["username"] for u in self.db.list_users(role="HR")]
        hr_var = tk.StringVar(value=self.logged_hr or (hrs[0] if hrs else ""))

        tk.Label(auth_card, text="Akun HR:", font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(side="left")
        PillCombo(auth_card, textvariable=hr_var, values=hrs, state="readonly", width=18).pack(side="left", padx=8)

        def do_hr_login() -> None:
            uname = hr_var.get()
            if not uname:
                return
            state: Dict[str, Any] = {}

            def s1() -> str:
                state["nonce"] = self.service.create_auth_challenge(uname)
                return f"Nonce: {state['nonce'][:22]}..."

            def s2() -> str:
                priv = self.keystore.get_ecdsa_priv(uname)
                state["sig"] = ecdsa_sign_bytes(priv, f"LOGIN:{uname}:{state['nonce']}".encode("utf-8"))
                return f"ECDSA Sig: {state['sig'][:22]}..."

            def s3() -> str:
                ok, msg = self.service.verify_auth_challenge(uname, state["nonce"], state["sig"])
                if not ok:
                    raise ValueError(msg)
                self.logged_hr = uname
                return "Verifikasi Public Key HR VALID!"

            CryptoProcessPopup(
                self,
                title="Login HR Tanpa Password (ECDSA)",
                subtitle=f"Challenge-Response Authentication untuk '{uname}'",
                nodes=["Server Nonce", "ECDSA Sign", "Verify PubKey", "Akses HR"],
                steps=[
                    ("Server menerbitkan Challenge Nonce 256-bit", s1),
                    ("Klien menandatangani Nonce dengan ECDSA PrivKey (RAM)", s2),
                    ("Server memverifikasi tanda tangan & menandai Nonce terpakai", s3),
                ],
                on_complete=lambda: self._show_page("hr"),
            )

        PillButton(
            auth_card, text="🔓  Login ECDSA Tanpa Password", font=(UI_FONT, 9, "bold"),
            bg=COLORS["cyan"], fg=COLORS["bg"], relief="flat", padx=14, pady=6, cursor="hand2", command=do_hr_login,
        ).pack(side="left", padx=6)

        status_txt = f"✓ Sesi HR Aktif: {self.logged_hr}" if self.logged_hr else "Belum login (klik tombol Login ECDSA)"
        status_col = COLORS["green"] if self.logged_hr else COLORS["amber"]
        tk.Label(auth_card, text=status_txt, font=(UI_FONT, 9, "bold"), fg=status_col, bg=COLORS["card"]).pack(side="right")

        form_card = GlassCard(self.content, padx=20, pady=16)
        form_card.pack(fill="both", expand=True)

        tk.Label(form_card, text="Formulir Penerbitan Gaji Karyawan", font=(UI_FONT, 11, "bold"), fg=COLORS["cyan"], bg=COLORS["card"]).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))

        emps = [u["username"] for u in self.db.list_users(role="EMPLOYEE")]
        emp_var = tk.StringVar(value=emps[0] if emps else "")
        period_var = tk.StringVar(value="2027-01")
        base_var = tk.StringVar(value="11000000")
        allow_var = tk.StringVar(value="2500000")
        deduct_var = tk.StringVar(value="500000")
        bank_var = tk.StringVar(value="BCA-8890123456")

        tk.Label(form_card, text="Karyawan Tujuan", font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).grid(row=1, column=0, sticky="w", pady=6)
        PillCombo(form_card, textvariable=emp_var, values=emps, state="readonly", width=30).grid(row=1, column=1, sticky="w", padx=12)

        fields = [
            ("Periode (YYYY-MM)", period_var),
            ("Gaji Pokok (Rp)", base_var),
            ("Tunjangan (Rp)", allow_var),
            ("Potongan (Rp)", deduct_var),
            ("No. Rekening Tujuan", bank_var),
        ]
        for idx, (lbl, var) in enumerate(fields, start=2):
            tk.Label(form_card, text=lbl, font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).grid(row=idx, column=0, sticky="w", pady=6)
            PillEntry(form_card, textvariable=var, font=("Consolas", 10), bg=COLORS["card_alt"], fg=COLORS["text"], insertbackground=COLORS["cyan"], relief="flat", width=33).grid(row=idx, column=1, sticky="w", padx=12, ipady=5)

        def do_issue() -> None:
            if not self.logged_hr:
                messagebox.showwarning("Login Diperlukan", "Silakan login sebagai HR via ECDSA terlebih dahulu.")
                return
            try:
                base_i, allow_i, ded_i = int(base_var.get()), int(allow_var.get()), int(deduct_var.get())
            except ValueError:
                messagebox.showerror("Format Salah", "Gaji Pokok, Tunjangan, dan Potongan harus berupa angka.")
                return

            emp_u = emp_var.get()
            period = period_var.get().strip()
            bank = bank_var.get().strip()
            net = base_i + allow_i - ded_i
            emp = self.db.get_user_by_username(emp_u)
            hr = self.db.get_user_by_username(self.logged_hr)
            ctx: Dict[str, Any] = {}

            def s1() -> str:
                if net < 0:
                    raise ValueError("Gaji bersih tidak boleh negatif.")
                c1, c2 = elgamal_encrypt_amount(net, (int(emp["enc_pub_x"]), int(emp["enc_pub_y"])))
                ctx["c1"], ctx["c2"] = c1, c2
                return f"C2.x={str(c2[0])[:18]}... (Koblitz+P256)"

            def s2() -> str:
                payload = {
                    "employee_username": emp["username"], "employee_name": emp["full_name"],
                    "period": period, "base_salary": base_i, "allowance": allow_i,
                    "deduction": ded_i, "net_salary": net, "bank_account": bank,
                    "issued_by": hr["username"],
                }
                aad = f"{emp['id']}|{period}".encode("utf-8")
                ctx["enc"] = ecdh_encrypt_payslip(payload, emp["enc_pub_pem"], aad)
                return f"AES-GCM CT: {ctx['enc']['ct_hex'][:20]}..."

            def s3() -> str:
                c1, c2, enc = ctx["c1"], ctx["c2"], ctx["enc"]
                canon = canonical_payroll_bytes(
                    emp["id"], period, str(c1[0]), str(c1[1]), str(c2[0]), str(c2[1]),
                    enc["eph_pub_pem"], enc["nonce_hex"], enc["ct_hex"],
                )
                ctx["sig"] = ecdsa_sign_bytes(self.keystore.get_ecdsa_priv(self.logged_hr), canon)
                return f"HR ECDSA Sig: {ctx['sig'][:20]}..."

            def s4() -> str:
                c1, c2, enc = ctx["c1"], ctx["c2"], ctx["enc"]
                pid = self.db.insert_payroll(
                    {
                        "employee_id": emp["id"], "hr_id": hr["id"], "period": period,
                        "elgamal_c1_x": str(c1[0]), "elgamal_c1_y": str(c1[1]),
                        "elgamal_c2_x": str(c2[0]), "elgamal_c2_y": str(c2[1]),
                        "ecdh_eph_pub_pem": enc["eph_pub_pem"],
                        "payslip_nonce_hex": enc["nonce_hex"], "payslip_ct_hex": enc["ct_hex"],
                        "hr_signature_hex": ctx["sig"], "issued_at": _utc_now().isoformat(),
                    }
                )
                return f"Tersimpan di SQLite (Payroll ID #{pid})"

            CryptoProcessPopup(
                self,
                title="Pipeline Enkripsi & Otorisasi Gaji (HR)",
                subtitle=f"Menerbitkan gaji Rp {net:,} untuk '{emp_u}' periode {period}",
                nodes=["ElGamal", "ECDH+AES", "ECDSA HR", "SQLite DB"],
                steps=[
                    ("Enkripsi nominal dengan ECC ElGamal + Koblitz (P-256)", s1),
                    ("Enkripsi slip JSON dengan Ephemeral ECDH + AES-256-GCM", s2),
                    ("Tanda tangani hash kanonik paket dengan ECDSA HR", s3),
                    ("Simpan seluruh ciphertext & signature ke SQLite", s4),
                ],
                on_complete=lambda: self._show_page("dashboard"),
            )

        PillButton(
            form_card, text="🚀  Enkripsi, Tanda Tangani & Terbitkan Gaji", font=(UI_FONT, 10, "bold"),
            bg=COLORS["green"], fg=COLORS["bg"], relief="flat", padx=18, pady=10, cursor="hand2", command=do_issue,
        ).grid(row=7, column=0, columnspan=2, sticky="w", pady=(16, 0))

    # -------------------------------------------------------------------------
    # PAGE 4: PORTAL KARYAWAN (LOGIN + DEKRIPSI SLIP + KLAIM GAJI)
    # -------------------------------------------------------------------------
    def _render_employee_portal(self) -> None:
        self._page_header(
            "Portal Karyawan — Verifikasi, Dekripsi Slip & Klaim Gaji",
            "Verifikasi tanda tangan HR, dekripsi nominal ElGamal & slip ECDH/AES-GCM, lalu tanda tangani struk klaim.",
        )

        auth_card = GlassCard(self.content, padx=16, pady=12)
        auth_card.pack(fill="x", pady=(0, 12))

        emps = [u["username"] for u in self.db.list_users(role="EMPLOYEE")]
        emp_var = tk.StringVar(value=self.logged_emp or (emps[0] if emps else ""))

        tk.Label(auth_card, text="Akun Karyawan:", font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(side="left")
        PillCombo(auth_card, textvariable=emp_var, values=emps, state="readonly", width=18).pack(side="left", padx=8)

        def do_emp_login() -> None:
            uname = emp_var.get()
            if not uname:
                return
            state: Dict[str, Any] = {}

            def s1() -> str:
                state["nonce"] = self.service.create_auth_challenge(uname)
                return f"Nonce: {state['nonce'][:22]}..."

            def s2() -> str:
                priv = self.keystore.get_ecdsa_priv(uname)
                state["sig"] = ecdsa_sign_bytes(priv, f"LOGIN:{uname}:{state['nonce']}".encode("utf-8"))
                return f"ECDSA Sig: {state['sig'][:22]}..."

            def s3() -> str:
                ok, msg = self.service.verify_auth_challenge(uname, state["nonce"], state["sig"])
                if not ok:
                    raise ValueError(msg)
                self.logged_emp = uname
                return "Akses Portal Karyawan Diberikan!"

            CryptoProcessPopup(
                self,
                title="Login Karyawan Tanpa Password (ECDSA)",
                subtitle=f"Challenge-Response Authentication untuk '{uname}'",
                nodes=["Server Nonce", "ECDSA Sign", "Verify PubKey", "Portal"],
                steps=[
                    ("Server menerbitkan Challenge Nonce 256-bit", s1),
                    ("Klien menandatangani Nonce dengan ECDSA PrivKey (RAM)", s2),
                    ("Server memverifikasi tanda tangan & cegah replay", s3),
                ],
                on_complete=lambda: self._show_page("employee"),
            )

        PillButton(
            auth_card, text="🔓  Login ECDSA Tanpa Password", font=(UI_FONT, 9, "bold"),
            bg=COLORS["cyan"], fg=COLORS["bg"], relief="flat", padx=14, pady=6, cursor="hand2", command=do_emp_login,
        ).pack(side="left", padx=6)

        status_txt = f"✓ Sesi Aktif: {self.logged_emp}" if self.logged_emp else "Belum login"
        tk.Label(auth_card, text=status_txt, font=(UI_FONT, 9, "bold"), fg=COLORS["green"] if self.logged_emp else COLORS["amber"], bg=COLORS["card"]).pack(side="right")

        split = tk.Frame(self.content, bg=COLORS["bg"])
        split.pack(fill="both", expand=True)

        left = GlassCard(split, padx=14, pady=12)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        tk.Label(left, text="Daftar Slip Gaji Tersimpan", font=(UI_FONT, 10, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(anchor="w", pady=(0, 8))

        tree = ttk.Treeview(left, columns=("id", "period", "status", "issued"), show="headings", style="Dark.Treeview")
        for c, h, w in [("id", "ID", 45), ("period", "Periode", 90), ("status", "Status", 90), ("issued", "Diterbitkan (UTC)", 160)]:
            tree.heading(c, text=h)
            tree.column(c, width=w)
        tree.pack(fill="both", expand=True)

        right = GlassCard(split, padx=18, pady=14, width=420)
        right.pack(side="right", fill="both", padx=(8, 0))
        right.pack_propagate(False)

        def layout_employee_split(window_width: int) -> None:
            left.pack_forget()
            right.pack_forget()
            if window_width < 980:
                left.pack(side="top", fill="both", expand=True, pady=(0, 8))
                right.pack(side="top", fill="x", pady=(8, 0))
            else:
                left.pack(side="left", fill="both", expand=True, padx=(0, 8))
                right.pack(side="right", fill="both", padx=(8, 0))

        self._register_responsive(layout_employee_split)

        slip_box = tk.Frame(right, bg=COLORS["card"])
        slip_box.pack(fill="both", expand=True)
        tk.Label(slip_box, text="Pratinjau Slip Gaji Terverifikasi", font=(UI_FONT, 11, "bold"), fg=COLORS["cyan"], bg=COLORS["card"]).pack(anchor="w")
        tk.Label(slip_box, text="Pilih salah satu slip di kiri lalu klik\n'Verifikasi & Dekripsi Slip'.", font=(UI_FONT, 9), fg=COLORS["muted"], bg=COLORS["card"], justify="left").pack(anchor="w", pady=12)

        if self.logged_emp:
            emp_obj = self.db.get_user_by_username(self.logged_emp)
            for p in self.db.list_payrolls_by_employee(emp_obj["id"]):
                tree.insert("", "end", values=(p["id"], p["period"], p["status"], p["issued_at"][:19]))

        def render_decrypted_card(data: Dict[str, Any]) -> None:
            for w in slip_box.winfo_children():
                w.destroy()
            slip = data["payslip"]
            tk.Label(slip_box, text=f"SLIP GAJI — PERIODE {slip['period']}", font=(UI_FONT, 12, "bold"), fg=COLORS["cyan"], bg=COLORS["card"]).pack(anchor="w")
            tk.Label(slip_box, text="✓ Tanda Tangan ECDSA HR: VALID", font=("Consolas", 9, "bold"), fg=COLORS["green"], bg=COLORS["tint_green"], padx=8, pady=3).pack(anchor="w", pady=(6, 10))

            rows_info = [
                ("Karyawan", slip["employee_name"]),
                ("Gaji Pokok", f"Rp {slip['base_salary']:,}"),
                ("Tunjangan", f"Rp {slip['allowance']:,}"),
                ("Potongan", f"- Rp {slip['deduction']:,}"),
                ("Total (JSON AES-GCM)", f"Rp {slip['net_salary']:,}"),
                ("Total (ECC ElGamal)", f"Rp {data['elgamal_net_salary']:,} [COCOK]"),
                ("Rekening Tujuan", slip["bank_account"]),
                ("Status Slip", data["status"]),
            ]
            for k, v in rows_info:
                r = tk.Frame(slip_box, bg=COLORS["card_alt"], padx=10, pady=5)
                r.pack(fill="x", pady=2)
                tk.Label(r, text=k, font=(UI_FONT, 8), fg=COLORS["muted"], bg=COLORS["card_alt"]).pack(side="left")
                col = COLORS["green"] if "COCOK" in v or v == "CLAIMED" else COLORS["text"]
                tk.Label(r, text=v, font=("Consolas", 9, "bold"), fg=col, bg=COLORS["card_alt"]).pack(side="right")

            if data["status"] == "ISSUED":
                def do_claim() -> None:
                    res_holder: Dict[str, Any] = {}

                    def c1() -> str:
                        res_holder["rec"] = self.service.claim_payroll(self.logged_emp, data["payroll_id"])
                        return f"Receipt #{res_holder['rec']['receipt_id']} dibuat"

                    def c2() -> str:
                        return f"ECDSA Sig: {res_holder['rec']['employee_signature_hex'][:20]}..."

                    def c3() -> str:
                        return f"Status CLAIMED • Rp {res_holder['rec']['amount']:,}"

                    CryptoProcessPopup(
                        self,
                        title="Klaim Gaji & Bukti Non-Repudiation",
                        subtitle=f"Menandatangani struk penerimaan gaji periode {slip['period']}",
                        nodes=["Verifikasi", "ECDSA Receipt", "SQLite Claim"],
                        steps=[
                            ("Validasi status anti-double-claim & buat nonce klaim", c1),
                            ("Tanda tangani struk dengan ECDSA PrivKey karyawan", c2),
                            ("Catat struk permanen & ubah status ke CLAIMED", c3),
                        ],
                        on_complete=lambda: self._show_page("employee"),
                    )

                PillButton(
                    slip_box, text="💰  Klaim / Ambil Gaji Sekarang", font=(UI_FONT, 10, "bold"),
                    bg=COLORS["green"], fg=COLORS["bg"], relief="flat", padx=14, pady=9, cursor="hand2", command=do_claim,
                ).pack(fill="x", pady=(14, 0))
            else:
                tk.Label(slip_box, text="Gaji periode ini sudah diklaim (Anti-Double-Claim aktif).", font=(UI_FONT, 8, "italic"), fg=COLORS["amber"], bg=COLORS["card"]).pack(anchor="w", pady=(12, 0))

        def open_selected_slip() -> None:
            if not self.logged_emp:
                messagebox.showwarning("Belum Login", "Login ECDSA sebagai karyawan terlebih dahulu.")
                return
            sel = tree.selection()
            if not sel:
                messagebox.showinfo("Pilih Slip", "Klik salah satu baris slip gaji di tabel.")
                return
            pid = int(tree.item(sel[0], "values")[0])
            dec_holder: Dict[str, Any] = {}
            payroll = self.db.get_payroll_by_id(pid)

            def d1() -> str:
                if not self.service.verify_payroll_hr_signature(payroll):
                    raise ValueError("Tanda tangan ECDSA HR TIDAK VALID!")
                return "HR ECDSA Signature VALID"

            def d2() -> str:
                c1 = (int(payroll["elgamal_c1_x"]), int(payroll["elgamal_c1_y"]))
                c2 = (int(payroll["elgamal_c2_x"]), int(payroll["elgamal_c2_y"]))
                amt = elgamal_decrypt_amount(c1, c2, self.keystore.get_enc_scalar(self.logged_emp))
                dec_holder["amt"] = amt
                return f"ElGamal Decoded: Rp {amt:,}"

            def d3() -> str:
                dec_holder["full"] = self.service.decrypt_payroll_for_employee(self.logged_emp, pid)
                return "ECDH + AES-256-GCM Tag VALID"

            CryptoProcessPopup(
                self,
                title="Verifikasi & Dekripsi Slip Gaji",
                subtitle=f"Membuka Payroll ID #{pid} milik '{self.logged_emp}'",
                nodes=["Verify HR", "ElGamal Dec", "ECDH+AES Dec", "Slip Sah"],
                steps=[
                    ("Verifikasi integritas tanda tangan ECDSA HR", d1),
                    ("Dekripsi nominal gaji via ECC ElGamal (P-256)", d2),
                    ("Dekripsi slip JSON via Ephemeral ECDH + AES-256-GCM", d3),
                ],
                on_complete=lambda: render_decrypted_card(dec_holder["full"]),
            )

        PillButton(
            left, text="🔍  Verifikasi & Dekripsi Slip Terpilih", font=(UI_FONT, 9, "bold"),
            bg=COLORS["indigo"], fg="#FFFFFF", relief="flat", padx=14, pady=8, cursor="hand2", command=open_selected_slip,
        ).pack(fill="x", pady=(10, 0))

    # -------------------------------------------------------------------------
    # PAGE 5: AUDIT STRUK KLAIM
    # -------------------------------------------------------------------------
    def _render_audit(self) -> None:
        self._page_header(
            "Audit Integritas & Non-Repudiation Bukti Pengambilan Gaji",
            "Memverifikasi dua tanda tangan digital sekaligus: Otorisasi HR dan Bukti Terima Karyawan.",
        )
        card = GlassCard(self.content, padx=16, pady=14)
        card.pack(fill="both", expand=True)

        receipts = self.service.audit_all_receipts()
        if not receipts:
            tk.Label(card, text="Belum ada struk klaim gaji. Silakan klaim gaji terlebih dahulu di menu Portal Karyawan.", font=(UI_FONT, 10), fg=COLORS["amber"], bg=COLORS["card"]).pack(pady=30)
            return

        tree = ttk.Treeview(card, columns=("rid", "pid", "emp", "per", "time", "hr_ok", "emp_ok", "sig"), show="headings", style="Dark.Treeview")
        for c, h, w in [
            ("rid", "Receipt", 65), ("pid", "Payroll", 65), ("emp", "Karyawan", 120),
            ("per", "Periode", 85), ("time", "Waktu Klaim (UTC)", 155),
            ("hr_ok", "Sig HR", 80), ("emp_ok", "Sig Karyawan", 100), ("sig", "ECDSA Receipt Signature", 210),
        ]:
            tree.heading(c, text=h)
            tree.column(c, width=w)
        for r in receipts:
            tree.insert("", "end", values=(
                f"#{r['receipt_id']}", f"#{r['payroll_id']}", r["employee"], r["period"],
                r["claimed_at"][:19],
                "✓ VALID" if r["hr_sig_valid"] else "✕ INVALID",
                "✓ VALID" if r["employee_sig_valid"] else "✕ INVALID",
                r["sig_preview"],
            ))
        tree.pack(fill="both", expand=True)

    # -------------------------------------------------------------------------
    # PAGE 6: DEMO MATEMATIKA KURVA ELIPTIK BERANIMASI
    # -------------------------------------------------------------------------
    def _render_math_demo(self) -> None:
        self._page_header(
            "Visualizer & Animasi Aritmetika Kurva Eliptik (From Scratch)",
            "Plot 99 titik medan hingga E(F_97): y^2 = x^3 + 2x + 3 (mod 97) + Validasi Silang NIST P-256 & Koblitz.",
        )

        ctrl = GlassCard(self.content, padx=14, pady=10)
        ctrl.pack(fill="x", pady=(0, 10))

        k_var = tk.IntVar(value=7)
        tk.Label(ctrl, text="Skalar k:", font=(UI_FONT, 9, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(side="left")
        tk.Spinbox(ctrl, from_=2, to=25, textvariable=k_var, width=4, font=("Consolas", 11), bg=COLORS["card_alt"], fg=COLORS["green"], relief="flat", bd=0, highlightthickness=1, highlightbackground=COLORS["border"], highlightcolor=COLORS["green"], buttonbackground=COLORS["border"], insertbackground=COLORS["green"]).pack(side="left", padx=(6, 12), ipady=5)

        split = tk.Frame(self.content, bg=COLORS["bg"])
        split.pack(fill="both", expand=True)

        c_frame = GlassCard(split, padx=10, pady=10)
        c_frame.pack(side="left", fill="both", expand=True, padx=(0, 8))
        canvas = tk.Canvas(c_frame, width=470, height=450, bg=COLORS["bg"], highlightthickness=0)
        canvas.pack(fill="both", expand=True)

        log_frame = GlassCard(split, padx=12, pady=10, width=400)
        log_frame.pack(side="right", fill="both", padx=(8, 0))
        log_frame.pack_propagate(False)

        def layout_math_split(window_width: int) -> None:
            c_frame.pack_forget()
            log_frame.pack_forget()
            if window_width < 980:
                c_frame.pack(side="top", fill="both", expand=True, pady=(0, 8))
                log_frame.pack(side="top", fill="both", expand=True, pady=(8, 0))
            else:
                c_frame.pack(side="left", fill="both", expand=True, padx=(0, 8))
                log_frame.pack(side="right", fill="both", padx=(8, 0))

        self._register_responsive(layout_math_split)
        tk.Label(log_frame, text="Trace Perhitungan Matematika", font=(UI_FONT, 10, "bold"), fg=COLORS["cyan"], bg=COLORS["card"]).pack(anchor="w", pady=(0, 6))
        log_txt = tk.Text(log_frame, bg=COLORS["card_alt"], fg=COLORS["text"], font=("Consolas", 9), relief="flat", wrap="word", bd=0, highlightthickness=0, padx=12, pady=10, insertbackground=COLORS["green"])
        log_txt.pack(fill="both", expand=True)

        all_pts = SMALL_CURVE.all_affine_points()

        def to_xy(pt: Tuple[int, int]) -> Tuple[float, float]:
            w = max(360, canvas.winfo_width() or 470)
            h = max(360, canvas.winfo_height() or 450)
            pad = 36
            sx = pad + (pt[0] / 96.0) * (w - 2 * pad)
            sy = (h - pad) - (pt[1] / 96.0) * (h - 2 * pad)
            return sx, sy

        def draw_base_grid() -> None:
            canvas.delete("all")
            w = max(360, canvas.winfo_width() or 470)
            h = max(360, canvas.winfo_height() or 450)
            pad = 36
            canvas.create_line(pad, h - pad, w - pad, h - pad, fill=COLORS["border"], width=1.5)
            canvas.create_line(pad, pad, pad, h - pad, fill=COLORS["border"], width=1.5)
            canvas.create_text(w - pad, h - 16, text="x (mod 97)", fill=COLORS["muted"], font=("Consolas", 8))
            canvas.create_text(pad + 26, 16, text="y (mod 97)", fill=COLORS["muted"], font=("Consolas", 8))
            for pt in all_pts:
                sx, sy = to_xy(pt)
                canvas.create_oval(sx - 2.5, sy - 2.5, sx + 2.5, sy + 2.5, fill="#334155", outline="")

        def log_write(text: str, clear: bool = False) -> None:
            if clear:
                log_txt.delete("1.0", "end")
            log_txt.insert("end", text + "\n")
            log_txt.see("end")

        def highlight_point(pt: Optional[Tuple[int, int]], color: str, label: str, radius: int = 7) -> None:
            if pt is None:
                return
            sx, sy = to_xy(pt)
            canvas.create_oval(sx - radius - 4, sy - radius - 4, sx + radius + 4, sy + radius + 4, outline=color, width=2)
            canvas.create_oval(sx - radius, sy - radius, sx + radius, sy + radius, fill=color, outline="#FFFFFF", width=1.5)
            canvas.create_text(sx + 10, sy - 12, text=f"{label}{pt}", fill=color, font=("Consolas", 8, "bold"), anchor="w")

        def animate_steps(steps: List[Dict[str, Any]], title: str) -> None:
            if self.math_anim_job:
                try:
                    self.after_cancel(self.math_anim_job)
                except Exception:
                    pass
            log_write(f"=== {title} ===", clear=True)

            def play(idx: int) -> None:
                if not canvas.winfo_exists():
                    return
                if idx >= len(steps):
                    log_write("\n[SELESAI] Seluruh langkah terverifikasi di atas E(F_97).")
                    return
                st = steps[idx]
                draw_base_grid()
                P, Q, R = st["P"], st["Q"], st["R"]
                if P and Q and P != Q:
                    x1, y1 = to_xy(P)
                    x2, y2 = to_xy(Q)
                    canvas.create_line(x1, y1, x2, y2, fill=COLORS["amber"], width=2, dash=(4, 3))
                if P and R:
                    x1, y1 = to_xy(P)
                    x3, y3 = to_xy(R)
                    canvas.create_line(x1, y1, x3, y3, fill=COLORS["cyan"], width=2, arrow=tk.LAST)
                highlight_point(P, COLORS["amber"], "P")
                if Q and Q != P:
                    highlight_point(Q, COLORS["indigo"], "Q")
                highlight_point(R, COLORS["green"], "R", radius=8)

                log_write(f"\nLangkah {idx + 1}: {st['stage']}")
                log_write(f"  Operasi : {st['op']}")
                log_write(f"  Rumus   : {st['note']}")
                log_write(f"  Hasil R : {R} (on_curve={SMALL_CURVE.is_on_curve(R)})")
                self.math_anim_job = self.after(850, lambda: play(idx + 1))

            play(0)

        def run_add_anim() -> None:
            P, Q = (17, 10), (95, 31)
            R, tr = SMALL_CURVE.point_add_trace(P, Q)
            animate_steps([{"stage": "Point Addition P + Q", "op": tr["op"], "P": P, "Q": Q, "R": R, "note": tr["note"]}], "Point Addition P + Q")

        def run_dbl_anim() -> None:
            P = (17, 10)
            R, tr = SMALL_CURVE.point_add_trace(P, P)
            animate_steps([{"stage": "Point Doubling 2P = P + P", "op": tr["op"], "P": P, "Q": P, "R": R, "note": tr["note"]}], "Point Doubling 2P")

        def run_scalar_anim() -> None:
            k = max(2, min(25, k_var.get()))
            R, steps = SMALL_CURVE.scalar_mul_trace(k, SMALL_CURVE.G)
            animate_steps(steps, f"Scalar Multiplication {k} * G (biner: {bin(k)[2:]}) -> Hasil={R}")

        def run_p256_cross_check() -> None:
            lib_priv = ec.generate_private_key(ec.SECP256R1())
            d = lib_priv.private_numbers().private_value
            lib_pub = lib_priv.public_key().public_numbers()
            custom_pub = P256.scalar_mul(d, P256.G)
            match = custom_pub == (lib_pub.x, lib_pub.y)

            sample_amt = 12_500_000
            enc_pt = P256.koblitz_encode(sample_amt)
            dec_amt = P256.koblitz_decode(enc_pt)

            log_write("=== VALIDASI SILANG NIST P-256 (FROM SCRATCH vs LIBRARY) ===", clear=True)
            log_write(f"Private scalar d:\n  {hex(d)}")
            log_write(f"\nLibrary cryptography Q.x:\n  {hex(lib_pub.x)}")
            log_write(f"\nFrom-Scratch Double-and-Add Q.x:\n  {hex(custom_pub[0])}")
            log_write(f"\nStatus Kecocokan 100%: {'✓ IDENTIK' if match else '✕ BERBEDA'}")
            log_write("\n=== DEMO KOBLITZ ENCODING NOMINAL GAJI (P-256) ===")
            log_write(f"Nominal Asli    : Rp {sample_amt:,}")
            log_write(f"Titik Kurva P_m :\n  x = {enc_pt[0]}\n  y = {str(enc_pt[1])[:36]}...")
            log_write(f"Berada di P-256?: {P256.is_on_curve(enc_pt)}")
            log_write(f"Hasil Decode    : Rp {dec_amt:,}")

        btns = [
            ("➕ Animasi P + Q", COLORS["amber"], COLORS["tint_amber"], run_add_anim),
            ("✖️ Animasi 2P", COLORS["indigo"], "#FFFFFF", run_dbl_anim),
            ("▶ Animasi k·G (Double-and-Add)", COLORS["green"], COLORS["bg"], run_scalar_anim),
            ("✓ Validasi Silang P-256 & Koblitz", COLORS["cyan"], COLORS["bg"], run_p256_cross_check),
        ]
        for text, bg, fg, cmd in btns:
            PillButton(ctrl, text=text, font=(UI_FONT, 8.5, "bold"), bg=bg, fg=fg, relief="flat", padx=11, pady=6, cursor="hand2", command=cmd).pack(side="left", padx=4)

        # Recalculate coordinates whenever this responsive canvas changes size.
        canvas.bind("<Configure>", lambda _event: draw_base_grid(), add="+")
        self.after(80, draw_base_grid)
        log_write("Klik salah satu tombol di atas untuk memutar animasi titik kurva eliptik E(F_97) atau validasi silang NIST P-256.")

    # -------------------------------------------------------------------------
    # PAGE 7: SIMULASI 5 SERANGAN KEAMANAN BERANIMASI
    # -------------------------------------------------------------------------
    def _render_attacks(self) -> None:
        self._page_header(
            "Simulasi 5 Skenario Serangan Keamanan (Live Animated Defense)",
            "Menguji ketahanan ECC-Pay terhadap Tampering, Forgery, Unauthorized Decryption, Replay, dan Double-Claim.",
        )

        top = tk.Frame(self.content, bg=COLORS["bg"])
        top.pack(fill="x", pady=(0, 10))
        run_btn = PillButton(
            top, text="⚔️  Jalankan Simulasi 5 Serangan Otomatis", font=(UI_FONT, 10, "bold"),
            bg=COLORS["red"], fg="#FFFFFF", relief="flat", padx=18, pady=9, cursor="hand2",
        )
        run_btn.pack(side="left")
        summary_lbl = tk.Label(top, text="Status: Siap menguji 5 vektor serangan pada sandbox terisolasi", font=(UI_FONT, 9, "bold"), fg=COLORS["muted"], bg=COLORS["bg"])
        summary_lbl.pack(side="left", padx=14)

        shield_canvas = tk.Canvas(self.content, height=84, bg=COLORS["card_alt"], highlightthickness=1, highlightbackground=COLORS["border"])
        shield_canvas.pack(fill="x", pady=(0, 10))

        cards_frame = tk.Frame(self.content, bg=COLORS["bg"])
        cards_frame.pack(fill="both", expand=True)

        card_widgets: List[Dict[str, tk.Label]] = []
        titles = [
            ("1. Database Tampering", "Modifikasi ciphertext titik ElGamal langsung di SQLite"),
            ("2. HR Signature Forgery", "Pemalsuan tanda tangan slip gaji memakai private key ilegal"),
            ("3. Unauthorized Decryption", "Karyawan lain ('budi') mencoba mendekripsi slip milik 'andi'"),
            ("4. Login Replay Attack", "Pengiriman ulang signature challenge nonce login yang sudah sah"),
            ("5. Double-Claim Attack", "Percobaan mengklaim gaji pada periode yang sudah CLAIMED"),
        ]
        for t, desc in titles:
            c = GlassCard(cards_frame, padx=14, pady=9)
            c.pack(fill="x", pady=4)
            left = tk.Frame(c, bg=COLORS["card"])
            left.pack(side="left", fill="x", expand=True)
            tk.Label(left, text=t, font=(UI_FONT, 10, "bold"), fg=COLORS["text"], bg=COLORS["card"]).pack(anchor="w")
            d_lbl = tk.Label(left, text=desc, font=("Consolas", 9), fg=COLORS["muted"], bg=COLORS["card"])
            d_lbl.pack(anchor="w")
            badge = PillTag(c, text="STANDBY", width=132, height=30, corner_radius=15, font=ctk.CTkFont(MONO_FONT, 12, "bold"), text_color=COLORS["muted"], fg_color=COLORS["card_alt"])
            badge.pack(side="right")
            card_widgets.append({"frame": c, "detail": d_lbl, "badge": badge})

        def draw_shield_scene(packet_x: float, blocked_flash: bool = False, label: str = "Menunggu simulasi...") -> None:
            shield_canvas.delete("all")
            w = max(700, shield_canvas.winfo_width() or 900)
            y = 42
            shield_canvas.create_oval(40, y - 22, 84, y + 22, fill=COLORS["tint_red"], outline=COLORS["red"], width=2)
            shield_canvas.create_text(62, y, text="ATK", fill=COLORS["red"], font=("Consolas", 9, "bold"))
            sx = w * 0.55
            col_sh = COLORS["green"] if blocked_flash else COLORS["cyan"]
            shield_canvas.create_line(sx, 12, sx, 72, fill=col_sh, width=5)
            shield_canvas.create_text(sx, 10, text="ECC SHIELD", fill=col_sh, font=("Consolas", 8, "bold"))
            vx = w - 70
            shield_canvas.create_oval(vx - 22, y - 22, vx + 22, y + 22, fill=COLORS["tint_green"], outline=COLORS["green"], width=2)
            shield_canvas.create_text(vx, y, text="DB", fill=COLORS["green"], font=("Consolas", 9, "bold"))
            shield_canvas.create_line(86, y, sx - 6, y, fill=COLORS["border"], width=2, dash=(4, 4))
            shield_canvas.create_line(sx + 6, y, vx - 24, y, fill=COLORS["tint_green"], width=2)
            if packet_x > 0:
                px = 86 + (sx - 98) * min(1.0, packet_x)
                shield_canvas.create_oval(px - 7, y - 7, px + 7, y + 7, fill=COLORS["red"], outline="#FFE4E6", width=1.5)
                if blocked_flash:
                    shield_canvas.create_oval(sx - 18, y - 18, sx + 18, y + 18, outline=COLORS["green"], width=2.5)
            shield_canvas.create_text(w * 0.29, 72, text=label, fill=COLORS["amber"], font=("Consolas", 9, "bold"))

        self.after(60, lambda: draw_shield_scene(0.0))

        def start_simulation() -> None:
            run_btn.config(state="disabled")
            summary_lbl.config(text="Menjalankan simulasi 5 serangan...", fg=COLORS["amber"])
            for cw in card_widgets:
                cw["badge"].config(text="MENUNGGU", fg=COLORS["muted"], bg=COLORS["card_alt"])

            sim_results = run_attack_simulations_data()

            def animate_one(idx: int, step_f: int) -> None:
                if not shield_canvas.winfo_exists():
                    return
                if idx >= len(sim_results):
                    blocked_cnt = sum(1 for r in sim_results if r["blocked"])
                    summary_lbl.config(text=f"RINGKASAN: {blocked_cnt}/5 SKENARIO SERANGAN BERHASIL DIBLOKIR!", fg=COLORS["green"])
                    draw_shield_scene(0.0, blocked_flash=True, label="Seluruh 5 vektor serangan berhasil ditangkis oleh ECC Shield")
                    run_btn.config(state="normal")
                    return

                res = sim_results[idx]
                cw = card_widgets[idx]
                if step_f == 0:
                    cw["badge"].config(text="MENYERANG...", fg=COLORS["amber"], bg=COLORS["tint_amber"])

                if step_f <= 10:
                    draw_shield_scene(step_f / 10.0, blocked_flash=(step_f == 10), label=f"Serangan #{idx + 1}: {res['title']}")
                    self.attack_anim_job = self.after(45, lambda: animate_one(idx, step_f + 1))
                else:
                    if res["blocked"]:
                        cw["badge"].config(text="✓ TERBLOKIR", fg=COLORS["green"], bg=COLORS["tint_green"])
                        cw["detail"].config(text=f"[{res['defense']}] -> {res['detail']}", fg=COLORS["text"])
                    else:
                        cw["badge"].config(text="✕ LOLOS", fg=COLORS["red"], bg=COLORS["tint_red"])
                    self.attack_anim_job = self.after(300, lambda: animate_one(idx + 1, 0))

            animate_one(0, 0)

        run_btn.config(command=start_simulation)

    # -------------------------------------------------------------------------
    # PAGE 8: BENCHMARK PERFORMA BERANIMASI (ECC P-256 vs RSA-3072)
    # -------------------------------------------------------------------------
    def _render_benchmark(self) -> None:
        self._page_header(
            "Benchmark Performa: ECC NIST P-256 vs RSA-3072 (Setara 128-bit)",
            "Mengukur ukuran kunci, ukuran tanda tangan, kecepatan KeyGen/Sign/Verify, serta latensi enkripsi ECC-Pay.",
        )

        top = tk.Frame(self.content, bg=COLORS["bg"])
        top.pack(fill="x", pady=(0, 10))
        run_btn = PillButton(
            top, text="⚡  Jalankan Benchmark Live", font=(UI_FONT, 10, "bold"),
            bg=COLORS["cyan"], fg=COLORS["bg"], relief="flat", padx=18, pady=9, cursor="hand2",
        )
        run_btn.pack(side="left")
        status_lbl = tk.Label(top, text="Klik tombol untuk mengukur performa langsung di CPU Anda.", font=(UI_FONT, 9), fg=COLORS["muted"], bg=COLORS["bg"])
        status_lbl.pack(side="left", padx=14)

        chart_card = GlassCard(self.content, padx=14, pady=12)
        chart_card.pack(fill="both", expand=True)
        chart_canvas = tk.Canvas(chart_card, height=270, bg=COLORS["bg"], highlightthickness=0)
        chart_canvas.pack(fill="x", pady=(0, 10))

        tree = ttk.Treeview(chart_card, columns=("metric", "ecc", "rsa", "ratio"), show="headings", style="Dark.Treeview", height=8)
        for c, h, w in [("metric", "Metrik Pengujian", 310), ("ecc", "ECC NIST P-256", 170), ("rsa", "RSA-3072 / Catatan", 190), ("ratio", "Rasio / Implementasi", 180)]:
            tree.heading(c, text=h)
            tree.column(c, width=w)
        tree.pack(fill="both", expand=True)

        def draw_bars(data: Dict[str, Any], progress: float) -> None:
            if not chart_canvas.winfo_exists():
                return
            chart_canvas.delete("all")
            w = max(720, chart_canvas.winfo_width() or 860)
            chart_canvas.create_text(16, 18, text="Perbandingan Visual (Semakin Pendek = Semakin Efisien)", fill=COLORS["cyan"], font=(UI_FONT, 10, "bold"), anchor="w")
            chart_canvas.create_rectangle(w - 260, 12, w - 246, 24, fill=COLORS["cyan"], width=0)
            chart_canvas.create_text(w - 240, 18, text="ECC P-256", fill=COLORS["text"], font=(UI_FONT, 8), anchor="w")
            chart_canvas.create_rectangle(w - 150, 12, w - 136, 24, fill=COLORS["amber"], width=0)
            chart_canvas.create_text(w - 130, 18, text="RSA-3072", fill=COLORS["text"], font=(UI_FONT, 8), anchor="w")

            groups = [
                ("Public Key (Bytes)", data["ecc_pub_bytes"], data["rsa_pub_bytes"], "B"),
                ("Signature (Bytes)", data["ecc_sig_bytes"], data["rsa_sig_bytes"], "B"),
                ("KeyGen Latency (ms)", data["ecc_keygen_ms"], data["rsa_keygen_ms"], "ms"),
                ("Sign Latency (ms)", data["ecc_sign_ms"], data["rsa_sign_ms"], "ms"),
            ]
            max_bar_w = w - 270
            y = 50
            for label, v_ecc, v_rsa, unit in groups:
                mx = max(v_ecc, v_rsa, 0.001)
                w_ecc = max(6, (v_ecc / mx) * max_bar_w * progress)
                w_rsa = max(6, (v_rsa / mx) * max_bar_w * progress)
                chart_canvas.create_text(16, y + 14, text=label, fill=COLORS["text"], font=(UI_FONT, 9, "bold"), anchor="w")

                chart_canvas.create_rectangle(180, y, 180 + w_ecc, y + 14, fill=COLORS["cyan"], width=0)
                chart_canvas.create_text(186 + w_ecc, y + 7, text=f"{v_ecc:.2f} {unit}", fill=COLORS["cyan"], font=("Consolas", 8, "bold"), anchor="w")

                chart_canvas.create_rectangle(180, y + 18, 180 + w_rsa, y + 32, fill=COLORS["amber"], width=0)
                chart_canvas.create_text(186 + w_rsa, y + 25, text=f"{v_rsa:.2f} {unit}", fill=COLORS["amber"], font=("Consolas", 8, "bold"), anchor="w")
                y += 54

        def start_benchmark() -> None:
            run_btn.config(state="disabled")
            status_lbl.config(text="Sedang mengukur ECC P-256 & RSA-3072 (mohon tunggu ~2 detik)...", fg=COLORS["amber"])
            for item in tree.get_children():
                tree.delete(item)

            spinner_running = [True]
            angle = [0]

            def spin() -> None:
                if not spinner_running[0] or not chart_canvas.winfo_exists():
                    return
                chart_canvas.delete("all")
                w = max(720, chart_canvas.winfo_width() or 860)
                cx, cy = w // 2, 130
                chart_canvas.create_arc(cx - 28, cy - 28, cx + 28, cy + 28, start=angle[0], extent=240, style="arc", outline=COLORS["cyan"], width=4)
                chart_canvas.create_text(cx, cy + 48, text="Menjalankan iterasi benchmark kriptografi...", fill=COLORS["muted"], font=(UI_FONT, 9))
                angle[0] = (angle[0] + 18) % 360
                self.after(35, spin)

            spin()

            def worker() -> None:
                data = run_benchmark_data()

                def finish() -> None:
                    spinner_running[0] = False
                    rows = [
                        ("Ukuran Kunci (128-bit equiv)", f"{data['ecc_bits']} bit", f"{data['rsa_bits']} bit", "12.0x lebih ringkas"),
                        ("Ukuran Public Key DER", f"{data['ecc_pub_bytes']} B", f"{data['rsa_pub_bytes']} B", f"{data['rsa_pub_bytes']/data['ecc_pub_bytes']:.1f}x lebih kecil"),
                        ("Ukuran Signature", f"{data['ecc_sig_bytes']} B", f"{data['rsa_sig_bytes']} B", f"{data['rsa_sig_bytes']/data['ecc_sig_bytes']:.1f}x lebih kecil"),
                        ("Key Generation", f"{data['ecc_keygen_ms']:.3f} ms", f"{data['rsa_keygen_ms']:.3f} ms", f"{data['rsa_keygen_ms']/max(data['ecc_keygen_ms'],1e-6):.1f}x lebih cepat"),
                        ("Digital Signature (Sign)", f"{data['ecc_sign_ms']:.3f} ms", f"{data['rsa_sign_ms']:.3f} ms", f"{data['rsa_sign_ms']/max(data['ecc_sign_ms'],1e-6):.1f}x lebih cepat"),
                        ("Signature Verify", f"{data['ecc_ver_ms']:.3f} ms", f"{data['rsa_ver_ms']:.3f} ms", f"{data['rsa_ver_ms']/max(data['ecc_ver_ms'],1e-6):.2f}x"),
                        ("Ephemeral ECDH + AES-256-GCM", f"Enc {data['ecdh_enc_ms']:.3f} ms", f"Dec {data['ecdh_dec_ms']:.3f} ms", "C/OpenSSL (lib)"),
                        ("ECC ElGamal + Koblitz (P-256)", f"Enc {data['elg_enc_ms']:.2f} ms", f"Dec {data['elg_dec_ms']:.2f} ms", "Pure Python (scratch)"),
                    ]
                    for r in rows:
                        tree.insert("", "end", values=r)

                    def anim_bar(step: int) -> None:
                        if step > 20 or not chart_canvas.winfo_exists():
                            return
                        draw_bars(data, step / 20.0)
                        self.after(22, lambda: anim_bar(step + 1))

                    anim_bar(1)
                    status_lbl.config(text="Benchmark selesai!", fg=COLORS["green"])
                    run_btn.config(state="normal")

                self.after(0, finish)

            threading.Thread(target=worker, daemon=True).start()

        run_btn.config(command=start_benchmark)


def main() -> None:
    app = EccPayApp()
    app.mainloop()


if __name__ == "__main__":
    main()
