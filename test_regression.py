from __future__ import annotations

import re
import requests

BASE = "http://127.0.0.1:8080"


def _session(login: str, password: str) -> requests.Session:
    s = requests.Session()
    resp = s.post(f"{BASE}/login", data={"login": login, "password": password}, timeout=5)
    assert resp.status_code == 200
    return s


def test_v5_idor_document_access_denied():
    s = _session("kovalenko", "koval-2026")
    own = s.get(f"{BASE}/document/2", timeout=5)
    assert own.status_code == 200
    assert "Кошторис кафедри" in own.text

    foreign = s.get(f"{BASE}/document/8", timeout=5)
    assert foreign.status_code == 403
    assert "Звіт внутрішнього аудиту" not in foreign.text


def test_v10_admin_users_requires_admin_role():
    anon = requests.get(f"{BASE}/admin/users", allow_redirects=False, timeout=5)
    assert anon.status_code in (302, 401, 403)
    assert "melnyk" not in anon.text

    user_sess = _session("kovalenko", "koval-2026")
    forbidden = user_sess.get(f"{BASE}/admin/users", allow_redirects=False, timeout=5)
    assert forbidden.status_code == 403
    assert "melnyk" not in forbidden.text

    admin_sess = _session("admin", "Adm1n-stand-2026")
    ok = admin_sess.get(f"{BASE}/admin/users", timeout=5)
    assert ok.status_code == 200
    assert "melnyk" in ok.text


def test_v4_csrf_profile_requires_valid_token():
    s = _session("kovalenko", "koval-2026")

    forged = s.post(
        f"{BASE}/profile",
        data={"full_name": "CSRF-Hacked", "email": "evil@example.com"},
        allow_redirects=False,
        timeout=5,
    )
    assert forged.status_code == 403
    prof_after_attack = s.get(f"{BASE}/profile", timeout=5)
    assert "CSRF-Hacked" not in prof_after_attack.text

    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', prof_after_attack.text)
    assert m is not None
    token = m.group(1)
    ok = s.post(
        f"{BASE}/profile",
        data={"csrf_token": token, "full_name": "Коваленко О. П.", "email": "kovalenko@stand.local"},
        timeout=5,
    )
    assert ok.status_code == 200
    assert "Коваленко О. П." in ok.text


def test_v9_login_error_does_not_leak_sql():
    resp = requests.post(f"{BASE}/login", data={"login": "'", "password": "x"}, timeout=5)
    assert "Помилка запиту" not in resp.text
    assert "SELECT * FROM users" not in resp.text
    assert "password_hash" not in resp.text
    assert "sqlite" not in resp.text.lower()


def test_v7_download_blocks_path_traversal():
    ok = requests.get(f"{BASE}/download", params={"name": "readme.txt"}, timeout=5)
    assert ok.status_code == 200
    assert "Публічний файл стенда" in ok.text

    trav = requests.get(f"{BASE}/download", params={"name": "../../etc/passwd"}, timeout=5)
    assert trav.status_code == 403
    assert "root:" not in trav.text

    abs_trav = requests.get(f"{BASE}/download", params={"name": "/etc/passwd"}, timeout=5)
    assert abs_trav.status_code == 403
    assert "root:" not in abs_trav.text
