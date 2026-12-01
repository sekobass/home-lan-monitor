"""Local dashboard credentials and password initialization."""

import getpass
import json
import os
import secrets
import tempfile
from dataclasses import dataclass

from werkzeug.security import generate_password_hash


@dataclass(frozen=True, repr=False)
class Auth:
    secret_key: str
    password_hash: str

    @classmethod
    def load(cls, path):
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
        if (
            not isinstance(data.get("secret_key"), str) or len(data["secret_key"]) < 43
            or not isinstance(data.get("password_hash"), str)
            or not data["password_hash"].startswith("scrypt:")
        ):
            raise ValueError("管理画面の認証ファイルが無効です")
        return cls(data["secret_key"], data["password_hash"])


def set_password(path):
    previous_mode = path.stat().st_mode & 0o640 if path.exists() else 0o600
    previous_group = path.stat().st_gid if path.exists() else None
    password = getpass.getpass("管理画面の新しいパスワード（12文字以上）: ")
    confirmation = getpass.getpass("確認のためもう一度入力: ")
    if not 12 <= len(password) <= 256 or password != confirmation:
        raise ValueError("12〜256文字の同じパスワードを2回入力してください")
    credentials = {
        "secret_key": secrets.token_urlsafe(48),
        "password_hash": generate_password_hash(password, method="scrypt"),
    }
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".home-lan-auth-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            if previous_group is not None:
                os.fchown(file.fileno(), -1, previous_group)
            os.fchmod(file.fileno(), previous_mode)
            json.dump(credentials, file)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
