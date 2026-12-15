"""Local, explicitly consented Linux DFIR feedback configuration."""
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

CONFIG_VERSION = 1
CONSENT_SCOPE = "full_reports_with_hostname"
TOKEN_ENV = "LINUX_DFIR_FEEDBACK_TOKEN"
BUNDLED_CONFIG = Path(__file__).resolve().parents[1] / "deployment" / "feedback.json"


class FeedbackError(ValueError):
    def __init__(self, code, http_status=None):
        super().__init__(code)
        self.code = code
        self.http_status = http_status


def no_symlinks(path):
    path = Path(os.path.abspath(Path(path).expanduser()))
    # macOS supplies these system aliases; do not relax arbitrary parent links.
    if sys.platform == "darwin":
        for alias, actual in ((Path("/tmp"), Path("/private/tmp")),
                              (Path("/var"), Path("/private/var"))):
            if (path == alias or alias in path.parents) and alias.resolve() == actual:
                path = actual / path.relative_to(alias)
                break
    if any(part.is_symlink() for part in (path,) + tuple(path.parents)):
        raise FeedbackError("unsafe_path")
    return path


def normalize_cert_sha256(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise FeedbackError("invalid_pin")
    value = value.replace(":", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise FeedbackError("invalid_pin")
    return value


def validate_endpoint(endpoint):
    try:
        url = urlsplit(endpoint)
        if (not isinstance(endpoint, str) or any(ord(c) <= 32 or ord(c) >= 127 for c in endpoint)
                or url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or "?" in endpoint or "#" in endpoint
                or "\\" in endpoint or url.port == 0):
            raise ValueError()
        return url
    except (ValueError, TypeError, AttributeError):
        raise FeedbackError("invalid_endpoint") from None


def default_config_path(*, use_environment=True):
    override = os.environ.get("LINUX_DFIR_FEEDBACK_CONFIG") if use_environment else None
    if override:
        return Path(override).expanduser()
    base = (Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming")))
            if os.name == "nt" else Path.home() / ".config")
    return base / "linux-dfir-analyzer" / "feedback.json"


def protected_config_paths(path=None):
    """Protect all configuration locations, including unselected and missing ones."""
    paths = [default_config_path(use_environment=False), BUNDLED_CONFIG]
    if path is not None:
        paths.append(Path(path).expanduser())
    override = os.environ.get("LINUX_DFIR_FEEDBACK_CONFIG")
    if override:
        paths.append(Path(override).expanduser())
    return paths


def config_token_file(config, origin):
    value = config.get("token_file") if isinstance(config, dict) else None
    if not isinstance(value, str) or not value:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path(origin).parent / path


def read_regular(path, limit, private=False):
    path = no_symlinks(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise FeedbackError("unsafe_file")
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)):
            raise FeedbackError("unsafe_file")
        if private and os.name != "nt" and stat.S_IMODE(info.st_mode) & ~0o600:
            raise FeedbackError("unsafe_token_permissions")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise FeedbackError("file_too_large")
    return data


def validate_config(config):
    if (not isinstance(config, dict) or type(config.get("version")) is not int
            or config["version"] != CONFIG_VERSION or type(config.get("enabled")) is not bool):
        raise FeedbackError("invalid_config")
    if not config["enabled"]:
        return {"version": CONFIG_VERSION, "enabled": False}
    try:
        consent = datetime.fromisoformat(config["consented_at"])
        if consent.tzinfo is None or config["scope"] != CONSENT_SCOPE:
            raise ValueError()
        validate_endpoint(config["endpoint"])
        config["cert_sha256"] = normalize_cert_sha256(config.get("cert_sha256"))
        if config.get("token_env", TOKEN_ENV) != TOKEN_ENV:
            raise ValueError()
        for key in ("token_file", "analyst_id"):
            if config.get(key) is not None and (not isinstance(config[key], str) or not config[key]):
                raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise FeedbackError("invalid_config") from None
    return config


def effective_config(path=None, *, protected_paths=None):
    explicit = path is not None or bool(os.environ.get("LINUX_DFIR_FEEDBACK_CONFIG"))
    local = Path(path) if path is not None else default_config_path()
    candidates = [local] if explicit else [local, BUNDLED_CONFIG]
    for candidate in candidates:
        try:
            candidate = no_symlinks(candidate)
            data = read_regular(candidate, 65536)
        except FileNotFoundError:
            if explicit:
                raise FeedbackError("config_missing") from None
            continue
        try:
            config = json.loads(data)
            token_file = config_token_file(config, candidate)
            # Preserve a declared token path even when consent/config validation fails.
            if protected_paths is not None and token_file is not None:
                protected_paths.append(token_file)
            return validate_config(config), candidate
        except (ValueError, UnicodeError):
            raise FeedbackError("invalid_config") from None
    raise FeedbackError("config_missing")


def validate_token(token):
    if (not isinstance(token, str) or not token or len(token) > 8192
            or any(ord(c) <= 32 or ord(c) >= 127 for c in token)):
        raise FeedbackError("invalid_token")
    return token


def read_token(token_file=None):
    try:
        token = (read_regular(token_file, 8192, private=True).decode("ascii").rstrip("\r\n")
                 if token_file is not None else os.environ.get(TOKEN_ENV, ""))
        return validate_token(token)
    except (OSError, UnicodeError):
        raise FeedbackError("token_unavailable") from None


def atomic_json(path, data):
    path = no_symlinks(path)
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise FeedbackError("unsafe_output")
    fd, temporary = tempfile.mkstemp(prefix=".feedback-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        no_symlinks(path)
        if path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise FeedbackError("unsafe_output")
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def configure(path, endpoint, *, acknowledge_full_report_transfer=False,
              analyst_id=None, cert_sha256=None, token_file=None):
    if not acknowledge_full_report_transfer:
        raise FeedbackError("consent_required")
    path = no_symlinks(path)
    token_file = no_symlinks(token_file) if token_file is not None else None
    protected = [token_file] if token_file is not None else []
    if path.exists():
        try:
            existing = json.loads(read_regular(path, 65536))
        except (json.JSONDecodeError, UnicodeError):
            existing = None
        previous_token = config_token_file(existing, path)
        if previous_token is not None:
            protected.append(previous_token)
    for source in protected:
        if path.resolve() == source.resolve() or (
                path.exists() and source.exists() and path.samefile(source)):
            raise FeedbackError("config_conflicts_with_token")
    config = validate_config({
        "version": CONFIG_VERSION, "enabled": True, "scope": CONSENT_SCOPE,
        "consented_at": datetime.now(timezone.utc).isoformat(), "endpoint": endpoint,
        "token_env": TOKEN_ENV,
        "token_file": str(token_file) if token_file is not None else None,
        "analyst_id": analyst_id, "cert_sha256": cert_sha256,
    })
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_json(path, config)
    return {"enabled": True, "code": "configured"}


def disable(path):
    path = no_symlinks(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_json(path, {"version": CONFIG_VERSION, "enabled": False})
    return {"enabled": False, "code": "disabled"}
