"""Single source of truth for panel runtime packaging and backup/migration manifests."""
from pathlib import Path

EXCLUDED_TOP_PY = {"enroll.py", "snapshot_prototype.py"}
EXTRA_TOP_FILES = ("china-ipv4.txt", "THIRD_PARTY_NOTICES.md")
EXECUTABLE_FILES = {"askpass.py"}
WEB_ASSET_SUFFIXES = {".html", ".css", ".js", ".svg", ".png", ".ico", ".json"}

# Persisted node & web runtime data files that must travel across full-site backup/migration.
NODE_DATA_FILES = (
    "/etc/vps-control/usage.json",
    "/etc/vps-control/state.json",
    "/etc/vps-control/listener.json",
    "/etc/vps-control/xray.json",
    "/etc/vps-control/network-before.json",
    "/etc/vps-control/previous-state.json",
)

WEB_DATA_FILES = (
    "/var/lib/vps-web/subscription-host.json",
    "/var/lib/vps-web/subscription-routes.json",
    "/var/lib/vps-web/admin.json",
    "/var/lib/vps-web/site.json",
    "/var/lib/vps-web/hosts.json",
    "/var/lib/vps-web/measurements.json",
    "/var/lib/vps-web/device-measurements.json",
    "/var/lib/vps-web/panel-prefs.json",
    "/var/lib/vps-web/home-ui.json",
    "/var/lib/vps-web/home.custom.html",
    "/var/lib/vps-web/alert-config.json",
    "/var/lib/vps-web/totp.json",
    "/var/lib/vps-web/passkeys.json",
    "/var/lib/vps-web/audit.log.jsonl",
)


def panel_runtime_files(base_dir: Path | None = None) -> list[str]:
    """Discover all runtime Python modules, data tables, and web assets under outputs/vps-control."""
    base = Path(base_dir) if base_dir is not None else Path(__file__).resolve().parent
    names: list[str] = []
    for path in sorted(base.iterdir()):
        if not path.is_file() or path.name.startswith("."):
            continue
        if path.suffix == ".py":
            if path.name.startswith(("test_", "verify_")) or path.name in EXCLUDED_TOP_PY:
                continue
            names.append(path.name)
    for extra in EXTRA_TOP_FILES:
        if (base / extra).is_file():
            names.append(extra)
    web_dir = base / "web"
    if web_dir.is_dir():
        for path in sorted(web_dir.rglob("*")):
            if not path.is_file() or any(part.startswith(".") for part in path.relative_to(web_dir).parts):
                continue
            if path.suffix.lower() in WEB_ASSET_SUFFIXES:
                names.append(str(path.relative_to(base)).replace("\\", "/"))
    return names
