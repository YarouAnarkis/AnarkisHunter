"""
AnarkisHunter plugin loader (drop-in).

Taruh file `.py` di folder ini (modules/plugins/) yang mendefinisikan salah satu:
    def run(url, timeout=10, proxy=None, cookies=None, threads=10): ...
    def run_plugin(url, **kwargs): ...

Fungsi harus mengembalikan:
    - list[ScanResult], ATAU
    - dict {"findings": [ScanResult, ...]}

Plugin dimuat otomatis saat fase vuln/auto/plugin dijalankan (kecuali --no-plugins).
Nama file yang diawali underscore (_) diabaikan. Template YAML baru di
templates/ juga otomatis terbaca lewat --template templates/.
"""

import importlib.util
import inspect
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

PLUGINS_DIR = Path(__file__).resolve().parent


def discover_plugin_files() -> List[Path]:
    if not PLUGINS_DIR.exists():
        return []
    return sorted(
        p for p in PLUGINS_DIR.glob("*.py")
        if not p.name.startswith("_")
    )


def load_plugins() -> List[Tuple[str, Callable]]:
    """Import semua plugin dan kembalikan [(nama, fungsi_run), ...]."""
    loaded: List[Tuple[str, Callable]] = []
    for path in discover_plugin_files():
        try:
            spec = importlib.util.spec_from_file_location(f"ah_plugin_{path.stem}", path)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, "run_plugin", None) or getattr(mod, "run", None)
            if callable(fn):
                loaded.append((path.stem, fn))
        except Exception:
            continue
    return loaded


def run_plugins(url: str, **kwargs) -> Tuple[List[Any], List[str]]:
    """Jalankan semua plugin; kwargs difilter sesuai signature masing-masing."""
    findings: List[Any] = []
    errors: List[str] = []
    for name, fn in load_plugins():
        try:
            sig = inspect.signature(fn).parameters
            call_kwargs = {k: v for k, v in kwargs.items() if k in sig}
            result = fn(url, **call_kwargs)
            if isinstance(result, dict):
                items = result.get("findings", []) or []
            elif isinstance(result, list):
                items = result
            else:
                items = []
            for item in items:
                if getattr(item, "module", None) in ("", None):
                    try:
                        item.module = f"plugin_{name}"
                    except Exception:
                        pass
                findings.append(item)
        except Exception as e:
            errors.append(f"{name}: {e}")
    return findings, errors
