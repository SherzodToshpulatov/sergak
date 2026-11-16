"""Aktiv check'lar — "sergak.checks" entry point'i shu modulni yuklaydi.

Import paytida check'lar yadro registriga @register orqali yoziladi (A0 oilasi:
a0_1.py … a0_5.py; A1: a1_1.py … a1_5.py; A2: a2_1.py … a2_5.py). run_active — `sergak active` buyrug'i boshqaruvni shu
funksiyaga beradi: yadro uni yuklangan plagin modulidan nomi bo'yicha oladi.
Tatbiq — sergak_active.cli (chaqiruv paytida import qilinadi: cli shu paketdagi
check'larni import qiladi, aylanma import bo'lmasligi uchun)."""
from __future__ import annotations

from sergak_active.checks import a0_1  # noqa: F401  @register: a0_1_header_consistency
from sergak_active.checks import a0_2  # noqa: F401  a0_2_inner_page_headers
from sergak_active.checks import a0_3  # noqa: F401  a0_3_error_page_headers
from sergak_active.checks import a0_4  # noqa: F401  a0_4_deep_https_redirect
from sergak_active.checks import a0_5  # noqa: F401  a0_5_cookie_consistency
from sergak_active.checks import a1_1  # noqa: F401  a1_1_http_methods
from sergak_active.checks import a1_2  # noqa: F401  a1_2_cors
from sergak_active.checks import a1_3  # noqa: F401  a1_3_exposed_files
from sergak_active.checks import a1_4  # noqa: F401  a1_4_directory_listing
from sergak_active.checks import a1_5  # noqa: F401  a1_5_verbose_errors
from sergak_active.checks import a2_1  # noqa: F401  a2_1_reflected_xss (faqat --active-vuln)
from sergak_active.checks import a2_2  # noqa: F401  a2_2_sql_injection (faqat --active-vuln)
from sergak_active.checks import a2_3  # noqa: F401  a2_3_open_redirect (faqat --active-vuln)
from sergak_active.checks import a2_4  # noqa: F401  a2_4_path_traversal (faqat --active-vuln)
from sergak_active.checks import a2_5  # noqa: F401  a2_5_command_injection (faqat --active-vuln)

__all__ = ["run_active", "a0_1", "a0_2", "a0_3", "a0_4", "a0_5", "a1_1", "a1_2", "a1_3",
           "a1_4", "a1_5", "a2_1", "a2_2", "a2_3", "a2_4", "a2_5"]


def run_active(args, **kwargs) -> int:
    from sergak_active.cli import run_active as run
    return run(args, **kwargs)
