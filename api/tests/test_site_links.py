"""Site rule (Manraj, 3 Dec 2026): no personal LinkedIn profile links anywhere on the site or in listings.
LinkedIn links must point to the company page, https://www.linkedin.com/company/patchlabsdev."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCAN = ["docs", "site", "server.json", "glama.json", "README.md"]
PERSONAL = re.compile(r"linkedin\.com/in/", re.I)
COMPANY = re.compile(r"linkedin\.com/company/([A-Za-z0-9_-]+)", re.I)
TEXT = {".html", ".md", ".txt", ".xml", ".json", ".js", ".css", ".svg"}


def files():
    for name in SCAN:
        p = ROOT / name
        if p.is_file():
            yield p
        elif p.is_dir():
            yield from (f for f in p.rglob("*") if f.is_file() and f.suffix in TEXT)


def test_no_personal_linkedin_links():
    bad = [str(f.relative_to(ROOT)) for f in files() if PERSONAL.search(f.read_text(errors="ignore"))]
    assert not bad, f"personal LinkedIn profile link found (use the company page): {bad}"


def test_linkedin_company_links_are_ours():
    other = {m for f in files() for m in COMPANY.findall(f.read_text(errors="ignore"))} - {"patchlabsdev"}
    assert not other, f"LinkedIn company link other than patchlabsdev: {other}"
