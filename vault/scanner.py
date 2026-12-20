"""Local content policy plus optional, fail-closed ClamAV subprocess."""

import io
import shutil
import subprocess
from pathlib import Path

import yara
from flask import current_app
from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

MAX_FILE = 5 * 1024 * 1024
RULES = yara.compile(
    source=Path(__file__).with_name("passive.yar").read_text(encoding="utf8")
)
BLOCKED_KEYS = {
    "/JS",
    "/JavaScript",
    "/AA",
    "/XFA",
    "/EmbeddedFiles",
    "/EF",
    "/RichMediaContent",
}
BLOCKED_ACTIONS = {
    "/Launch",
    "/JavaScript",
    "/ImportData",
    "/SubmitForm",
    "/GoToR",
    "/GoToE",
    "/Rendition",
}


class Reject(ValueError):
    pass


def inspect_tree(reader):
    work = [reader.trailer]
    visited = set()
    count = 0
    while work:
        node = work.pop()
        count += 1
        if count > 150000:
            raise Reject("PDF structure is too complex.")
        if isinstance(node, IndirectObject):
            pointer = (node.idnum, node.generation)
            if pointer in visited:
                continue
            visited.add(pointer)
            node = node.get_object()
        if isinstance(node, DictionaryObject):
            if (
                BLOCKED_KEYS.intersection(node)
                or str(node.get("/S", "")) in BLOCKED_ACTIONS
            ):
                raise Reject("Active content or attachments detected. Use a flat PDF.")
            work.extend(node.values())
        elif isinstance(node, ArrayObject):
            work.extend(node)


def clam(raw):
    exe = shutil.which("clamscan")
    if not exe:
        raise Reject("ClamAV required but unavailable. Upload blocked.")
    try:
        result = subprocess.run(
            [exe, "--no-summary", "-"],
            input=raw,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=50,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Reject("ClamAV unavailable or timed out. Upload blocked.") from exc
    if result.returncode == 1:
        raise Reject("ClamAV reported a threat. Upload blocked.")
    if result.returncode != 0:
        raise Reject("ClamAV could not complete its scan. Check its definitions.")


def screen(filename, raw):
    if (
        not filename.lower().endswith(".pdf")
        or not raw.startswith(b"%PDF-")
        or b"%%EOF" not in raw[-1024:]
    ):
        raise Reject("Choose a valid PDF with a .pdf extension.")
    if len(raw) > MAX_FILE:
        raise Reject("The file exceeds 5 MiB.")
    try:
        matches = RULES.match(data=raw, timeout=3)
    except yara.Error as exc:
        raise Reject("The rule scan could not finish. Upload blocked.") from exc
    if matches:
        raise Reject("YARA blocked this file · " + matches[0].rule.replace("_", " "))
    scan = "YARA + PDF"
    if current_app.config["CLAMAV"]:
        clam(raw)
        scan += " + ClamAV"
    try:
        reader = PdfReader(io.BytesIO(raw), strict=True)
        if reader.is_encrypted:
            raise Reject("Remove the PDF password before uploading.")
        inspect_tree(reader)
        pages = len(reader.pages)
        if not 1 <= pages <= 100:
            raise Reject("Provide a PDF of 1 to 100 pages.")
    except Reject:
        raise
    except Exception as exc:
        raise Reject("Unable to validate the PDF structure.") from exc
    return pages, scan
