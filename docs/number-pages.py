#!/usr/bin/env python3
"""Stamp page numbers on the SealRun whitepaper PDF, Bitcoin-style: a plain
number, centred at the foot of every page (including page 1).

Why a separate step: Chrome's --print-to-pdf cannot put a bare page number
in the footer on its own -- its built-in header/footer adds a date, a title
and the file URL, which the paper does not want -- and Chrome ignores @page
margin boxes. So the build stamps the numbers on afterwards.

The number sits on a 14pt baseline from the bottom edge, in the margin band
the print CSS leaves clear (@page bottom margin 2.5cm in
whitepaper-print.css). Even if a browser ignored that margin, the tightest
page of the paper ends ~30pt above the bottom edge, so the number still
clears the text.

Requires: pypdf, reportlab  (pip install pypdf reportlab)

Usage:
    python3 number-pages.py docs/sealrun-whitepaper.pdf
Rewrites the file in place (via a temporary file, so a failure leaves the
original untouched).
"""
import io
import os
import sys
import tempfile

from pypdf import PdfReader, PdfWriter
from reportlab.lib.colors import black
from reportlab.pdfgen import canvas


def main(path):
    # clone_from attaches the pages to the writer, which merge_page needs
    # on pypdf 7+.
    writer = PdfWriter(clone_from=path)
    for number, page in enumerate(writer.pages, start=1):
        width = float(page.mediabox.width)
        height = float(page.mediabox.height)
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=(width, height))
        c.setFillColor(black)
        c.setFont("Helvetica", 11)
        c.drawCentredString(width / 2, 14, str(number))
        c.save()
        buf.seek(0)
        page.merge_page(PdfReader(buf).pages[0])
    tmp = tempfile.NamedTemporaryFile(
        delete=False, dir=os.path.dirname(path) or ".", suffix=".pdf"
    )
    try:
        with open(tmp.name, "wb") as f:
            writer.write(f)
        os.replace(tmp.name, path)
    except Exception:
        os.unlink(tmp.name)
        raise
    print(f"numbered {len(writer.pages)} pages in {path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 number-pages.py <whitepaper.pdf>", file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
