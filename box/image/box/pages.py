"""PDF on stdin, its pages as pictures on stdout. For phones, which cannot show a PDF inside a page."""
import base64, io, json, sys
import pypdfium2 as pdfium
doc = pdfium.PdfDocument(sys.stdin.buffer.read()); out = []; first = sys.argv[1:] == ["first"]  # one small picture for the card
for i in range(min(len(doc), 1 if first else 20)):
    page = doc[i]; w, h = page.get_size(); pic = page.render(scale=min(320 / w, 640 / h) if first else min(1100 / w, 2200 / h, 4)).to_pil().convert("RGB"); b = io.BytesIO(); pic.save(b, "JPEG", quality=82); out.append(base64.b64encode(b.getvalue()).decode())
json.dump({"total": len(doc), "pages": out}, sys.stdout)
