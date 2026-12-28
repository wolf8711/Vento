"""Both unavailable publication captions verified on actual emulator pixels."""
import pathlib, re, subprocess, sys
image=pathlib.Path(sys.argv[1])
ocr_dir=pathlib.Path(sys.argv[2])
assert image.is_file() and image.stat().st_size>10000, "missing actual provider screenshot"
text=subprocess.check_output(["tesseract",str(image),"stdout","--tessdata-dir",str(ocr_dir),"-l","rus+eng","--psm","6"],
                             text=True,stderr=subprocess.DEVNULL,timeout=20)
image.with_suffix(".ocr.txt").write_text(text)
lines=[tuple(re.findall(r"\w+",line.casefold())) for line in text.splitlines()]
a=[i for i,line in enumerate(lines) if line[:2]==("недоступный","узел")]
b=[i for i,line in enumerate(lines) if line[:2]==("неполная","группа")]
statuses=[i for i,line in enumerate(lines) if line in (("не","поддерживается"), ("he","поддерживается"))]
assert len(a)==len(b)==1 and len(statuses)==2, f"Expected unique titles and two visible status captions; OCR={text}"
assert a[0]<statuses[0]<b[0]<statuses[1], f"Status captions do not belong to both provider rows; OCR={text}"
print("PASS: actual rendered unavailable titles and both captions in row order")
