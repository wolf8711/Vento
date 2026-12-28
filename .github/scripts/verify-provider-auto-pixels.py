"""Independent visual assertion against actual Android emulator screenshot pixels."""
import pathlib
import re
import shutil
import subprocess
import sys

CAPTIONS = [
    ('приоритет', 'меньшего', 'расхода', 'json'),
    ('игровые', 'серверы', 'json'),
]

def words(line):
    # Tesseract recognizes the typographic middle dot as a colon or dash.
    # The complete provider wording and JSON token must otherwise match exactly.
    return tuple(re.findall(r'[\w]+', line.casefold()))


def verified(text):
    lines = [words(line) for line in text.splitlines() if words(line)]
    matches = [[idx for idx, line in enumerate(lines) if line[:len(caption)] == caption and line[len(caption):] in ((), ('нет', 'замера'))] for caption in CAPTIONS]
    if any(len(found) != 1 for found in matches):
        return False
    lte, games = [found[0] for found in matches]
    if not (0 < lte < games and games == lte + 2):
        return False
    # The title immediately above each caption is a separate logical row.
    # Emoji is intentionally not OCR-guessed; the instrumentation asserts the
    # complete exact title (including emoji) occurs once in accessibility.
    if 'lte' not in lines[lte - 1] or 'игры' not in lines[games - 1]:
        return False
    if sum('игры' in line for line in lines) != 1:
        return False
    if any(('технический', 'узел') == line[:2] for line in lines):
        return False
    return True


def main():
    directory, tessdata = map(pathlib.Path, sys.argv[1:])
    frames = sorted(directory.glob('provider-auto-frame-*.png'))
    if len(frames) != 8:
        raise SystemExit(f'Expected eight real Android frames, received {len(frames)}')
    for frame in frames:
        result = subprocess.run(['tesseract', str(frame), 'stdout', '--tessdata-dir', str(tessdata), '-l', 'rus+eng', '--psm', '6'],
                                check=True, capture_output=True, text=True)
        frame.with_suffix('.ocr.txt').write_text(result.stdout, encoding='utf-8')
        if verified(result.stdout):
            shutil.copyfile(frame, directory / 'provider-auto.png')
            print(f'PASS provider AUTO-LTE and AUTO-Games exact captions/order on rendered pixels: {frame.name}')
            return
    raise SystemExit('Provider visual check failed: neither exact caption pair in one real frame; see screenshots and OCR text')


if __name__ == '__main__':
    main()
