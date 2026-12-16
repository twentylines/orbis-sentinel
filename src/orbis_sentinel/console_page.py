"""Fixed recovery shell distributed with the signed Sentinel release."""
import json
from pathlib import Path


def console_document():
    web = Path(__file__).resolve().parents[2] / 'web'
    page = web / 'console-app.html'
    if not page.exists():
        page = web / 'console.html'
    if page.is_symlink() or not page.is_file() or not 0 < page.stat().st_size <= 1024 * 1024:
        raise ValueError('Missing Sentinel console')
    body = json.dumps({'version': 1, 'html': page.read_text('utf-8')}, separators=(',', ':')).encode('ascii')
    if len(body) > 1280 * 1024:
        raise ValueError('Invalid Sentinel console')
    return body
