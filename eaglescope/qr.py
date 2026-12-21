"""QR codes for authenticator enrolment, drawn on the server as SVG.

The encoder is Nayuki's qrcodegen (MIT), vendored in eaglescope/vendor, so the
project still has no runtime dependency beyond Flask. The result is an SVG
data URI that the browser shows in an <img>, so no page markup is generated
from the text.
"""

from __future__ import annotations

import base64

from eaglescope.vendor.qrcodegen import QrCode

BORDER = 4  # quiet zone, in modules, as the QR standard asks


def svg_data_uri(text: str) -> str:
    code = QrCode.encode_text(text, QrCode.Ecc.MEDIUM)
    size = code.get_size() + 2 * BORDER
    rects = []
    for y in range(code.get_size()):
        for x in range(code.get_size()):
            if code.get_module(x, y):
                rects.append(f"M{x + BORDER},{y + BORDER}h1v1h-1z")
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
           f'shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/>'
           f'<path fill="#000" d="{"".join(rects)}"/></svg>')
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
