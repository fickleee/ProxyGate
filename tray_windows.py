"""Render the current probe duration into Windows' fixed-size tray icon."""
from tray_status import compact_latency


def latency_icon(latency, color):
    from PIL import Image, ImageDraw, ImageFont
    text = compact_latency(latency)
    image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    # Segoe UI Bold is supplied by Windows; Pillow searches the native font directory.
    for size in range(50, 11, -1):
        font = ImageFont.truetype("segoeuib.ttf", size)
        box = draw.textbbox((0, 0), text, font=font, stroke_width=1)
        if box[2] - box[0] <= 62:
            break
    fill = {"green": "#22c55e", "amber": "#f59e0b"}[color]
    x = (64 - (box[2] - box[0])) / 2 - box[0]
    y = (64 - (box[3] - box[1])) / 2 - box[1]
    draw.text((x, y), text, font=font, fill=fill, stroke_width=1, stroke_fill="#111827")
    return image
