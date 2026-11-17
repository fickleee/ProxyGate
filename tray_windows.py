"""Render the current probe duration into Windows' fixed-size tray icon."""
from tray_status import compact_latency


def latency_icon(latency, color):
    from PIL import Image, ImageDraw, ImageFont
    text = compact_latency(latency)
    try:
        font = ImageFont.truetype("bahnschrift.ttf", 72)
        font.set_variation_by_axes([700, 75])
    except (OSError, ValueError):
        font = ImageFont.truetype("seguisb.ttf", 72)
    box = font.getbbox(text)
    mask = Image.new("L", (box[2] - box[0], box[3] - box[1]), 0)
    ImageDraw.Draw(mask).text((-box[0], -box[1]), text, font=font, fill=255)
    # A solid badge keeps small numerals readable on both light and dark taskbars.
    height = 46
    width = min(56, round(mask.width * height / mask.height))
    mask = mask.resize((width, height), Image.Resampling.LANCZOS)
    image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    ImageDraw.Draw(image).rounded_rectangle((0, 0, 63, 63), radius=9,
                                          fill={"green": "#166534", "amber": "#92400e"}[color])
    ink = Image.new("RGBA", mask.size, "white")
    ink.putalpha(mask)
    image.alpha_composite(ink, ((64-width)//2, (64-height)//2))
    return image
