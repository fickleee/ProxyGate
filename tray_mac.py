"""Compact native macOS status image: colored symbol above a measured duration."""
from pathlib import Path

import AppKit
from Foundation import NSString

from tray_status import compact_latency

STATUS_SIZE = (28, 22)
BACKING_SCALE = 2


class CompactStatusIcon:
    def __init__(self, resource_dir):
        self.sources = {}
        self.last_visual = None
        self.metadata = None
        for color in ("green", "red", "amber", "gray"):
            path = Path(resource_dir) / ("assets/tray-%s.png" % color)
            image = AppKit.NSImage.alloc().initWithContentsOfFile_(str(path))
            if image is None:
                raise ValueError("Missing status image: " + color)
            self.sources[color] = image

    def render(self, color, latency, dark=False):
        width, height = STATUS_SIZE
        rep = AppKit.NSBitmapImageRep.alloc().initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel_(
            None, width * BACKING_SCALE, height * BACKING_SCALE, 8, 4,
            True, False, AppKit.NSDeviceRGBColorSpace, 0, 0)
        context = AppKit.NSGraphicsContext.graphicsContextWithBitmapImageRep_(rep)
        text = compact_latency(latency)
        font = AppKit.NSFont.monospacedDigitSystemFontOfSize_weight_(9.5, AppKit.NSFontWeightSemibold)
        attributes = {AppKit.NSFontAttributeName: font,
                      AppKit.NSForegroundColorAttributeName: AppKit.NSColor.whiteColor() if dark else AppKit.NSColor.blackColor()}
        label = NSString.stringWithString_(text)
        text_size = label.sizeWithAttributes_(attributes)
        AppKit.NSGraphicsContext.saveGraphicsState()
        try:
            AppKit.NSGraphicsContext.setCurrentContext_(context)
            transform = AppKit.NSAffineTransform.transform()
            transform.scaleBy_(BACKING_SCALE)
            transform.concat()
            AppKit.NSColor.clearColor().set()
            AppKit.NSRectFillUsingOperation(((0, 0), STATUS_SIZE), AppKit.NSCompositingOperationCopy)
            context.setImageInterpolation_(AppKit.NSImageInterpolationHigh)
            context.setShouldAntialias_(True)
            # Reserve the lower ten points for digits; enlarge the symbol when there is no measurement.
            side = 12 if text else 18
            symbol_y = 10 if text else (height - side) / 2
            self.sources[color].drawInRect_fromRect_operation_fraction_(
                (((width - side) / 2, symbol_y), (side, side)), AppKit.NSZeroRect,
                AppKit.NSCompositingOperationSourceOver, 1)
            if text:
                x = round((width - text_size.width) * BACKING_SCALE / 2) / BACKING_SCALE
                y = round((10 - text_size.height) * BACKING_SCALE / 2) / BACKING_SCALE
                label.drawAtPoint_withAttributes_((x, y), attributes)
            context.flushGraphics()
        finally:
            AppKit.NSGraphicsContext.restoreGraphicsState()
        rep.setSize_(STATUS_SIZE)
        image = AppKit.NSImage.alloc().initWithSize_(STATUS_SIZE)
        image.addRepresentation_(rep)
        image.setTemplate_(False)
        return image, {"latency_text": text, "dark_appearance": dark,
                       "image_width": float(image.size().width), "image_height": float(image.size().height),
                       "pixel_width": rep.pixelsWide(), "pixel_height": rep.pixelsHigh(),
                       "font_name": str(font.fontName()), "font_size": float(font.pointSize()),
                       "text_width": float(text_size.width), "vertical_layout": True}

    def apply(self, button, color, latency):
        appearance = button.effectiveAppearance().bestMatchFromAppearancesWithNames_(
            [AppKit.NSAppearanceNameAqua, AppKit.NSAppearanceNameDarkAqua])
        dark = appearance == AppKit.NSAppearanceNameDarkAqua
        visual = (color, compact_latency(latency), dark)
        # Assigning an NSStatusBarButton image can notify effectiveAppearance again.
        if self.last_visual == visual:
            return self.metadata
        image, metadata = self.render(color, latency, dark)
        previous = button.image()
        if previous is not None:
            previous.setName_(None)
        image.setName_("ProxyGate-" + color)
        if self.last_visual is None:
            button.setTitle_("")
            button.setImagePosition_(AppKit.NSImageOnly)
            button.setImageScaling_(AppKit.NSImageScaleNone)
        button.setImage_(image)
        metadata.update(button_title=str(button.title()), native_image=str(button.image().name()),
                        image_position=int(button.imagePosition()),
                        layout_width=float(button.cell().cellSize().width),
                        icon_matches_expected=button.image() == image,
                        icon_matches_asset=False, template=bool(button.image().isTemplate()))
        self.last_visual = visual
        self.metadata = metadata
        return metadata
