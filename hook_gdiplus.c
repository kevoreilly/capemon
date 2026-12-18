/*
CAPE - Config And Payload Extraction
Copyright(C) 2026 CAPE Sandbox developers

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://gnu.org>.
*/

#include "ntapi.h"
#include "hooking.h"
#include "hooks.h"
#include "log.h"

/*
 * GdipBitmapLockBits can be called repeatedly for horizontal strips or tiles
 * of the same bitmap. Retain only the most recently logged bitmap per thread
 * to reduce monitor output volume.
 */
static __declspec(thread) GpBitmap *t_last_locked_bitmap = NULL;

HOOKDEF(GpStatus, WINAPI, GdipCreateBitmapFromFile,
    _In_ const WCHAR *filename,
    _Out_ GpBitmap **bitmap
) {
    GpStatus ret = Old_GdipCreateBitmapFromFile(filename, bitmap);
    GpBitmap *out_bmp = (ret == 0 && bitmap != NULL) ? *bitmap : NULL;

    LOQ_zero("graphics", "up", "FileName", filename, "Bitmap", out_bmp);
    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipCreateBitmapFromFileICM,
    _In_ const WCHAR *filename,
    _Out_ GpBitmap **bitmap
) {
    GpStatus ret = Old_GdipCreateBitmapFromFileICM(filename, bitmap);
    GpBitmap *out_bmp = (ret == 0 && bitmap != NULL) ? *bitmap : NULL;

    LOQ_zero("graphics", "up", "FileName", filename, "Bitmap", out_bmp);
    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipLoadImageFromFile,
    _In_ const WCHAR *filename,
    _Out_ GpImage **image
) {
    GpStatus ret = Old_GdipLoadImageFromFile(filename, image);
    GpImage *out_img = (ret == 0 && image != NULL) ? *image : NULL;

    LOQ_zero("graphics", "up", "FileName", filename, "Image", out_img);
    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipLoadImageFromFileICM,
    _In_ const WCHAR *filename,
    _Out_ GpImage **image
) {
    GpStatus ret = Old_GdipLoadImageFromFileICM(filename, image);
    GpImage *out_img = (ret == 0 && image != NULL) ? *image : NULL;

    LOQ_zero("graphics", "up", "FileName", filename, "Image", out_img);
    return ret;
}

/*
 * Stream-based variants receive image data through an IStream-compatible
 * pointer rather than a file path. Stream contents are not logged.
 */
HOOKDEF(GpStatus, WINAPI, GdipCreateBitmapFromStream,
    _In_ void *stream,
    _Out_ GpBitmap **bitmap
) {
    GpStatus ret = Old_GdipCreateBitmapFromStream(stream, bitmap);
    GpBitmap *out_bmp = (ret == 0 && bitmap != NULL) ? *bitmap : NULL;

    LOQ_zero("graphics", "pp", "Stream", stream, "Bitmap", out_bmp);
    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipLoadImageFromStream,
    _In_ void *stream,
    _Out_ GpImage **image
) {
    GpStatus ret = Old_GdipLoadImageFromStream(stream, image);
    GpImage *out_img = (ret == 0 && image != NULL) ? *image : NULL;

    LOQ_zero("graphics", "pp", "Stream", stream, "Image", out_img);
    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipCreateBitmapFromHBITMAP,
    _In_ HBITMAP hbm,
    _In_opt_ HPALETTE hpal,
    _Out_ GpBitmap **bitmap
) {
    GpStatus ret = Old_GdipCreateBitmapFromHBITMAP(hbm, hpal, bitmap);
    GpBitmap *out_bmp = (ret == 0 && bitmap != NULL) ? *bitmap : NULL;

    LOQ_zero(
        "graphics",
        "ppp",
        "hBitmap", hbm,
        "hPalette", hpal,
        "Bitmap", out_bmp
    );

    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipCreateBitmapFromScan0,
    _In_ INT width,
    _In_ INT height,
    _In_ INT stride,
    _In_ INT format,
    _In_opt_ BYTE *scan0,
    _Out_ GpBitmap **bitmap
) {
    GpStatus ret = Old_GdipCreateBitmapFromScan0(width, height, stride, format, scan0, bitmap);
    GpBitmap *out_bmp = (ret == 0 && bitmap != NULL) ? *bitmap : NULL;

    /*
     * Do not log scan0 contents: it can be large and may contain sensitive
     * image data. Dimensions, stride, format, and the bitmap handle provide
     * sufficient behavioral telemetry.
     */
    LOQ_zero(
        "graphics",
        "iiihp",
        "Width", width,
        "Height", height,
        "Stride", stride,
        "PixelFormat", format,
        "Bitmap", out_bmp
    );

    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipBitmapLockBits,
    _In_ GpBitmap *bitmap,
    _In_opt_ const GpRect *rect,
    _In_ UINT flags,
    _In_ INT format,
    _Out_ GpBitmapData *lockedBitmapData
) {
    GpStatus ret = Old_GdipBitmapLockBits(bitmap, rect, flags, format, lockedBitmapData);

    /*
     * Avoid log spam if an OCR/image routine locks a bitmap in small
     * horizontal strips or tiles on the same thread.
     *
     * Do not update t_last_locked_bitmap after a failed call. Otherwise, a
     * failed lock can suppress a later successful lock for the same bitmap.
     */
    if (ret == 0 && bitmap != NULL && bitmap != t_last_locked_bitmap) {
        UINT width = lockedBitmapData != NULL ? lockedBitmapData->Width : 0;
        UINT height = lockedBitmapData != NULL ? lockedBitmapData->Height : 0;
        INT rect_x = rect != NULL ? rect->X : 0;
        INT rect_y = rect != NULL ? rect->Y : 0;
        INT rect_width = rect != NULL ? rect->Width : 0;
        INT rect_height = rect != NULL ? rect->Height : 0;

        t_last_locked_bitmap = bitmap;

        LOQ_zero(
            "graphics",
            "phhiiiiii",
            "Bitmap", bitmap,
            "Flags", flags,
            "PixelFormat", format,
            "Width", width,
            "Height", height,
            "RectX", rect_x,
            "RectY", rect_y,
            "RectWidth", rect_width,
            "RectHeight", rect_height
        );
    }

    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipSaveImageToFile,
    _In_ GpImage *image,
    _In_ const WCHAR *filename,
    _In_ const CLSID *clsidEncoder,
    _In_opt_ const void *encoderParams
) {
    GpStatus ret = Old_GdipSaveImageToFile(image, filename, clsidEncoder, encoderParams);

    LOQ_zero("graphics", "pu", "Image", image, "FileName", filename);
    return ret;
}

HOOKDEF(GpStatus, WINAPI, GdipSaveImageToStream,
    _In_ GpImage *image,
    _In_ void *stream,
    _In_ const CLSID *clsidEncoder,
    _In_opt_ const void *encoderParams
) {
    GpStatus ret = Old_GdipSaveImageToStream(image, stream, clsidEncoder, encoderParams);

    LOQ_zero("graphics", "pp", "Image", image, "Stream", stream);
    return ret;
}
