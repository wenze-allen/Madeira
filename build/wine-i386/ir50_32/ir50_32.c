/* ir50_32.dll: the Video for Windows decoder of the codecs that Wine has no VFW driver for.
 *                                                                         (MADEIRA avi-vfw)
 *
 * WHY THIS EXISTS
 * ---------------
 * A game that does not play its AVI movies through DirectShow plays them through Video for
 * Windows: MCI's AVIVideo (mciavi32), MCIWnd, AVIStreamGetFrame (avifil32), or ICLocate and
 * ICDecompress directly.  Those load a driver DLL per codec, named in system.ini's [drivers32].
 * Wine has drivers for Cinepak, MS RLE and MS Video 1.  Its ir50_32.dll (Indeo 5) needs
 * GStreamer, so this port never shipped it, and there is none for Indeo 3 and 4 (part of Windows
 * until XP) or for MPEG-4 (DivX, Xvid and Microsoft's).  The movie then does not open.
 *
 * This DLL takes the place of Wine's ir50_32.dll in the 32-bit farm.  Every prefix's system.ini
 * already names it (vidc.IV50=ir50_32.dll), and that is enough for all its codecs where the
 * driver is looked for by format: ICLocate, which MCI and AVIFile use, asks every driver listed
 * whether it can decode the file.  For a program that opens "vidc.iv32" by name the app adds the
 * other names (madeira_add_vfw_codecs in WineProcessBridge.m).
 *
 * HOW
 * ---
 * The decoders are the ones of the DirectShow route: libavcodec, on winegstreamer's unix side
 * (build/ntdll-unix/wg_transform_wmv_ios.c).  They are reached through the object that Wine's own
 * ir50_32.dll uses, winegstreamer_create_video_decoder(), a Media Foundation transform that takes
 * MFVideoFormat_IV50 only.  The AVI's whole BITMAPINFOHEADER goes along as the type's user data,
 * and its biCompression tells the unix side the codec.  The list of codecs is there and not here:
 * this DLL asks by creating a decoder, and remembers the answer.
 *
 * winegstreamer.dll and mfplat.dll are loaded when a decoder is first wanted, so a program that
 * only lists the installed codecs does not load Media Foundation.
 *
 * MADEIRA_WG_AVI=0 makes the unix side refuse, and then DRV_OPEN fails: as without this DLL.
 *
 * Built by build/wine-i386/build-ir50.sh.
 */
#define COBJMACROS
#include <stdlib.h>
#include <windows.h>
#include <vfw.h>
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>

/* MFVideoFormat_IV50: a FOURCC in the media subtype base GUID; not in the SDK's headers */
static const GUID format_iv50 =
    { mmioFOURCC( 'I', 'V', '5', '0' ), 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

/* DRV_OPEN without ICOPEN: winmm opens every driver once like that before the real open */
#define SESSION_ID 1

#define MAX_FORMAT_SIZE 0x10000
#define MAX_DIMENSION   16384

struct instance
{
    DWORD handler;              /* the FOURCC it was opened as */
    IMFTransform *decoder;      /* from ICM_DECOMPRESS_BEGIN to ICM_DECOMPRESS_END */
    IMFSample *sample;          /* the picture last decoded, in the output format, tightly packed */
    IMFMediaBuffer *buffer;
    BOOL has_picture;
    const GUID *subtype;        /* the output format */
    LONG width, height;         /* height < 0: top-down */
    DWORD stride;
};

/* ------------------------------------------------------------------ the decoder object */

static HRESULT (WINAPI *create_video_decoder)( IMFTransform ** );
static HRESULT (WINAPI *create_media_type)( IMFMediaType ** );
static HRESULT (WINAPI *create_sample)( IMFSample ** );
static HRESULT (WINAPI *create_memory_buffer)( DWORD, IMFMediaBuffer ** );

static SRWLOCK lock = SRWLOCK_INIT;     /* the function pointers and the answers below */

static BOOL load_functions(void)
{
    static BOOL done, loaded;
    HMODULE winegstreamer, mfplat, self;

    AcquireSRWLockExclusive( &lock );
    if (!done)
    {
        done = TRUE;
        /* None is ever freed, this DLL neither: winmm unloads a driver after each use, and what
         * can_decode() has learnt would go with it. */
        GetModuleHandleExW( GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            (const WCHAR *)&lock, &self );
        winegstreamer = LoadLibraryW( L"winegstreamer.dll" );
        mfplat = LoadLibraryW( L"mfplat.dll" );
        if (winegstreamer && mfplat)
        {
            create_video_decoder = (void *)GetProcAddress( winegstreamer, "winegstreamer_create_video_decoder" );
            create_media_type = (void *)GetProcAddress( mfplat, "MFCreateMediaType" );
            create_sample = (void *)GetProcAddress( mfplat, "MFCreateSample" );
            create_memory_buffer = (void *)GetProcAddress( mfplat, "MFCreateMemoryBuffer" );
        }
        loaded = create_video_decoder && create_media_type && create_sample && create_memory_buffer;
    }
    ReleaseSRWLockExclusive( &lock );
    return loaded;
}

static IMFMediaType *make_type( const GUID *subtype, LONG width, LONG height, const BITMAPINFOHEADER *user_data )
{
    IMFMediaType *type;
    HRESULT hr;

    if (FAILED(create_media_type( &type ))) return NULL;
    hr = IMFMediaType_SetGUID( type, &MF_MT_MAJOR_TYPE, &MFMediaType_Video );
    if (SUCCEEDED(hr)) hr = IMFMediaType_SetGUID( type, &MF_MT_SUBTYPE, subtype );
    if (SUCCEEDED(hr)) hr = IMFMediaType_SetUINT64( type, &MF_MT_FRAME_SIZE, (UINT64)width << 32 | (DWORD)labs( height ) );
    if (SUCCEEDED(hr) && user_data)
        hr = IMFMediaType_SetBlob( type, &MF_MT_USER_DATA, (const UINT8 *)user_data, user_data->biSize );
    if (SUCCEEDED(hr)) return type;
    IMFMediaType_Release( type );
    return NULL;
}

/* bytes per row of a DIB */
static DWORD dib_stride( LONG width, WORD bits )
{
    return ((DWORD)width * bits + 31) / 32 * 4;
}

/* The output's Media Foundation type.  The sign of its stride says which way up the rows go. */
static IMFMediaType *make_output_type( const GUID *subtype, LONG width, LONG height, DWORD stride )
{
    IMFMediaType *type = make_type( subtype, width, height, NULL );

    if (type && FAILED(IMFMediaType_SetUINT32( type, &MF_MT_DEFAULT_STRIDE, height < 0 ? stride : -stride )))
    {
        IMFMediaType_Release( type );
        type = NULL;
    }
    return type;
}

/* A decoder for `in`, or NULL if there is none for its codec. */
static IMFTransform *create_decoder( const BITMAPINFOHEADER *in, const GUID *subtype, LONG height, DWORD stride )
{
    IMFTransform *decoder = NULL;
    IMFMediaType *input, *output;
    HRESULT hr = E_FAIL;

    if (!load_functions() || FAILED(create_video_decoder( &decoder ))) return NULL;
    input = make_type( &format_iv50, in->biWidth, in->biHeight, in );
    output = make_output_type( subtype, in->biWidth, height, stride );
    if (input && output)
    {
        hr = IMFTransform_SetInputType( decoder, 0, input, 0 );
        if (SUCCEEDED(hr)) hr = IMFTransform_SetOutputType( decoder, 0, output, 0 );   /* this opens it */
    }
    if (input) IMFMediaType_Release( input );
    if (output) IMFMediaType_Release( output );
    if (SUCCEEDED(hr)) return decoder;
    IMFTransform_Release( decoder );
    return NULL;
}

/* Is there a decoder for this codec?  Asked once per codec. */
static BOOL can_decode( const BITMAPINFOHEADER *in )
{
    static struct { DWORD codec; BOOL answer; } known[32];
    static unsigned int count;
    IMFTransform *decoder;
    unsigned int i;
    BOOL answer;

    AcquireSRWLockExclusive( &lock );
    for (i = 0; i < count; i++) if (known[i].codec == in->biCompression) break;
    answer = i < count && known[i].answer;
    ReleaseSRWLockExclusive( &lock );
    if (i < count) return answer;

    if ((decoder = create_decoder( in, &MFVideoFormat_RGB32, in->biHeight, dib_stride( in->biWidth, 32 ) )))
        IMFTransform_Release( decoder );
    answer = !!decoder;

    AcquireSRWLockExclusive( &lock );
    if (count < ARRAYSIZE(known))
    {
        known[count].codec = in->biCompression;
        known[count++].answer = answer;
    }
    ReleaseSRWLockExclusive( &lock );
    return answer;
}

/* ------------------------------------------------------------------ formats */

static BOOL check_input( const BITMAPINFOHEADER *in )
{
    if (!in || in->biSize < sizeof(*in) || in->biSize > MAX_FORMAT_SIZE) return FALSE;
    if (in->biWidth <= 0 || in->biWidth > MAX_DIMENSION) return FALSE;
    if (!in->biHeight || in->biHeight > MAX_DIMENSION || in->biHeight < -MAX_DIMENSION) return FALSE;
    if (in->biCompression <= BI_PNG) return FALSE;      /* no FOURCC: RGB, RLE, BITFIELDS, JPEG, PNG */
    return can_decode( in );
}

/* The Media Foundation subtype of a DIB format, or NULL if it is not one written here. */
static const GUID *output_subtype( const BITMAPINFOHEADER *out )
{
    const DWORD *masks = (const DWORD *)(out + 1);      /* the same place in the longer headers */

    if (out->biSize < sizeof(*out)) return NULL;
    if (out->biCompression == BI_RGB)
    {
        switch (out->biBitCount)
        {
        case 16: return &MFVideoFormat_RGB555;
        case 24: return &MFVideoFormat_RGB24;
        case 32: return &MFVideoFormat_RGB32;
        }
    }
    else if (out->biCompression == BI_BITFIELDS)
    {
        if (out->biBitCount == 16 && masks[0] == 0xf800 && masks[1] == 0x07e0 && masks[2] == 0x001f)
            return &MFVideoFormat_RGB565;
        if (out->biBitCount == 16 && masks[0] == 0x7c00 && masks[1] == 0x03e0 && masks[2] == 0x001f)
            return &MFVideoFormat_RGB555;
        if (out->biBitCount == 32 && masks[0] == 0xff0000 && masks[1] == 0xff00 && masks[2] == 0xff)
            return &MFVideoFormat_RGB32;
    }
    return NULL;
}

/* What the plain messages mean in terms of the EX ones: the whole picture, to the whole DIB. */
static ICDECOMPRESSEX whole_picture( BITMAPINFOHEADER *in, BITMAPINFOHEADER *out )
{
    ICDECOMPRESSEX ex = { 0 };

    ex.lpbiSrc = in;
    ex.lpbiDst = out;
    if (in)
    {
        ex.dxSrc = in->biWidth;
        ex.dySrc = labs( in->biHeight );
    }
    if (out)
    {
        ex.dxDst = out->biWidth;
        ex.dyDst = labs( out->biHeight );
    }
    return ex;
}

static LRESULT decompress_query( const ICDECOMPRESSEX *ex )
{
    const BITMAPINFOHEADER *in = ex->lpbiSrc, *out = ex->lpbiDst;

    if (!check_input( in )) return ICERR_BADFORMAT;
    /* the whole picture only, at its own size */
    if (ex->xSrc || ex->ySrc || ex->dxSrc != in->biWidth || ex->dySrc != labs( in->biHeight )) return ICERR_BADFORMAT;
    if (!out) return ICERR_OK;
    if (!output_subtype( out )) return ICERR_BADFORMAT;
    if (ex->dxDst != in->biWidth || ex->dyDst != labs( in->biHeight )) return ICERR_BADFORMAT;
    if (ex->xDst < 0 || ex->yDst < 0 || ex->xDst + ex->dxDst > out->biWidth || ex->yDst + ex->dyDst > labs( out->biHeight ))
        return ICERR_BADFORMAT;
    return ICERR_OK;
}

static LRESULT decompress_get_format( const BITMAPINFOHEADER *in, BITMAPINFOHEADER *out )
{
    if (!check_input( in )) return ICERR_BADFORMAT;
    if (!out) return sizeof(*out);
    memset( out, 0, sizeof(*out) );
    out->biSize = sizeof(*out);
    out->biWidth = in->biWidth;
    out->biHeight = labs( in->biHeight );
    out->biPlanes = 1;
    out->biBitCount = 24;
    out->biCompression = BI_RGB;
    out->biSizeImage = dib_stride( out->biWidth, 24 ) * out->biHeight;
    return ICERR_OK;
}

/* ------------------------------------------------------------------ decoding */

static void decompress_end( struct instance *instance )
{
    if (instance->decoder) IMFTransform_Release( instance->decoder );
    if (instance->sample) IMFSample_Release( instance->sample );
    if (instance->buffer) IMFMediaBuffer_Release( instance->buffer );
    instance->decoder = NULL;
    instance->sample = NULL;
    instance->buffer = NULL;
    instance->has_picture = FALSE;
}

/* Takes the output format of `ex`.  A decoder that is running keeps its state: only what it
 * writes changes. */
static LRESULT set_output( struct instance *instance, const ICDECOMPRESSEX *ex )
{
    const BITMAPINFOHEADER *in = ex->lpbiSrc, *out = ex->lpbiDst;
    const GUID *subtype = output_subtype( out );
    LONG height = out->biHeight < 0 ? -labs( in->biHeight ) : labs( in->biHeight );
    DWORD stride = dib_stride( in->biWidth, out->biBitCount );
    IMFMediaBuffer *buffer = NULL;
    IMFSample *sample = NULL;
    IMFMediaType *type;
    HRESULT hr;

    if (instance->sample && instance->subtype == subtype && instance->width == in->biWidth && instance->height == height)
        return ICERR_OK;

    if (!instance->decoder)
    {
        if (!(instance->decoder = create_decoder( in, subtype, height, stride ))) return ICERR_BADFORMAT;
    }
    else
    {
        if (!(type = make_output_type( subtype, in->biWidth, height, stride ))) return ICERR_MEMORY;
        hr = IMFTransform_SetOutputType( instance->decoder, 0, type, 0 );
        IMFMediaType_Release( type );
        if (FAILED(hr)) return ICERR_BADFORMAT;
    }

    hr = create_memory_buffer( stride * labs( height ), &buffer );
    if (SUCCEEDED(hr)) hr = create_sample( &sample );
    if (SUCCEEDED(hr)) hr = IMFSample_AddBuffer( sample, buffer );
    if (FAILED(hr))
    {
        if (sample) IMFSample_Release( sample );
        if (buffer) IMFMediaBuffer_Release( buffer );
        return ICERR_MEMORY;
    }
    if (instance->sample) IMFSample_Release( instance->sample );
    if (instance->buffer) IMFMediaBuffer_Release( instance->buffer );
    instance->sample = sample;
    instance->buffer = buffer;
    instance->has_picture = FALSE;
    instance->subtype = subtype;
    instance->width = in->biWidth;
    instance->height = height;
    instance->stride = stride;
    return ICERR_OK;
}

static LRESULT decompress_begin( struct instance *instance, const ICDECOMPRESSEX *ex )
{
    LRESULT ret;

    if (!ex->lpbiDst) return ICERR_BADPARAM;
    if ((ret = decompress_query( ex ))) return ret;
    decompress_end( instance );
    if ((ret = set_output( instance, ex ))) decompress_end( instance );
    return ret;
}

/* The next picture, into instance->sample. */
static HRESULT read_picture( struct instance *instance )
{
    MFT_OUTPUT_DATA_BUFFER output = { 0 };
    DWORD status;
    HRESULT hr;

    output.pSample = instance->sample;
    hr = IMFTransform_ProcessOutput( instance->decoder, 0, 1, &output, &status );
    if (output.pEvents) IMFCollection_Release( output.pEvents );
    if (hr == S_OK) instance->has_picture = TRUE;
    return hr;
}

static HRESULT push_frame( struct instance *instance, const void *data, DWORD size, BOOL keyframe )
{
    IMFMediaBuffer *buffer;
    IMFSample *sample = NULL;
    BYTE *dst;
    HRESULT hr;

    if (FAILED(hr = create_memory_buffer( size, &buffer ))) return hr;
    if (SUCCEEDED(hr = IMFMediaBuffer_Lock( buffer, &dst, NULL, NULL )))
    {
        memcpy( dst, data, size );
        IMFMediaBuffer_Unlock( buffer );
        hr = IMFMediaBuffer_SetCurrentLength( buffer, size );
    }
    if (SUCCEEDED(hr)) hr = create_sample( &sample );
    if (SUCCEEDED(hr)) hr = IMFSample_AddBuffer( sample, buffer );
    if (SUCCEEDED(hr) && keyframe) IMFSample_SetUINT32( sample, &MFSampleExtension_CleanPoint, 1 );
    if (SUCCEEDED(hr)) hr = IMFTransform_ProcessInput( instance->decoder, 0, sample, 0 );
    if (sample) IMFSample_Release( sample );
    IMFMediaBuffer_Release( buffer );
    return hr;
}

static LRESULT decompress( struct instance *instance, const ICDECOMPRESSEX *ex )
{
    DWORD dst_stride, row, y;
    LRESULT ret;
    BYTE *src, *dst;

    if (!ex->lpbiSrc || !ex->lpbiDst || !ex->lpDst) return ICERR_BADPARAM;
    if (!instance->decoder && (ret = decompress_begin( instance, ex ))) return ret;     /* no BEGIN */
    if ((ret = decompress_query( ex )) || (ret = set_output( instance, ex ))) return ret;

    /* An empty frame repeats the picture. */
    if (ex->lpSrc && ex->lpbiSrc->biSizeImage && !(ex->dwFlags & ICDECOMPRESS_NULLFRAME))
    {
        if (FAILED(push_frame( instance, ex->lpSrc, ex->lpbiSrc->biSizeImage, !(ex->dwFlags & ICDECOMPRESS_NOTKEYFRAME) )))
            return ICERR_ERROR;
        /* No picture for this frame: it is damaged, says "no change", or waits for the next one
         * (B-frames).  The one before it stays.  Two (MPEG-4 can pack them): the later one. */
        while (read_picture( instance ) == S_OK) ;
    }
    if (!instance->has_picture || (ex->dwFlags & (ICDECOMPRESS_HURRYUP | ICDECOMPRESS_PREROLL))) return ICERR_OK;

    if (FAILED(IMFMediaBuffer_Lock( instance->buffer, &src, NULL, NULL ))) return ICERR_INTERNAL;
    dst_stride = dib_stride( ex->lpbiDst->biWidth, ex->lpbiDst->biBitCount );
    row = instance->width * (ex->lpbiDst->biBitCount / 8);
    dst = (BYTE *)ex->lpDst + ex->yDst * dst_stride + ex->xDst * (ex->lpbiDst->biBitCount / 8);
    for (y = 0; y < (DWORD)labs( instance->height ); y++)
        memcpy( dst + y * dst_stride, src + y * instance->stride, row );
    IMFMediaBuffer_Unlock( instance->buffer );
    return ICERR_OK;
}

/* ------------------------------------------------------------------ the driver */

static LRESULT open_driver( const ICOPEN *open )
{
    static const BITMAPINFOHEADER indeo5 =
        { sizeof(indeo5), 64, 64, 1, 24, mmioFOURCC( 'I', 'V', '5', '0' ), 0, 0, 0, 0, 0 };
    struct instance *instance;

    if (!open) return SESSION_ID;
    /* 'vidc' or 'VIDC' */
    if ((open->fccType | 0x20202020) != ICTYPE_VIDEO) return 0;
    if (open->dwFlags == ICMODE_COMPRESS || open->dwFlags == ICMODE_FASTCOMPRESS) return 0;
    if (!can_decode( &indeo5 )) return 0;       /* switched off */
    if (!(instance = calloc( 1, sizeof(*instance) ))) return 0;
    instance->handler = open->fccHandler;
    return (LRESULT)instance;
}

static LRESULT get_info( const struct instance *instance, ICINFO *info, DWORD size )
{
    if (!info) return sizeof(*info);
    if (size < sizeof(*info)) return 0;
    memset( info, 0, sizeof(*info) );
    info->dwSize = sizeof(*info);
    info->fccType = ICTYPE_VIDEO;
    info->fccHandler = instance ? instance->handler : mmioFOURCC( 'I', 'V', '5', '0' );
    info->dwVersion = info->dwVersionICM = ICVERSION;
    lstrcpynW( info->szName, L"Indeo, MPEG-4", ARRAYSIZE(info->szName) );
    lstrcpynW( info->szDescription, L"Indeo 3, 4, 5 and MPEG-4 (DivX, Xvid) decoder", ARRAYSIZE(info->szDescription) );
    /* msvfw32 fills in szDriver */
    return sizeof(*info);
}

LRESULT WINAPI DriverProc( DWORD_PTR id, HDRVR driver, UINT msg, LPARAM param1, LPARAM param2 )
{
    struct instance *instance = id > SESSION_ID ? (struct instance *)id : NULL;
    ICDECOMPRESSEX ex;

    (void)driver;
    switch (msg)
    {
    case DRV_LOAD:
    case DRV_ENABLE:
    case DRV_DISABLE:
    case DRV_FREE:
        return 1;

    case DRV_OPEN:
        return open_driver( (const ICOPEN *)param2 );

    case DRV_CLOSE:
        if (instance)
        {
            decompress_end( instance );
            free( instance );
        }
        return 1;

    case ICM_GETINFO:
        return get_info( instance, (ICINFO *)param1, param2 );

    case ICM_DECOMPRESS_QUERY:
        ex = whole_picture( (BITMAPINFOHEADER *)param1, (BITMAPINFOHEADER *)param2 );
        return decompress_query( &ex );
    case ICM_DECOMPRESSEX_QUERY:
        return param1 ? decompress_query( (const ICDECOMPRESSEX *)param1 ) : ICERR_BADPARAM;

    case ICM_DECOMPRESS_GET_FORMAT:
        return decompress_get_format( (const BITMAPINFOHEADER *)param1, (BITMAPINFOHEADER *)param2 );

    case ICM_DECOMPRESS_BEGIN:
        if (!instance) return ICERR_BADHANDLE;
        ex = whole_picture( (BITMAPINFOHEADER *)param1, (BITMAPINFOHEADER *)param2 );
        return decompress_begin( instance, &ex );
    case ICM_DECOMPRESSEX_BEGIN:
        if (!instance) return ICERR_BADHANDLE;
        return param1 ? decompress_begin( instance, (const ICDECOMPRESSEX *)param1 ) : ICERR_BADPARAM;

    case ICM_DECOMPRESS:
    {
        const ICDECOMPRESS *params = (const ICDECOMPRESS *)param1;

        if (!instance) return ICERR_BADHANDLE;
        if (!params) return ICERR_BADPARAM;
        ex = whole_picture( params->lpbiInput, params->lpbiOutput );
        ex.dwFlags = params->dwFlags;
        ex.lpSrc = params->lpInput;
        ex.lpDst = params->lpOutput;
        return decompress( instance, &ex );
    }
    case ICM_DECOMPRESSEX:
        if (!instance) return ICERR_BADHANDLE;
        return param1 ? decompress( instance, (const ICDECOMPRESSEX *)param1 ) : ICERR_BADPARAM;

    case ICM_DECOMPRESS_END:
    case ICM_DECOMPRESSEX_END:
        if (!instance) return ICERR_BADHANDLE;
        decompress_end( instance );
        return ICERR_OK;

    default:
        return ICERR_UNSUPPORTED;
    }
}

BOOL WINAPI DllMain( HINSTANCE module, DWORD reason, void *reserved )
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls( module );
    return TRUE;
}
