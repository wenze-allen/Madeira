#!/usr/bin/env python3
"""The Video for Windows route for AVI movies (avi-vfw); no Wine runs.

Games that play an AVI through MCI (mciavi32), AVIFile or ICDecompress need a VFW driver for its
codec. build/wine-i386/ir50_32 is this port's: Indeo 3/4/5 and MPEG-4, on the decoders of
build/ntdll-unix/wg_transform_wmv_ios.c.

1. Source checks: build/wine-i386/build.sh builds the DLL (a failure stops nothing) and skips Wine's
   ir50_32; the app adds the codec names after the 32-bit farm is linked; docs/MEDIA.md.
2. madeira_add_vfw_codecs (app/Madeira/WineProcessBridge.m), compiled on the host: the shipped
   prefix's system.ini and made-up ones. What is there stays, byte for byte; what is missing is
   added once; other sections, comments and line ends are left alone.
3. The driver compiles without warnings and exports DriverProc (skipped without a mingw compiler).
4. The decoder transform with the driver's input (MFVideoFormat_IV50 with the AVI's
   BITMAPINFOHEADER as user data), under ASan/UBSan, against an independent libavcodec decode:
   - Xvid, Xvid with its header outside the stream, and DivX 3: one picture per frame, at once,
     every one bit-exact;
   - which FOURCCs are taken, and which are left to Wine's drivers;
   - no user data is Indeo 5 (Wine's own ir50_32.dll); damaged headers, and WMV3 without its
     header, are refused and never leave a transform that swallows frames;
   - random bytes as Indeo 3/4/5: no crash, no hang. FFmpeg has no Indeo encoder: real Indeo
     pictures are not covered;
   - MADEIRA_WG_AVI=0 and MADEIRA_WG_SOFT_VIDEO=0 refuse all of it, and WMV as such still opens.

Part 4 needs a configured Wine tree: MADEIRA_WINE_BUILD, default wine/build-macos.
"""
from pathlib import Path
import os, re, shutil, subprocess, sys, tarfile, tempfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
from host_ffmpeg import host_ffmpeg

root = Path(__file__).resolve().parents[2]
unix = root / "build/ntdll-unix"
wine = Path(os.environ.get("MADEIRA_WINE_SRC") or root / "wine")
wine_build = Path(os.environ.get("MADEIRA_WINE_BUILD") or wine / "build-macos")
driver = root / "build/wine-i386/ir50_32"
cc = os.environ.get("CC", "cc")


def read(path):
    return (root / path).read_text(encoding="utf-8").replace("\r\n", "\n")


# ------------------------------------------------------------------ 1. source checks
build = read("build/wine-i386/build.sh")
assert '\n  "ir50_32.dll=' in build, "build.sh must go on skipping Wine's ir50_32.dll"
assert re.search(r'if \[ \$# -eq 0 \]; then\n    MINGW="\$TC" SHIP_DIR="\$DEST" "\$R/build/wine-i386/build-ir50.sh" \|\| true\nfi', build)
assert build.index('build-ir50.sh" ||') < build.index("- import closure"), "built before the import closure looks at the farm"
assert os.access(root / "build/wine-i386/build-ir50.sh", os.X_OK)
key = next(l for l in read(".github/workflows/build.yml").splitlines() if "key=i386-windows-" in l)
assert "'build/wine-i386/**'" in key, "the i386 cache key covers the driver"
bridge = read("app/Madeira/WineProcessBridge.m")
block = re.search(r"if \(has_i386_set\) \{\n(.*?)\n            \}", bridge, re.S).group(1)
assert 0 <= block.index("madeira_link_syswow64(") < block.index("madeira_add_vfw_codecs(prefix.fileSystemRepresentation)")
media = read("docs/MEDIA.md")
assert "check-vfw-codecs.py" in media and "build/wine-i386/ir50_32" in media
print("PASS: the 32-bit build, the app and the docs know the driver")

# ------------------------------------------------------------------ 2. system.ini
function = re.search(r"static void madeira_add_vfw_codecs\(const char \*prefix\)\n\{.*?\n\}\n", bridge, re.S).group(0)
names = re.findall(r'"(\w{4})"', function[:function.index("enum {")])
assert len(names) == len(set(names)) >= 12, names

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / "ini.c").write_text("""#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
""" + function + "int main(int c, char **v) { (void)c; madeira_add_vfw_codecs(v[1]); return 0; }\n")
    subprocess.run([cc, "-std=gnu99", "-Wall", "-Wextra", "-Werror", "-g", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=undefined", str(tmp / "ini.c"), "-o", str(tmp / "ini")], check=True)
    ini = tmp / "prefix/drive_c/windows/system.ini"
    ini.parent.mkdir(parents=True)

    def run(content):
        ini.write_bytes(content)
        subprocess.run([str(tmp / "ini"), str(tmp / "prefix")], check=True, capture_output=True)
        assert [p.name for p in ini.parent.iterdir()] == ["system.ini"], "a temporary file was left"
        return ini.read_bytes()

    def entry(name, eol):
        return b"vidc.%s=ir50_32.dll%s" % (name.encode(), eol)

    with tarfile.open(root / "app/Madeira/prefix-template.tar.gz") as t:
        shipped = t.extractfile(next(m for m in t if m.name.endswith("drive_c/windows/system.ini"))).read()
    assert b"vidc.IV50=ir50_32.dll\r\n" in shipped and b"; vidc.IV32=" in shipped
    head, tail = shipped.split(b"[drivers32]\r\n")
    want = head + b"[drivers32]\r\n" + b"".join(entry(n, b"\r\n") for n in names) + tail
    assert run(shipped) == want
    assert run(want) == want, "a second session adds nothing"

    rest = [n for n in names if n not in ("xvid", "iv32")]
    base = b"[mci]\nvidc.divx=not.here\n[Drivers32]\nVIDC.XVID = xvidvfw.dll\n;vidc.iv31=old\nvidc.iv32=ir32_32.dll\n[last]\nvidc.iv41=x\n"
    got = run(base)
    assert got == base.replace(b"[Drivers32]\n", b"[Drivers32]\n" + b"".join(entry(n, b"\n") for n in rest)), got
    for same in (b"", b"[mci]\r\na=b\r\n", b"[mci]\n[drivers32]", b"\xff\xfe[\0d\0"):
        assert run(same) == same, same
    assert run(b"[drivers32]\n") == b"[drivers32]\n" + b"".join(entry(n, b"\n") for n in names)
    ini.unlink()
    subprocess.run([str(tmp / "ini"), str(tmp / "prefix")], check=True)
    assert not ini.exists(), "no system.ini, none made"
print("PASS: system.ini gets the %d missing codec names once; the rest stays byte for byte" % len(names))

# ------------------------------------------------------------------ 3. the driver
compiler = shutil.which("i686-w64-mingw32-clang") or shutil.which("i686-w64-mingw32-gcc")
if compiler:
    with tempfile.TemporaryDirectory() as tmp:
        dll = Path(tmp) / "ir50_32.dll"
        subprocess.run([compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-s", "-o", str(dll),
                        str(driver / "ir50_32.c"), str(driver / "ir50_32.def"), "-Wl,--enable-stdcall-fixup"], check=True)
        data = dll.read_bytes()
        assert b"DriverProc\0" in data and b"DriverProc@20\0" not in data
    print("PASS: ir50_32.dll compiles without warnings and exports DriverProc")
else:
    print("SKIP: no i686 mingw compiler for ir50_32.dll")

# ------------------------------------------------------------------ 4. the decoders
for need in (wine_build / "include/config.h", wine_build / "include/mfobjects.h"):
    if not need.exists():
        sys.exit("SKIP-FAIL: %s is missing; point MADEIRA_WINE_BUILD at a configured Wine tree" % need)

# check-wg-parser-avi.py's list, verbatim: the same key, so one cached build serves both
ff = read("build/ffmpeg/build.sh")
args = ff[ff.index("CONFIG_ARGS=("):]
port = re.findall(r"--enable-(?:decoder|demuxer|parser)=\S+", args[:args.index("\n)\n")])
FLAGS = ["--disable-everything", "--disable-autodetect", "--disable-gpl", "--disable-nonfree", "--disable-version3"] + port + [
    # TEST ONLY: input synthesis
    "--enable-encoder=mpeg4,msmpeg4v3,cinepak,msvideo1,msrle,adpcm_ima_wav,adpcm_ms,mp2,pcm_s16le", "--enable-muxer=avi,mp4,wav",
    "--disable-programs", "--disable-doc", "--disable-network", "--disable-avdevice", "--disable-swscale",
    "--disable-avfilter", "--disable-postproc", "--enable-avformat", "--enable-avcodec", "--enable-swresample",
    "--disable-asm", "--disable-shared", "--enable-static", "--enable-pic", "--disable-debug",
]
tarball = os.environ.get("MADEIRA_FFMPEG_TARBALL") or str(root / "build/ffmpeg/src/ffmpeg-7.1.5.tar.xz")
prefix = host_ffmpeg(FLAGS, tarball, tag="avi-", override=os.environ.get("MADEIRA_HOST_FFMPEG_AVI"))
inc, lib = prefix / "include", prefix / "lib"

harness = r"""
#include "winegstreamer_unixlib_ios.c"

const struct mav_video_backend mav_apple_video_backend;
const struct mav_audio_backend mav_apple_audio_backend;

#define CHECK(c, ...) do { if (!(c)) { printf( "FAIL %s:%d: ", __func__, __LINE__ ); printf( __VA_ARGS__ ); printf( "\n" ); fflush( stdout ); return 1; } } while (0)
#define W 160
#define H 120
#define FRAMES 40
#define FCC(s) ((UINT32)(BYTE)(s)[0] | (UINT32)(BYTE)(s)[1] << 8 | (UINT32)(BYTE)(s)[2] << 16 | (UINT32)(BYTE)(s)[3] << 24)

static struct { MFVIDEOFORMAT f; BYTE extra[256]; } in_type, out_type;

static void video_type( MFVIDEOFORMAT *f, UINT32 subtype )
{
    static const GUID base = { 0, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    memset( f, 0, sizeof(*f) );
    f->dwSize = sizeof(*f); f->guidFormat = base; f->guidFormat.Data1 = subtype;
    f->videoInfo.dwWidth = W; f->videoInfo.dwHeight = H;
}

/* as the driver asks: IV50 with `size` bytes of user data */
static NTSTATUS open_raw( const void *data, UINT32 size, UINT32 subtype, wg_transform_t *h )
{
    struct wg_transform_create_params p = { 0 };
    NTSTATUS status;
    video_type( &in_type.f, subtype ); in_type.f.dwSize += size; if (size) memcpy( in_type.extra, data, size );
    video_type( &out_type.f, FCC("NV12") );
    p.input_type.major = p.output_type.major = madeira_MFMediaType_Video;
    p.input_type.format_size = in_type.f.dwSize; p.input_type.u.video = &in_type.f;
    p.output_type.format_size = out_type.f.dwSize; p.output_type.u.video = &out_type.f;
    p.attrs.input_queue_length = 15;
    status = __wine_unix_call_funcs[unix_wg_transform_create]( &p );
    *h = p.transform;
    return status;
}
static NTSTATUS open_vfw( UINT32 fourcc, const void *extra, UINT32 extra_size, wg_transform_t *h )
{
    BYTE data[256]; BITMAPINFOHEADER b = { sizeof(b) + extra_size, W, H, 1, 24, fourcc };
    memcpy( data, &b, sizeof(b) ); if (extra_size) memcpy( data + sizeof(b), extra, extra_size );
    return open_raw( data, sizeof(b) + extra_size, FCC("IV50"), h );
}
static void close_transform( wg_transform_t h ) { __wine_unix_call_funcs[unix_wg_transform_destroy]( &h ); }
static HRESULT push( wg_transform_t h, const void *data, UINT32 size )
{
    struct wg_transform_push_data_params p = { 0 }; struct wg_sample s = { 0 };
    s.size = s.max_size = size; s.data = (UINT64)(UINT_PTR)data; p.transform = h; p.sample = &s;
    return __wine_unix_call_funcs[unix_wg_transform_push_data]( &p ) ? E_FAIL : p.result;
}
static HRESULT pull( wg_transform_t h, BYTE *buf )
{
    struct wg_transform_read_data_params p = { 0 }; struct wg_sample s = { 0 };
    s.max_size = W * H * 3 / 2; s.data = (UINT64)(UINT_PTR)buf; p.transform = h; p.sample = &s;
    return __wine_unix_call_funcs[unix_wg_transform_read_data]( &p ) ? E_FAIL : p.result;
}

/* encode, decode with libavcodec alone, and compare with what the driver's transform gives */
static int decode( enum AVCodecID id, const char *fourcc, int global_header )
{
    AVCodecContext *e = avcodec_alloc_context3( avcodec_find_encoder( id ) ), *d = avcodec_alloc_context3( avcodec_find_decoder( id ) );
    AVFrame *f = av_frame_alloc(), *o = av_frame_alloc(); AVPacket *pkt = av_packet_alloc(); BYTE *buf = malloc( W * H * 3 / 2 );
    wg_transform_t h = 0; int i, x, y, n = 0;

    e->width = W; e->height = H; e->time_base = (AVRational){ 1, 25 }; e->pix_fmt = AV_PIX_FMT_YUV420P; e->gop_size = 12; e->bit_rate = 900000;
    if (global_header) e->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
    CHECK( avcodec_open2( e, e->codec, NULL ) >= 0, "encoder" );
    CHECK( !global_header || (e->extradata_size > 0 && e->extradata_size < 200), "a header of %d bytes", e->extradata_size );
    d->width = W; d->height = H; d->thread_count = 1; d->codec_tag = FCC(fourcc);
    if (global_header)
    {
        d->extradata = av_mallocz( e->extradata_size + AV_INPUT_BUFFER_PADDING_SIZE ); memcpy( d->extradata, e->extradata, e->extradata_size );
        d->extradata_size = e->extradata_size;
    }
    CHECK( avcodec_open2( d, d->codec, NULL ) >= 0, "decoder" );
    CHECK( !open_vfw( FCC(fourcc), e->extradata, global_header ? e->extradata_size : 0, &h ) && h, "%s refused", fourcc );
    f->format = e->pix_fmt; f->width = W; f->height = H; av_frame_get_buffer( f, 0 );
    for (i = 0; i < FRAMES; i++)
    {
        av_frame_make_writable( f );
        for (y = 0; y < H; y++) for (x = 0; x < W; x++) f->data[0][y * f->linesize[0] + x] = 32 + (x + 2 * y + 5 * i) % 180;
        for (y = 0; y < H / 2; y++) for (x = 0; x < W / 2; x++) { f->data[1][y * f->linesize[1] + x] = 60 + (3 * x + i) % 130; f->data[2][y * f->linesize[2] + x] = 60 + (2 * y + i) % 130; }
        f->pts = i;
        CHECK( avcodec_send_frame( e, f ) >= 0 && avcodec_receive_packet( e, pkt ) >= 0, "encode %d", i );
        CHECK( avcodec_send_packet( d, pkt ) >= 0 && avcodec_receive_frame( d, o ) >= 0, "decode %d", i );
        CHECK( push( h, pkt->data, pkt->size ) == S_OK, "%s: frame %d not taken", fourcc, i );
        CHECK( pull( h, buf ) == S_OK, "%s: no picture for frame %d", fourcc, i );
        for (y = 0; y < H; y++) CHECK( !memcmp( buf + y * W, o->data[0] + y * o->linesize[0], W ), "%s: picture %d, row %d", fourcc, i, y );
        for (y = 0; y < H / 2; y++) for (x = 0; x < W / 2; x++)
            CHECK( buf[W * H + y * W + 2 * x] == o->data[1][y * o->linesize[1] + x] && buf[W * H + y * W + 2 * x + 1] == o->data[2][y * o->linesize[2] + x], "%s: picture %d, chroma", fourcc, i );
        CHECK( pull( h, buf ) == MF_E_TRANSFORM_NEED_MORE_INPUT, "%s: a second picture for frame %d", fourcc, i );
        av_packet_unref( pkt ); av_frame_unref( o ); n++;
    }
    close_transform( h ); free( buf ); avcodec_free_context( &e ); avcodec_free_context( &d ); av_frame_free( &f ); av_frame_free( &o ); av_packet_free( &pkt );
    printf( "PASS: %s%s: %d frames, each gives its picture at once, bit-exact\n", fourcc, global_header ? " with its header in the AVI's format" : "", n );
    return 0;
}

static int which(void)
{
    static const char *const taken[] = { "IV31", "IV32", "iv32", "IV41", "IV50", "iv50", "DIVX", "divx", "XVID", "xvid", "DX50", "MP4V",
                                         "DIV3", "DIV4", "MP43", "MP42", "MPG4", "WMV1", "WMV2" };
    static const char *const left[] = { "cvid", "CVID", "MSVC", "CRAM", "mrle", "H264", "MJPG", "YUY2", "ABCD", "WMV3" };
    BITMAPINFOHEADER b = { sizeof(b), W, H, 1, 24, FCC("XVID") }; wg_transform_t h; unsigned int i;

    for (i = 0; i < ARRAY_SIZE(taken); i++) { CHECK( !open_vfw( FCC(taken[i]), NULL, 0, &h ) && h, "%s refused", taken[i] ); close_transform( h ); }
    /* WMV3 needs its header: with the WMV types the transform then opens closed, for a probe of Wine's; not here */
    for (i = 0; i < ARRAY_SIZE(left); i++) CHECK( open_vfw( FCC(left[i]), NULL, 0, &h ) == STATUS_NOT_SUPPORTED && !h, "%s taken", left[i] );
    CHECK( open_vfw( 0, NULL, 0, &h ) == STATUS_NOT_SUPPORTED, "RGB taken" );
    CHECK( !open_raw( NULL, 0, FCC("IV50"), &h ) && h, "Wine's Indeo 5 driver refused" ); close_transform( h );
    CHECK( open_raw( &b, sizeof(b) - 1, FCC("IV50"), &h ) == STATUS_NOT_SUPPORTED, "a short header taken" );
    b.biSize = 12; CHECK( open_raw( &b, sizeof(b), FCC("IV50"), &h ) == STATUS_NOT_SUPPORTED, "an old header taken" );
    printf( "PASS: %u FOURCCs taken; Cinepak, MS RLE, MS Video 1 and others left to Wine; damaged headers refused\n", (unsigned)ARRAY_SIZE(taken) );
    return 0;
}

static int garbage(void)
{
    static const char *const codecs[] = { "IV32", "IV41", "IV50", "XVID", "MP43" };
    BYTE data[3000], *buf = malloc( W * H * 3 / 2 ); unsigned int c, seed = 1; int i, k; wg_transform_t h;

    for (c = 0; c < ARRAY_SIZE(codecs); c++)
    {
        CHECK( !open_vfw( FCC(codecs[c]), NULL, 0, &h ), "%s", codecs[c] );
        for (i = 0; i < 300; i++)
        {
            for (k = 0; k < (int)sizeof(data); k++) data[k] = (seed = seed * 1103515245 + 12345) >> 16;
            CHECK( push( h, data, 1 + seed % sizeof(data) ) == S_OK, "%s: not taken", codecs[c] );
            while (pull( h, buf ) == S_OK) ;
        }
        close_transform( h );
    }
    free( buf );
    printf( "PASS: random bytes as Indeo 3/4/5 and MPEG-4: no crash, and every frame is taken\n" );
    return 0;
}

static int switched_off(void)
{
    wg_transform_t h;
    CHECK( open_vfw( FCC("XVID"), NULL, 0, &h ) == STATUS_NOT_SUPPORTED && !h, "XVID taken" );
    CHECK( open_vfw( FCC("IV32"), NULL, 0, &h ) == STATUS_NOT_SUPPORTED && !h, "IV32 taken" );
    CHECK( open_raw( NULL, 0, FCC("IV50"), &h ) == STATUS_NOT_SUPPORTED && !h, "IV50 taken" );
    CHECK( !open_raw( NULL, 0, FCC("WMV1"), &h ) && h, "WMV1 refused" ); close_transform( h );
    printf( "PASS: refused; WMV as such still opens\n" );
    return 0;
}

int main( int argc, char **argv )
{
    if (argc > 1 && !strcmp( argv[1], "off" )) return switched_off();
    return decode( AV_CODEC_ID_MPEG4, "XVID", 0 ) || decode( AV_CODEC_ID_MPEG4, "XVID", 1 ) || decode( AV_CODEC_ID_MSMPEG4V3, "DIV3", 0 )
           || which() || garbage();
}
"""

with tempfile.TemporaryDirectory() as tmp:
    source, exe = Path(tmp) / "vfw_host.c", Path(tmp) / "vfw_host"
    source.write_text(harness)
    r = subprocess.run(
        [cc, "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-strict-aliasing",
         "-Wno-int-conversion", "-Wno-implicit-function-declaration", "-include", str(wine_build / "include/config.h"),
         "-I" + str(unix), "-I" + str(wine / "dlls/winegstreamer"), "-I" + str(wine_build / "include"),
         "-I" + str(wine / "include"), "-I" + str(inc), "-D__WINESRC__", "-D_NTSYSTEM_", "-D_ACRTIMP=", "-DWINBASEAPI=",
         "-DWINE_UNIX_LIB", str(source), "-o", str(exe)]
        + [str(lib / a) for a in ("libavformat.a", "libavcodec.a", "libswresample.a", "libavutil.a")] + ["-lm", "-lpthread"],
        capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-6000:])
        sys.exit("FAIL: the harness did not compile")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MADEIRA_WG_")}
    for label, extra, argument in (("default", {}, []), ("MADEIRA_WG_AVI=0", {"MADEIRA_WG_AVI": "0"}, ["off"]),
                                   ("MADEIRA_WG_SOFT_VIDEO=0", {"MADEIRA_WG_SOFT_VIDEO": "0"}, ["off"])):
        print("--- %s ---" % label, flush=True)
        r = subprocess.run([str(exe)] + argument, env=dict(env, ASAN_OPTIONS="detect_leaks=1", **extra), capture_output=True, text=True, timeout=600)
        sys.stdout.write(r.stdout)
        if r.returncode:
            print("\n".join(r.stderr.splitlines()[-40:]))
            sys.exit("FAIL: %s" % label)
        needle = "an AVI's video for a VFW driver refused" if argument else "[wmv] decoder created fmt=mpeg4 160x120"
        assert needle in r.stderr, (label, r.stderr[-1500:])
print("PASS: the Video for Windows route")
