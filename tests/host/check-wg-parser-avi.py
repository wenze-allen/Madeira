#!/usr/bin/env python3
"""AVI files through the wg_parser core (wg-avi in build/ntdll-unix/wg_parser_av_ios.c); no Wine runs.

The movies of older games, visual novels above all, are AVI files: Indeo, Cinepak, DivX / Xvid. The
core knew MP3, WAV, MP4, ASF and MPEG only, so quartz found no filter for them.

1. Source checks: build/ffmpeg/build.sh enables the avi demuxer, the decoders and the mpeg4video
   parser (and still no H.264/HEVC/AAC decoder); map()'s callers clear struct mav_vplanes.
2. Builds a host FFmpeg 7.1.5 from the tracked tarball with the port's components, plus TEST-ONLY
   encoders and muxers to synthesise inputs. Cached.
3. Compiles the production core under ASan/UBSan with the PE read thread, and checks against an
   independent libavcodec decode of the same file:
   - MPEG-4 with B-frames, MS-MPEG4 v3 (DivX 3), Cinepak, MS Video 1 (16-bit, and 8-bit with a
     palette) and MS RLE (palette): every picture bit-exact, in order, at 40 ms steps, read
     straight after connect, after a seek to 0, and with the seek to 0 every graph starts with
     before the first read (the palette, which libavformat hands out once, survives it);
   - every codec reports NV12 (a native RGB format would reach a game top-down); the RGB codecs are
     read as bottom-up RGB32, as quartz offers it; every output format from an RGB picture;
   - IMA and Microsoft ADPCM, MP2 and PCM sound: every sample equal, also after a seek;
   - seeks to a picture that is no keyframe, with the index, without it, and in a file cut short;
   - video first and all sound after it (not interleaved), and dropped (empty) pictures;
   - refused as before: a compressed-output parser (quartz's AVI splitter), MADEIRA_WG_AVI=0,
     MADEIRA_WG_SOFT_VIDEO=0, MPEG-4 in an MP4, ADPCM in a WAV;
   - 4:1:0 (Indeo's layout) to NV12, on a made-up picture;
   - damaged copies of every file, and Indeo 3/4/5 streams of random bytes: no crash, no hang.
   FFmpeg has no Indeo encoder, so real Indeo pictures are not covered. Set MADEIRA_INDEO_AVI to one
   or more real files (separated by ':') to compare those with libavcodec as well.
Needs python3, a C compiler and the FFmpeg tarball (build/ffmpeg/src).
"""
from pathlib import Path
import os, re, subprocess, sys, tempfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
from host_ffmpeg import host_ffmpeg

root = Path(__file__).resolve().parents[2]
unix = root / "build/ntdll-unix"
core = unix / "wg_parser_av_ios.c"

# ------------------------------------------------------------------ 1. source checks
ff = (root / "build/ffmpeg/build.sh").read_text().replace("\r\n", "\n")
args = ff[ff.index("CONFIG_ARGS=("):]
args = args[:args.index("\n)\n")]
port = re.findall(r"--enable-(?:decoder|demuxer|parser)=\S+", args)
have = {k: set(",".join(a.split("=")[1] for a in port if a.startswith("--enable-" + k)).split(","))
        for k in ("decoder", "demuxer", "parser")}
assert {"mpeg4", "indeo3", "indeo4", "indeo5", "cinepak", "msrle", "msvideo1", "adpcm_ima_wav", "adpcm_ms"} <= have["decoder"], have
assert "avi" in have["demuxer"] and "mpeg4video" in have["parser"], have
for bad in ("h264", "hevc", "aac"):
    assert bad not in have["decoder"] | have["parser"], ("platform-decoded codec enabled", bad)
for f in sorted(unix.glob("*.c")):
    for line in f.read_text().splitlines():
        assert not re.match(r"\s+struct mav_vplanes \w+;", line), (f.name, "map() is handed an uncleared structure", line)
print("PASS: FFmpeg has the avi demuxer and its decoders (still no H.264/HEVC/AAC); every map() starts from a cleared structure")

# ------------------------------------------------------------------ 2. host FFmpeg
tarball = os.environ.get("MADEIRA_FFMPEG_TARBALL") or str(root / "build/ffmpeg/src/ffmpeg-7.1.5.tar.xz")
FLAGS = ["--disable-everything", "--disable-autodetect", "--disable-gpl", "--disable-nonfree", "--disable-version3"] + port + [
    # TEST ONLY: input synthesis
    "--enable-encoder=mpeg4,msmpeg4v3,cinepak,msvideo1,msrle,adpcm_ima_wav,adpcm_ms,mp2,pcm_s16le", "--enable-muxer=avi,mp4,wav",
    "--disable-programs", "--disable-doc", "--disable-network", "--disable-avdevice", "--disable-swscale",
    "--disable-avfilter", "--disable-postproc", "--enable-avformat", "--enable-avcodec", "--enable-swresample",
    "--disable-asm", "--disable-shared", "--enable-static", "--enable-pic", "--disable-debug",
]
prefix = host_ffmpeg(FLAGS, tarball, tag="avi-", override=os.environ.get("MADEIRA_HOST_FFMPEG_AVI"))
inc, lib = prefix / "include", prefix / "lib"

# ------------------------------------------------------------------ 3. the core under ASan
harness = r"""
#include "wg_parser_av_ios.c"
#include <libavutil/pixdesc.h>

#define CHECK(c, ...) do { if (!(c)) { printf( "FAIL %s:%d: ", __func__, __LINE__ ); printf( __VA_ARGS__ ); printf( "\n" ); fflush( stdout ); return 1; } } while (0)

#define W 160
#define H 120
#define FPS 25
#define GOP 12
#define FRAMES 75               /* 3 s */
#define RATE 22050
#define COLORS 236              /* what a Windows game has in an 8-bit mode: the decoder has to be told them */

/* ---- the PE side: quartz_parser.c read_thread() ---- */
struct source { const uint8_t *data; size_t size; int running; struct mav_parser *p; pthread_t thread; };
static void *read_thread( void *arg )
{
    struct source *s = arg;
    while (__atomic_load_n( &s->running, __ATOMIC_ACQUIRE ))
    {
        uint64_t offset; uint32_t size;
        if (mav_get_next_read_offset( s->p, &offset, &size )) { usleep( 100 ); continue; }
        if (offset >= s->size) size = 0;
        else if (offset + size >= s->size) size = s->size - offset;
        mav_push_data( s->p, size ? s->data + offset : s->data, size );
    }
    return NULL;
}
static void src_start( struct source *s, struct mav_parser *p, const uint8_t *data, size_t size )
{
    memset( s, 0, sizeof(*s) ); s->data = data; s->size = size; s->p = p; s->running = 1;
    pthread_create( &s->thread, NULL, read_thread, s );
}
static void src_stop( struct source *s )
{
    mav_disconnect( s->p ); __atomic_store_n( &s->running, 0, __ATOMIC_RELEASE );
    pthread_join( s->thread, NULL ); mav_destroy( s->p );
}

/* ---- files in memory ---- */
struct membuf { uint8_t *data; size_t size, cap, pos; };
static int mem_write( void *o, const uint8_t *buf, int n )
{
    struct membuf *m = o;
    if (m->pos + n > m->cap) { m->cap = (m->pos + n) * 2; m->data = realloc( m->data, m->cap ); }
    memcpy( m->data + m->pos, buf, n ); m->pos += n; if (m->pos > m->size) m->size = m->pos;
    return n;
}
static int mem_read( void *o, uint8_t *buf, int n )
{
    struct membuf *m = o;
    if (m->pos >= m->size) return AVERROR_EOF;
    if ((size_t)n > m->size - m->pos) n = (int)(m->size - m->pos);
    memcpy( buf, m->data + m->pos, n ); m->pos += n;
    return n;
}
static int64_t mem_seek( void *o, int64_t off, int whence )
{
    struct membuf *m = o;
    if (whence & AVSEEK_SIZE) return m->size;
    whence &= ~AVSEEK_FORCE;
    if (whence == SEEK_CUR) off += m->pos; else if (whence == SEEK_END) off += m->size;
    if (off < 0) return -1;
    m->pos = off;
    return off;
}

enum { INTERLEAVED, VIDEO_FIRST, GAPS };
struct recipe { const char *name; enum AVCodecID v, a; int layout, bframes; const char *mux; uint32_t tag; };

static AVPacket **held; static int held_count;
static void put( AVFormatContext *oc, AVCodecContext *e, AVStream *st, AVFrame *f, int hold )
{
    AVPacket *pkt = av_packet_alloc();
    avcodec_send_frame( e, f );
    while (avcodec_receive_packet( e, pkt ) >= 0)
    {
        av_packet_rescale_ts( pkt, e->time_base, st->time_base );
        pkt->stream_index = st->index;
        if (!hold) { av_interleaved_write_frame( oc, pkt ); continue; }
        held = realloc( held, (held_count + 1) * sizeof(*held) );
        held[held_count++] = av_packet_clone( pkt );
        av_packet_unref( pkt );
    }
    av_packet_free( &pkt );
}

static uint32_t pal_color( int i ) { return 0xff000000u | (uint32_t)(i * 7 & 255) << 16 | (uint32_t)(255 - i) << 8 | (uint32_t)(i * 31 & 255); }

static void draw( AVFrame *f, int i )
{
    int x, y;
    for (y = 0; y < H; y++) for (x = 0; x < W; x++)
    {
        int r = 40 + ((x + 3 * i) / 16 % 2) * 150, g = 30 + y + i, b = 250 - x;
        uint8_t *p = f->data[0] + y * f->linesize[0];
        if (f->format == AV_PIX_FMT_RGB24) { p[3 * x] = r; p[3 * x + 1] = g; p[3 * x + 2] = b; }
        else if (f->format == AV_PIX_FMT_RGB555LE) { unsigned v = (r >> 3) << 10 | (g & 255) >> 3 << 5 | b >> 3; p[2 * x] = v; p[2 * x + 1] = v >> 8; }
        else if (f->format == AV_PIX_FMT_PAL8) p[x] = ((x + 2 * i) / 8 + y / 8 * 5) & 255;
        else p[x] = 32 + ((x + 3 * i) / 16 % 2) * 120 + y / 4;
    }
    if (f->format == AV_PIX_FMT_PAL8) for (x = 0; x < 256; x++) ((uint32_t *)f->data[1])[x] = pal_color( x );
    if (f->format == AV_PIX_FMT_YUV420P) for (y = 0; y < H / 2; y++) for (x = 0; x < W / 2; x++)
    {
        f->data[1][y * f->linesize[1] + x] = 90 + x / 2 + i;
        f->data[2][y * f->linesize[2] + x] = 170 - y / 2;
    }
}

static int16_t tone( int64_t n, int c ) { return (int16_t)lround( 9000 * sin( 2 * M_PI * (c ? 330 : 440) * n / RATE ) ); }

/* raw != 0: packets written as they are (codecs without an encoder) */
static uint8_t *make( const struct recipe *r, int raw, size_t *size )
{
    struct membuf m = {0}; AVFormatContext *oc; AVCodecContext *ve = NULL, *ae = NULL; AVStream *vs = NULL, *as = NULL;
    AVFrame *vf = av_frame_alloc(), *af = av_frame_alloc(); int64_t apts = 0; int i, k;

    avformat_alloc_output_context2( &oc, NULL, r->mux, NULL );
    oc->pb = avio_alloc_context( av_malloc( 4096 ), 4096, 1, &m, NULL, mem_write, mem_seek );
    if (r->v)
    {
        vs = avformat_new_stream( oc, NULL );
        vs->time_base = (AVRational){ 1, FPS }; vs->avg_frame_rate = (AVRational){ FPS, 1 };
    }
    if (r->v && !raw)
    {
        const AVCodec *codec = avcodec_find_encoder( r->v );
        if (!codec) return NULL;
        ve = avcodec_alloc_context3( codec );
        ve->width = W; ve->height = H; ve->time_base = (AVRational){ 1, FPS }; ve->framerate = (AVRational){ FPS, 1 };
        ve->pix_fmt = r->v == AV_CODEC_ID_CINEPAK ? AV_PIX_FMT_RGB24 : r->v == AV_CODEC_ID_MSVIDEO1 ? AV_PIX_FMT_RGB555LE
                      : r->v == AV_CODEC_ID_MSRLE ? AV_PIX_FMT_PAL8 : AV_PIX_FMT_YUV420P;
        ve->gop_size = GOP; ve->bit_rate = 900000; ve->max_b_frames = r->bframes; ve->thread_count = 1;
        if (oc->oformat->flags & AVFMT_GLOBALHEADER) ve->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
        if (avcodec_open2( ve, codec, NULL ) < 0) return NULL;
        avcodec_parameters_from_context( vs->codecpar, ve );
        if (r->tag) vs->codecpar->codec_tag = r->tag;
        vf->format = ve->pix_fmt; vf->width = W; vf->height = H; av_frame_get_buffer( vf, 0 );
    }
    else if (r->v)
    {
        AVCodecParameters *c = vs->codecpar;
        c->codec_type = AVMEDIA_TYPE_VIDEO; c->codec_id = r->v; c->codec_tag = r->tag; c->width = W; c->height = H;
        c->bits_per_coded_sample = r->v == AV_CODEC_ID_MSVIDEO1 ? 8 : 24;
        if (r->v == AV_CODEC_ID_MSVIDEO1)
        {
            c->extradata = av_mallocz( COLORS * 4 + AV_INPUT_BUFFER_PADDING_SIZE ); c->extradata_size = COLORS * 4;
            for (i = 0; i < COLORS; i++) { uint32_t v = pal_color( i ) & 0xffffff; memcpy( c->extradata + 4 * i, &v, 4 ); }
        }
    }
    if (r->a)
    {
        const AVCodec *codec = avcodec_find_encoder( r->a );
        if (!codec) return NULL;
        as = avformat_new_stream( oc, NULL ); ae = avcodec_alloc_context3( codec );
        ae->sample_rate = RATE; ae->bit_rate = 128000; ae->time_base = (AVRational){ 1, RATE };
        ae->sample_fmt = r->a == AV_CODEC_ID_ADPCM_IMA_WAV ? AV_SAMPLE_FMT_S16P : AV_SAMPLE_FMT_S16;
        av_channel_layout_default( &ae->ch_layout, 2 );
        if (avcodec_open2( ae, codec, NULL ) < 0) return NULL;
        avcodec_parameters_from_context( as->codecpar, ae ); as->time_base = ae->time_base;
        af->format = ae->sample_fmt; af->nb_samples = ae->frame_size ? ae->frame_size : 1024; af->sample_rate = RATE;
        av_channel_layout_copy( &af->ch_layout, &ae->ch_layout ); av_frame_get_buffer( af, 0 );
    }
    if (avformat_write_header( oc, NULL ) < 0) return NULL;
    for (i = 0; i < FRAMES; i++)
    {
        if (ve && !(r->layout == GAPS && i >= 30 && i < 35))
        {
            av_frame_make_writable( vf ); draw( vf, i ); vf->pts = i; vf->pict_type = AV_PICTURE_TYPE_NONE;
            put( oc, ve, vs, vf, 0 );
        }
        else if (r->v && !ve)
        {
            AVPacket *pkt = av_packet_alloc();
            if (r->v == AV_CODEC_ID_MSVIDEO1)   /* one colour for each 4x4 block */
            {
                av_new_packet( pkt, W / 4 * (H / 4) * 2 + 2 ); memset( pkt->data, 0, pkt->size );
                for (k = 0; k < W / 4 * (H / 4); k++) { pkt->data[2 * k] = (k * 3 + i) % COLORS; pkt->data[2 * k + 1] = 0x80; }
            }
            else
            {
                av_new_packet( pkt, 900 );
                for (k = 0; k < 900; k++) pkt->data[k] = (uint8_t)(k * 131 + i * 17 + k * k);
            }
            pkt->pts = pkt->dts = i; pkt->duration = 1; pkt->stream_index = vs->index; pkt->flags = i % GOP ? 0 : AV_PKT_FLAG_KEY;
            av_packet_rescale_ts( pkt, (AVRational){ 1, FPS }, vs->time_base );
            av_interleaved_write_frame( oc, pkt ); av_packet_free( &pkt );
        }
        while (ae && apts * FPS < (int64_t)(i + 1) * RATE)
        {
            int c, n;
            av_frame_make_writable( af );
            for (c = 0; c < 2; c++) for (n = 0; n < af->nb_samples; n++)
                if (af->format == AV_SAMPLE_FMT_S16P) ((int16_t *)af->data[c])[n] = tone( apts + n, c );
                else ((int16_t *)af->data[0])[2 * n + c] = tone( apts + n, c );
            af->pts = apts; apts += af->nb_samples;
            put( oc, ae, as, af, r->layout == VIDEO_FIRST );
        }
    }
    if (ve) put( oc, ve, vs, NULL, 0 );
    if (ae) put( oc, ae, as, NULL, r->layout == VIDEO_FIRST );
    if (held_count)
    {
        av_interleaved_write_frame( oc, NULL );
        for (i = 0; i < held_count; i++) { av_write_frame( oc, held[i] ); av_packet_free( &held[i] ); }
        free( held ); held = NULL; held_count = 0;
    }
    av_write_trailer( oc );
    av_freep( &oc->pb->buffer ); avio_context_free( &oc->pb ); avformat_free_context( oc );
    avcodec_free_context( &ve ); avcodec_free_context( &ae ); av_frame_free( &vf ); av_frame_free( &af );
    *size = m.size;
    return m.data;
}

/* ---- the reference: the same file by libavformat + libavcodec directly, packets as they come ---- */
struct reference
{
    int w, h, rgb, count, cap; uint8_t *pics; size_t one;   /* B G R x rows, or Y U V planes at 4:2:0 */
    int16_t *pcm; int64_t samples, pcm_cap; int channels, rate;
};
static void ref_free( struct reference *r ) { free( r->pics ); free( r->pcm ); memset( r, 0, sizeof(*r) ); }

static int ref_picture( struct reference *r, const AVFrame *f )
{
    int x, y, cw = (f->width + 1) / 2, ch = (f->height + 1) / 2; uint8_t *o;
    const AVPixFmtDescriptor *d = av_pix_fmt_desc_get( f->format );
    r->rgb = !!(d->flags & (AV_PIX_FMT_FLAG_RGB | AV_PIX_FMT_FLAG_PAL)); r->w = f->width; r->h = f->height;
    r->one = r->rgb ? (size_t)r->w * r->h * 4 : (size_t)r->w * r->h + 2 * (size_t)cw * ch;
    if (r->count == r->cap) { r->cap = r->cap ? 2 * r->cap : 128; r->pics = realloc( r->pics, r->cap * r->one ); }
    o = r->pics + r->count++ * r->one;
    for (y = 0; y < r->h; y++)
    {
        const uint8_t *p = f->data[0] + y * f->linesize[0];
        if (!r->rgb) { memcpy( o + (size_t)y * r->w, p, r->w ); continue; }
        for (x = 0; x < r->w; x++)
        {
            uint8_t *q = o + ((size_t)y * r->w + x) * 4; int rr, g, b;
            if (f->format == AV_PIX_FMT_PAL8) { uint32_t c = ((const uint32_t *)f->data[1])[p[x]]; b = c & 255; g = c >> 8 & 255; rr = c >> 16 & 255; }
            else if (f->format == AV_PIX_FMT_RGB24) { rr = p[3 * x]; g = p[3 * x + 1]; b = p[3 * x + 2]; }
            else if (f->format == AV_PIX_FMT_BGR24) { b = p[3 * x]; g = p[3 * x + 1]; rr = p[3 * x + 2]; }
            else
            {
                unsigned v = p[2 * x] | p[2 * x + 1] << 8;
                CHECK( f->format == AV_PIX_FMT_RGB555LE, "reference layout %s", d->name );
                b = (v & 31) * 33 >> 2; g = (v >> 5 & 31) * 33 >> 2; rr = (v >> 10 & 31) * 33 >> 2;
            }
            q[0] = b; q[1] = g; q[2] = rr; q[3] = 255;
        }
    }
    if (!r->rgb)
        for (y = 0; y < ch; y++) for (x = 0; x < cw; x++)
        {
            int cx = (x * 2) >> d->log2_chroma_w, cy = (y * 2) >> d->log2_chroma_h, k;
            for (k = 0; k < 2; k++) o[(size_t)r->w * r->h + (size_t)k * cw * ch + (size_t)y * cw + x] = f->data[1 + k][cy * f->linesize[1 + k] + cx];
        }
    return 0;
}

static int reference( const uint8_t *data, size_t size, struct reference *r )
{
    struct membuf m = { (uint8_t *)data, size, size, 0 }; AVFormatContext *fc = avformat_alloc_context();
    AVCodecContext *d[8] = {0}; AVPacket *pkt = av_packet_alloc(); AVFrame *f = av_frame_alloc(); unsigned int i;

    ref_free( r );
    fc->pb = avio_alloc_context( av_malloc( 4096 ), 4096, 0, &m, mem_read, NULL, mem_seek );
    CHECK( avformat_open_input( &fc, NULL, NULL, NULL ) == 0, "reference open" );
    for (i = 0; i < fc->nb_streams && i < 8; i++)
    {
        const AVCodec *codec = avcodec_find_decoder( fc->streams[i]->codecpar->codec_id );
        if (!codec) continue;
        d[i] = avcodec_alloc_context3( codec ); avcodec_parameters_to_context( d[i], fc->streams[i]->codecpar ); d[i]->thread_count = 1;
        CHECK( avcodec_open2( d[i], codec, NULL ) == 0, "reference decoder" );
    }
    for (;;)
    {
        int eof = av_read_frame( fc, pkt ) < 0;
        for (i = 0; i < fc->nb_streams && i < 8; i++)
        {
            if (!d[i] || (!eof && ((int)i != pkt->stream_index || !pkt->size))) continue;
            if (avcodec_send_packet( d[i], eof ? NULL : pkt ) < 0) continue;
            while (avcodec_receive_frame( d[i], f ) >= 0)
            {
                if (d[i]->codec_type == AVMEDIA_TYPE_VIDEO) { if (ref_picture( r, f )) return 1; }
                else
                {
                    int n, c; r->channels = f->ch_layout.nb_channels; r->rate = f->sample_rate;
                    if ((r->samples + f->nb_samples) * r->channels > r->pcm_cap)
                        r->pcm = realloc( r->pcm, (r->pcm_cap = 2 * (r->samples + f->nb_samples) * r->channels) * 2 );
                    for (n = 0; n < f->nb_samples; n++) for (c = 0; c < r->channels; c++)
                        r->pcm[(r->samples + n) * r->channels + c] = av_sample_fmt_is_planar( f->format )
                            ? ((int16_t *)f->data[c])[n] : ((int16_t *)f->data[0])[n * r->channels + c];
                    r->samples += f->nb_samples;
                }
                av_frame_unref( f );
            }
        }
        av_packet_unref( pkt );
        if (eof) break;
    }
    for (i = 0; i < 8; i++) avcodec_free_context( &d[i] );
    av_frame_free( &f ); av_packet_free( &pkt );
    av_freep( &fc->pb->buffer ); avio_context_free( &fc->pb ); avformat_close_input( &fc );
    return 0;
}

/* picture `n`, exactly: NV12, or bottom-up RGB32 for the codecs that decode to RGB (as_rgb) */
static int same( const struct reference *r, const uint8_t *buf, uint32_t size, int n, const char *what )
{
    const uint8_t *o = r->pics + n * r->one; struct mav_layout l; int x, y, cw = (r->w + 1) / 2, ch = (r->h + 1) / 2;
    CHECK( n < r->count, "%s: picture %d of %d", what, n, r->count );
    CHECK( size == mav_video_layout( r->rgb ? MAV_PIX_BGRx : MAV_PIX_NV12, r->w, r->h, &l ), "%s: size %u", what, size );
    if (r->rgb)
    {
        for (y = 0; y < r->h; y++) CHECK( !memcmp( buf + (size_t)(r->h - 1 - y) * l.stride[0], o + (size_t)y * r->w * 4, r->w * 4 ), "%s: picture %d, row %d", what, n, y );
        return 0;
    }
    for (y = 0; y < r->h; y++) CHECK( !memcmp( buf + (size_t)y * l.stride[0], o + (size_t)y * r->w, r->w ), "%s: picture %d, Y row %d", what, n, y );
    for (y = 0; y < ch; y++) for (x = 0; x < cw; x++)
        CHECK( buf[l.offset[1] + (size_t)y * l.stride[1] + 2 * x] == o[(size_t)r->w * r->h + (size_t)y * cw + x]
               && buf[l.offset[1] + (size_t)y * l.stride[1] + 2 * x + 1] == o[(size_t)r->w * r->h + (size_t)cw * ch + (size_t)y * cw + x],
               "%s: picture %d, chroma (%d,%d)", what, n, x, y );
    return 0;
}

static int find_stream( struct mav_parser *p, enum mav_stream_type type )
{
    struct mav_stream_info i; unsigned int n;
    for (n = 0; n < mav_stream_count( p ); n++) if (!mav_stream_info( p, n, &i ) && i.type == type) return n;
    return -1;
}

/* what quartz asks for when a program wants RGB32 */
static int as_rgb( struct mav_parser *p, int v, const struct reference *r )
{
    struct mav_stream_info vi; struct mav_video_output o;
    if (!r->rgb) return 1;
    if (mav_stream_info( p, v, &vi )) return 0;
    o = vi.vnative; o.fmt = MAV_PIX_BGRx; o.height = -r->h;
    return mav_enable_video( p, v, &o ) == MAV_OK;
}

/* every picture and every sample: as connected, after a seek to 0, and (early) with the seek to 0
 * before anything is read, as a DirectShow graph does it */
static int whole_file_pass( const uint8_t *data, size_t size, const char *what, const char *codec, int steps, int expect, int early )
{
    struct reference r = {0}; struct mav_parser *p = mav_create( 0 ); struct source s; struct mav_stream_info vi, ai; struct mav_buffer b;
    uint8_t *buf; int v, a, pass, n, k; int64_t first = 0, got, last;

    if (reference( data, size, &r )) return 1;
    CHECK( expect < 0 || r.count == expect, "%s: reference has %d pictures", what, r.count );
    src_start( &s, p, data, size );
    CHECK( mav_connect( p, size ) == MAV_OK, "%s: connect", what );
    v = find_stream( p, MAV_STREAM_VIDEO ); a = find_stream( p, MAV_STREAM_AUDIO );
    CHECK( v >= 0 && !mav_stream_info( p, v, &vi ), "%s: a video stream", what );
    CHECK( vi.kind == MAV_CODEC_SOFT_VIDEO && !strcmp( vi.container, "avi" ) && (!codec || !strcmp( vi.codec, codec )), "%s: %s %s", what, vi.codec, vi.container );
    CHECK( vi.vnative.width == r.w && vi.vnative.height == r.h && vi.vnative.fmt == MAV_PIX_NV12, "%s: %s %dx%d", what,
           mav_pix_name( vi.vnative.fmt ), vi.vnative.width, vi.vnative.height );
    CHECK( as_rgb( p, v, &r ), "%s: RGB32", what );
    CHECK( (a >= 0) == (r.samples > 0), "%s: sound exposed", what );
    buf = malloc( (size_t)r.w * r.h * 4 + (1 << 20) );
    for (pass = early; pass < 2; pass++)
    {
        if (pass) CHECK( mav_seek( p, v, 1, 0, 0, 0 ) == MAV_OK, "%s: seek to 0", what );
        for (n = 0, last = -1; mav_get_buffer( p, v, &b ) == MAV_OK; n++)
        {
            CHECK( mav_copy_buffer( p, v, buf, 0, b.size ) == MAV_OK && b.stream == (uint32_t)v, "copy" );
            if (!n) first = b.pts;
            CHECK( first <= 2 * 10000000 / FPS && (int64_t)b.pts > last, "%s: picture %d at %llu", what, n, (unsigned long long)b.pts );
            if (steps) CHECK( llabs( (int64_t)b.pts - first - n * (int64_t)10000000 / FPS ) <= 10, "%s: picture %d at %llu", what, n, (unsigned long long)b.pts );
            last = b.pts;
            if (same( &r, buf, b.size, n, what )) return 1;
            mav_release_buffer( p, v );
        }
        CHECK( n == r.count, "%s: pass %d: %d pictures of %d", what, pass, n, r.count );
        if (a < 0) continue;
        CHECK( !mav_stream_info( p, a, &ai ) && ai.native.fmt == MAV_FMT_S16 && (int)ai.native.rate == r.rate && (int)ai.native.channels == r.channels, "%s: sound", what );
        for (got = 0; mav_get_buffer( p, a, &b ) == MAV_OK; got += k)
        {
            CHECK( b.size <= 1 << 20 && mav_copy_buffer( p, a, buf, 0, b.size ) == MAV_OK, "copy" );
            k = b.size / 2 / r.channels;
            CHECK( got + k <= r.samples && !memcmp( buf, r.pcm + got * r.channels, b.size ), "%s: pass %d: sample %lld of %lld", what, pass, (long long)got, (long long)r.samples );
            CHECK( llabs( (int64_t)b.pts - got * 10000000 / r.rate ) < 400000, "%s: sound at %llu, sample %lld", what, (unsigned long long)b.pts, (long long)got );
            mav_release_buffer( p, a );
        }
        CHECK( got == r.samples, "%s: pass %d: %lld samples of %lld", what, pass, (long long)got, (long long)r.samples );
    }
    src_stop( &s ); free( buf );
    if (!early) { ref_free( &r ); return 0; }
    printf( "PASS: %s: %d pictures bit-exact (%s)%s, straight, after a seek to 0, and with that seek first", what, r.count, r.rgb ? "rgb32" : "nv12", steps ? " at 40 ms steps" : "" );
    if (r.samples) printf( "; %lld samples of %s equal", (long long)r.samples, ai.codec );
    printf( "\n" ); ref_free( &r );
    return 0;
}

static int whole_file( const uint8_t *data, size_t size, const char *what, const char *codec, int steps, int expect )
{
    return whole_file_pass( data, size, what, codec, steps, expect, 0 ) || whole_file_pass( data, size, what, codec, steps, expect, 1 );
}

/* a picture that is no keyframe: exact, whatever the index is like */
static int seeks( const uint8_t *data, size_t size, const char *what )
{
    static const int targets[] = { 40, 7, 58, 0, 31 };
    struct reference r = {0}; struct mav_parser *p = mav_create( 0 ); struct source s; struct mav_buffer b; uint8_t *buf = malloc( W * H * 4 );
    unsigned int i; int v; int64_t first;

    if (reference( data, size, &r )) return 1;
    src_start( &s, p, data, size );
    CHECK( mav_connect( p, size ) == MAV_OK, "%s: connect", what );
    v = find_stream( p, MAV_STREAM_VIDEO );
    CHECK( as_rgb( p, v, &r ), "%s: RGB32", what );
    CHECK( mav_get_buffer( p, v, &b ) == MAV_OK, "%s: first picture", what ); first = b.pts; mav_release_buffer( p, v );
    for (i = 0; i < sizeof(targets) / sizeof(targets[0]); i++)
    {
        int64_t at = first + targets[i] * (int64_t)10000000 / FPS;
        if (targets[i] >= r.count) continue;
        CHECK( mav_seek( p, v, 1, at, 0, 0 ) == MAV_OK, "%s: seek to picture %d", what, targets[i] );
        CHECK( mav_get_buffer( p, v, &b ) == MAV_OK, "%s: picture %d after a seek", what, targets[i] );
        CHECK( llabs( (int64_t)b.pts - at ) <= 10, "%s: seek to picture %d (%lld) gave %llu", what, targets[i], (long long)at, (unsigned long long)b.pts );
        CHECK( mav_copy_buffer( p, v, buf, 0, b.size ) == MAV_OK, "copy" );
        if (same( &r, buf, b.size, targets[i], what )) return 1;
        mav_release_buffer( p, v );
    }
    src_stop( &s ); free( buf );
    printf( "PASS: %s: seeks to pictures between keyframes are exact (%d pictures in the file)\n", what, r.count );
    ref_free( &r );
    return 0;
}

/* an RGB picture in every output format */
static int rgb_formats( const uint8_t *data, size_t size )
{
    static const enum mav_pixel_format fmts[] = { MAV_PIX_BGRA, MAV_PIX_BGRx, MAV_PIX_RGBA, MAV_PIX_BGR, MAV_PIX_RGB15, MAV_PIX_RGB16,
                                                  MAV_PIX_NV12, MAV_PIX_I420, MAV_PIX_YV12, MAV_PIX_YUY2, MAV_PIX_UYVY, MAV_PIX_YVYU };
    struct reference r = {0}; struct mav_parser *p = mav_create( 0 ); struct source s; struct mav_stream_info vi; struct mav_buffer b;
    uint8_t *buf = malloc( W * H * 4 ); unsigned int i, flip; int v, x, y;

    if (reference( data, size, &r )) return 1;
    src_start( &s, p, data, size );
    CHECK( mav_connect( p, size ) == MAV_OK && (v = find_stream( p, MAV_STREAM_VIDEO )) >= 0 && !mav_stream_info( p, v, &vi ), "connect" );
    for (i = 0; i < sizeof(fmts) / sizeof(fmts[0]); i++) for (flip = 0; flip < 2; flip++)
    {
        struct mav_video_output o = vi.vnative; struct mav_layout l; const uint8_t *ref = r.pics; const char *name = mav_pix_name( fmts[i] );
        o.fmt = fmts[i]; o.height = flip ? -H : H;
        CHECK( mav_enable_video( p, v, &o ) == MAV_OK && mav_seek( p, v, 1, 0, 0, 0 ) == MAV_OK && mav_get_buffer( p, v, &b ) == MAV_OK, "%s", name );
        CHECK( b.size == mav_video_layout( o.fmt, W, H, &l ) && mav_copy_buffer( p, v, buf, 0, b.size ) == MAV_OK, "%s: copy", name );
        for (y = 0; y < H; y++) for (x = 0; x < W; x++)
        {
            const uint8_t *q = ref + (y * W + x) * 4; const uint8_t *row = buf + (size_t)(flip ? H - 1 - y : y) * l.stride[0];
            int R = q[2], G = q[1], B = q[0], Y, U = -1, V = -1;
            switch (o.fmt)
            {
            case MAV_PIX_BGRA: case MAV_PIX_BGRx: CHECK( !memcmp( row + 4 * x, q, 4 ), "%s (%d,%d)", name, x, y ); continue;
            case MAV_PIX_RGBA: CHECK( row[4 * x] == R && row[4 * x + 1] == G && row[4 * x + 2] == B && row[4 * x + 3] == 255, "%s (%d,%d)", name, x, y ); continue;
            case MAV_PIX_BGR: CHECK( !memcmp( row + 3 * x, q, 3 ), "%s (%d,%d)", name, x, y ); continue;
            case MAV_PIX_RGB15: CHECK( (row[2 * x] | row[2 * x + 1] << 8) == ((R >> 3) << 10 | (G >> 3) << 5 | B >> 3), "%s (%d,%d)", name, x, y ); continue;
            case MAV_PIX_RGB16: CHECK( (row[2 * x] | row[2 * x + 1] << 8) == ((R >> 3) << 11 | (G >> 2) << 5 | B >> 3), "%s (%d,%d)", name, x, y ); continue;
            case MAV_PIX_YUY2: Y = row[2 * x]; U = row[4 * (x / 2) + 1]; V = row[4 * (x / 2) + 3]; break;
            case MAV_PIX_UYVY: Y = row[2 * x + 1]; U = row[4 * (x / 2)]; V = row[4 * (x / 2) + 2]; break;
            case MAV_PIX_YVYU: Y = row[2 * x]; U = row[4 * (x / 2) + 3]; V = row[4 * (x / 2) + 1]; break;
            default:
            {
                int cy = flip ? H / 2 - 1 - y / 2 : y / 2, up = o.fmt == MAV_PIX_I420 ? 1 : 2;
                Y = row[x];
                if (o.fmt == MAV_PIX_NV12) { U = buf[l.offset[1] + cy * l.stride[1] + (x & ~1)]; V = buf[l.offset[1] + cy * l.stride[1] + (x | 1)]; }
                else { U = buf[l.offset[up] + cy * l.stride[up] + x / 2]; V = buf[l.offset[3 - up] + cy * l.stride[3 - up] + x / 2]; }
            }
            }
            {
                double yy = 16 + (0.299 * R + 0.587 * G + 0.114 * B) * 219 / 255, ar = 0, ag = 0, ab = 0, u, w; int i2, j2;
                for (j2 = 0; j2 < 2; j2++) for (i2 = 0; i2 < 2; i2++)
                {
                    const uint8_t *c = ref + (((y & ~1) + j2) * W + (x & ~1) + i2) * 4; ar += c[2] / 4.0; ag += c[1] / 4.0; ab += c[0] / 4.0;
                }
                u = 128 + (ab - (0.299 * ar + 0.587 * ag + 0.114 * ab)) / 1.772 * 224 / 255; w = 128 + (ar - (0.299 * ar + 0.587 * ag + 0.114 * ab)) / 1.402 * 224 / 255;
                CHECK( fabs( Y - yy ) <= 1 && fabs( U - u ) <= 1 && fabs( V - w ) <= 1, "%s (%d,%d): %d %d %d, want %.1f %.1f %.1f", name, x, y, Y, U, V, yy, u, w );
            }
        }
        mav_release_buffer( p, v );
    }
    src_stop( &s ); ref_free( &r ); free( buf );
    printf( "PASS: an RGB picture in all 12 output formats, top-down and bottom-up (RGB exact, YUV within 1)\n" );
    return 0;
}

/* Indeo's 4:1:0 layout */
static int layout_410( void )
{
    struct mav_soft_pic *pic = calloc( 1, sizeof(*pic) ); struct mav_vplanes pl = {0}; int x, y, w = 38, h = 30;
    AVFrame *f = pic->frame = av_frame_alloc();
    f->format = AV_PIX_FMT_YUV410P; f->width = w; f->height = h; CHECK( av_frame_get_buffer( f, 0 ) >= 0, "buffer" );
    for (y = 0; y < h; y++) for (x = 0; x < w; x++) f->data[0][y * f->linesize[0] + x] = x + y;
    for (y = 0; y < (h + 3) / 4; y++) for (x = 0; x < (w + 3) / 4; x++) { f->data[1][y * f->linesize[1] + x] = 10 * y + x; f->data[2][y * f->linesize[2] + x] = 100 + 10 * y + x; }
    CHECK( !mav_soft_map( pic, &pl ) && pl.y && !pl.bgrx, "mapped" );
    for (y = 0; y < h; y++) for (x = 0; x < w; x++)
        CHECK( pl.y[y * pl.y_stride + x] == x + y && pl.uv[y / 2 * pl.uv_stride + (x & ~1)] == 10 * (y / 4) + x / 4
               && pl.uv[y / 2 * pl.uv_stride + (x | 1)] == 100 + 10 * (y / 4) + x / 4, "(%d,%d)", x, y );
    mav_soft_release( pic );
    printf( "PASS: 4:1:0 (Indeo) to NV12: every chroma sample over its 4x4 block, 38x30\n" );
    return 0;
}

static int refused( int compressed, const uint8_t *data, size_t size, const char *what )
{
    struct mav_parser *p = mav_create( compressed ); struct source s; int status;
    src_start( &s, p, data, size ); status = mav_connect( p, size ); src_stop( &s );
    CHECK( status == MAV_E_UNSUPPORTED, "%s: status %d", what, status );
    printf( "PASS: refused as before: %s\n", what );
    return 0;
}

/* connect, read, seek, read: whatever is in the file, it must end */
static unsigned int survive( const uint8_t *data, size_t size )
{
    struct mav_parser *p = mav_create( 0 ); struct source s; struct mav_buffer b; unsigned int n = 0; int pass;
    src_start( &s, p, data, size );
    if (mav_connect( p, size ) == MAV_OK)
        for (pass = 0; pass < 2; pass++)
        {
            while (n < 3000 && mav_get_buffer( p, -1, &b ) == MAV_OK) { mav_release_buffer( p, b.stream ); n++; }
            if (!pass) mav_seek( p, 0, 1, 11000000, 0, 0 );
        }
    src_stop( &s );
    return n;
}

static uint32_t seed = 1;
static uint32_t rnd( void ) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed; }

static int damaged( const uint8_t *data, size_t size, const char *what, int rounds )
{
    uint8_t *copy = malloc( size ); int i, k; unsigned int total = 0;
    for (i = 0; i < rounds; i++)
    {
        size_t len = i % 5 == 4 ? 200 + rnd() % (size - 200) : size;
        memcpy( copy, data, size );
        /* every third round spares the headers, so the damage reaches the decoder */
        for (k = 0; k < 1 + (int)(rnd() % 40); k++) copy[i % 3 ? 4200 % size + rnd() % (size - 4200 % size) : rnd() % size] = rnd();
        total += survive( copy, len );
    }
    free( copy );
    printf( "PASS: %d damaged copies of %s: no crash, no hang (%u buffers out)\n", rounds, what, total );
    return 0;
}

static uint8_t *load( const char *name, size_t *size )
{
    FILE *f = fopen( name, "rb" ); uint8_t *d; if (!f) return NULL;
    fseek( f, 0, SEEK_END ); *size = ftell( f ); rewind( f ); d = malloc( *size ); if (fread( d, 1, *size, f ) != *size) *size = 0; fclose( f );
    return d;
}

int main( int argc, char **argv )
{
    static const struct recipe files[] =
    {
        { "MPEG-4 with B-frames (Xvid) + MP2", AV_CODEC_ID_MPEG4, AV_CODEC_ID_MP2, INTERLEAVED, 2, "avi", MKTAG('X','V','I','D') },
        { "MPEG-4 (DivX 5) + IMA ADPCM", AV_CODEC_ID_MPEG4, AV_CODEC_ID_ADPCM_IMA_WAV, INTERLEAVED, 0, "avi", MKTAG('D','X','5','0') },
        { "MS-MPEG4 v3 (DivX 3) + Microsoft ADPCM", AV_CODEC_ID_MSMPEG4V3, AV_CODEC_ID_ADPCM_MS, INTERLEAVED, 0, "avi", MKTAG('D','I','V','3') },
        { "Cinepak + PCM", AV_CODEC_ID_CINEPAK, AV_CODEC_ID_PCM_S16LE, INTERLEAVED, 0, "avi", 0 },
        { "MS Video 1, 16-bit", AV_CODEC_ID_MSVIDEO1, 0, INTERLEAVED, 0, "avi", 0 },
        { "MS RLE, palette", AV_CODEC_ID_MSRLE, AV_CODEC_ID_PCM_S16LE, INTERLEAVED, 0, "avi", 0 },
        { "Cinepak, all sound after the video", AV_CODEC_ID_CINEPAK, AV_CODEC_ID_ADPCM_IMA_WAV, VIDEO_FIRST, 0, "avi", 0 },
        { "MPEG-4 with dropped pictures", AV_CODEC_ID_MPEG4, 0, GAPS, 0, "avi", 0 },
    };
    static const char *codecs[] = { "mpeg4", "mpeg4", "msmpeg4v3", "cinepak", "msvideo1", "msrle", "cinepak", "mpeg4" };
    static const struct recipe raws[] =
    {
        { "MS Video 1, 8-bit, palette", AV_CODEC_ID_MSVIDEO1, 0, INTERLEAVED, 0, "avi", MKTAG('C','R','A','M') },
        { "Indeo 3 of random bytes", AV_CODEC_ID_INDEO3, 0, INTERLEAVED, 0, "avi", MKTAG('I','V','3','2') },
        { "Indeo 4 of random bytes", AV_CODEC_ID_INDEO4, 0, INTERLEAVED, 0, "avi", MKTAG('I','V','4','1') },
        { "Indeo 5 of random bytes", AV_CODEC_ID_INDEO5, 0, INTERLEAVED, 0, "avi", MKTAG('I','V','5','0') },
    };
    static const struct recipe mp4 = { "", AV_CODEC_ID_MPEG4, 0, INTERLEAVED, 0, "mp4", 0 }, wav = { "", 0, AV_CODEC_ID_ADPCM_IMA_WAV, INTERLEAVED, 0, "wav", 0 };
    uint8_t *d[8], *raw[4], *x, *cut; size_t n[8], rn[4], xn, i, idx = 0; int k;

    alarm( 900 );
    setvbuf( stdout, NULL, _IONBF, 0 );
    av_log_set_level( AV_LOG_QUIET );
    mav_configure( 1, NULL, NULL, MAV_PIX_NV12 );
    if (argc > 1)   /* real files */
    {
        for (k = 1; k < argc; k++) { CHECK( (x = load( argv[k], &xn )), "read %s", argv[k] ); if (whole_file( x, xn, argv[k], NULL, 0, -1 )) return 1; free( x ); }
        return 0;
    }
    for (k = 0; k < 8; k++) CHECK( (d[k] = make( &files[k], 0, &n[k] )), "make %s", files[k].name );
    for (k = 0; k < 4; k++) CHECK( (raw[k] = make( &raws[k], 1, &rn[k] )), "make %s", raws[k].name );

    for (k = 0; k < 8; k++) if (whole_file( d[k], n[k], files[k].name, codecs[k], k != 7, k == 7 ? FRAMES - 5 : FRAMES )) return 1;
    if (whole_file( raw[0], rn[0], raws[0].name, "msvideo1", 1, FRAMES )) return 1;
    mav_allow_video_ahead( 0 );   /* the app's default: no worker */
    if (whole_file( d[0], n[0], "without decode-ahead: MPEG-4 + MP2", "mpeg4", 1, FRAMES )
        || whole_file( d[5], n[5], "without decode-ahead: MS RLE", "msrle", 1, FRAMES )) return 1;
    if (seeks( d[1], n[1], "MPEG-4" ) || seeks( d[0], n[0], "MPEG-4 with B-frames" ) || seeks( d[3], n[3], "Cinepak" ) || seeks( d[5], n[5], "MS RLE" )) return 1;
    /* no index: the idx1 chunk renamed; and a file that stops at two thirds, as an interrupted copy does */
    cut = malloc( n[1] ); memcpy( cut, d[1], n[1] );
    for (i = 0; i + 4 < n[1]; i++) if (!memcmp( cut + i, "idx1", 4 )) idx = i;
    CHECK( idx, "the file has an index" );
    memcpy( cut + idx, "JUNK", 4 );
    if (seeks( cut, n[1], "MPEG-4 without an index" ) || seeks( d[1], n[1] * 2 / 3, "MPEG-4 cut short" )) return 1;
    if (rgb_formats( d[3], n[3] ) || layout_410()) return 1;

    if (refused( 1, d[1], n[1], "a compressed-output parser (quartz's AVI splitter)" )) return 1;
    setenv( "MADEIRA_WG_AVI", "0", 1 );
    if (refused( 0, d[1], n[1], "MADEIRA_WG_AVI=0" )) return 1;
    unsetenv( "MADEIRA_WG_AVI" ); setenv( "MADEIRA_WG_SOFT_VIDEO", "0", 1 );
    if (refused( 0, d[1], n[1], "MADEIRA_WG_SOFT_VIDEO=0" )) return 1;
    unsetenv( "MADEIRA_WG_SOFT_VIDEO" );
    CHECK( (x = make( &mp4, 0, &xn )), "make the mp4" ); if (refused( 0, x, xn, "MPEG-4 in an MP4" )) return 1; free( x );
    CHECK( (x = make( &wav, 0, &xn )), "make the wav" ); if (refused( 0, x, xn, "ADPCM in a WAV" )) return 1; free( x );

    for (k = 0; k < 7; k++) damaged( d[k], n[k], files[k].name, 60 );
    for (k = 0; k < 4; k++) damaged( raw[k], rn[k], raws[k].name, 60 );
    for (k = 0; k < 8; k++) free( d[k] );
    for (k = 0; k < 4; k++) free( raw[k] );
    free( cut );
    return 0;
}
"""

TAG = "[wg-parser] ml1990 "
with tempfile.TemporaryDirectory() as t:
    c = Path(t) / "avi.c"; c.write_text(harness)
    exe = Path(t) / "avi"
    subprocess.run(["cc", "-std=gnu11", "-O1", "-g", "-Wall", "-Wno-unused-function", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=undefined", "-I" + str(core.parent), "-I" + str(inc), str(c), "-o", str(exe),
                    str(lib / "libavformat.a"), str(lib / "libavcodec.a"), str(lib / "libswresample.a"),
                    str(lib / "libavutil.a"), "-lm", "-lpthread"], check=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MADEIRA_")}
    env["ASAN_OPTIONS"] = "detect_leaks=1"
    out = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=1000)
    print(out.stdout, end="")
    assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-6000:]
    lines = [l for l in out.stderr.splitlines() if l.startswith(TAG)]
    assert any("connect container=avi stream=0 video codec=mpeg4 backend=libavcodec 160x120 fps=25/1 out=nv12" in l for l in lines), lines[:20]
    assert any("connect container=avi stream=0 video codec=cinepak" in l and "out=nv12" in l for l in lines), lines[:20]
    assert any("connect container=avi codec=adpcm_ima_wav" in l and "rate=22050 channels=2" in l and "out=s16" in l.lower() for l in lines), lines[:20]
    real = [f for f in os.environ.get("MADEIRA_INDEO_AVI", "").split(":") if f]
    if real:
        out = subprocess.run([str(exe)] + real, env=env, capture_output=True, text=True, timeout=1000)
        print(out.stdout, end="")
        assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-6000:]
print("PASS: AVI through the wg_parser core")
