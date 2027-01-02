use super::BrandingReason::{self, Dimensions, Invalid, Unsupported};
use flate2::{Decompress, FlushDecompress, Status};
use image::{codecs::webp::WebPDecoder, ImageDecoder};
use std::{
    io::{Cursor, Write},
    panic::{catch_unwind, UnwindSafe},
};

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const MAX_PIXELS_PER_SIDE: u32 = 1024;

#[cfg(test)]
thread_local! {
    pub(super) static PANIC_IN_DECODER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Keep unwinding codec failures local to a single image. The closure owns
// its decoder and pixel buffers and cannot change the stored record.
fn decode_pixels(
    decode: impl FnOnce() -> Result<(), BrandingReason> + UnwindSafe,
) -> Result<(), BrandingReason> {
    catch_unwind(|| {
        #[cfg(test)]
        assert!(
            !PANIC_IN_DECODER.with(|flag| flag.replace(false)),
            "Synthetic codec panic"
        );
        decode()
    })
    .map_err(|_| Invalid)?
}

pub(super) fn png(
    bytes: &[u8],
    check_dimensions: impl FnOnce(u32, u32) -> Result<(), BrandingReason>,
    decode: bool,
) -> Result<Vec<u8>, BrandingReason> {
    let chunks = bytes.strip_prefix(PNG_SIGNATURE).ok_or(Unsupported)?;
    let mut remaining = chunks;
    let mut iter = lodepng::ChunksIter::new(chunks);
    let header = iter.next().ok_or(Invalid)?.map_err(|_| Invalid)?;
    let [w0, w1, w2, w3, h0, h1, h2, h3, depth, colour, 0, 0, 0 | 1] = header.data() else {
        return Err(Invalid);
    };
    if !header.is_type(b"IHDR") || !header.check_crc() {
        return Err(Invalid);
    }
    let depth = *depth;
    let colour = *colour;
    let dimensions = (
        u32::from_be_bytes([*w0, *w1, *w2, *w3]),
        u32::from_be_bytes([*h0, *h1, *h2, *h3]),
    );
    check_dimensions(dimensions.0, dimensions.1)?;

    let mut stripped = Vec::with_capacity(bytes.len());
    stripped.extend_from_slice(PNG_SIGNATURE);
    let (header_bytes, rest) = remaining
        .split_at_checked(header.len() + 12)
        .ok_or(Invalid)?;
    stripped.extend_from_slice(header_bytes);
    remaining = rest;

    let mut palette = None;
    let mut transparency = false;
    let mut seen_data = false;
    let mut data_ended = false;
    for chunk in iter {
        let chunk = chunk.map_err(|_| Invalid)?;
        let name = chunk.name();
        let [_, _, reserved, _] = name;
        if !name.iter().all(u8::is_ascii_alphabetic)
            || !reserved.is_ascii_uppercase()
            || !chunk.check_crc()
        {
            return Err(Invalid);
        }
        let (framed, rest) = remaining
            .split_at_checked(chunk.len() + 12)
            .ok_or(Invalid)?;
        remaining = rest;
        if seen_data && &name != b"IDAT" {
            data_ended = true;
        }
        match &name {
            b"acTL" | b"fcTL" | b"fdAT" => return Err(Unsupported),
            b"PLTE" if !seen_data && palette.is_none() && !transparency => {
                let len = chunk.len();
                if matches!(colour, 0 | 4)
                    || !(3..=768).contains(&len)
                    || !len.is_multiple_of(3)
                    || (colour == 3 && len / 3 > 1usize.checked_shl(depth.into()).ok_or(Invalid)?)
                {
                    return Err(Invalid);
                }
                palette = Some(len / 3);
            }
            b"tRNS" if !seen_data && !transparency => {
                let sample_max = 1u32.checked_shl(depth.into()).ok_or(Invalid)? - 1;
                let valid = match (colour, chunk.data()) {
                    (0, [a, b]) => u32::from(u16::from_be_bytes([*a, *b])) <= sample_max,
                    (2, [a, b, c, d, e, f]) => [[*a, *b], [*c, *d], [*e, *f]]
                        .into_iter()
                        .all(|sample| u32::from(u16::from_be_bytes(sample)) <= sample_max),
                    (3, data) => palette.is_some_and(|n| (1..=n).contains(&data.len())),
                    _ => false,
                };
                if !valid {
                    return Err(Invalid);
                }
                transparency = true;
            }
            b"IDAT" if !data_ended && (colour != 3 || palette.is_some()) => seen_data = true,
            b"IEND" if seen_data && chunk.len() == 0 && remaining.is_empty() => {
                stripped.extend_from_slice(framed);
                if decode {
                    decode_pixels(|| {
                        let mut decoder = lodepng::Decoder::new();
                        decoder.set_custom_zlib(Some(inflate_png), std::ptr::null());
                        let pixels = decoder.decode(&stripped).map_err(|_| Invalid)?;
                        if (pixels.width(), pixels.height())
                            != (dimensions.0 as usize, dimensions.1 as usize)
                        {
                            return Err(Invalid);
                        }
                        Ok(())
                    })?;
                }
                return Ok(stripped);
            }
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS" => return Err(Invalid),
            _ if chunk.is_ancillary() => continue,
            _ => return Err(Unsupported),
        }
        stripped.extend_from_slice(framed);
    }
    Err(Invalid)
}

// The default lodepng inflater can grow its buffer before checking the
// decompressed length. Bound it by the largest legal 16-bit RGBA scanlines
// plus filters, including all Adam7 passes, and require exactly one stream.
// The locked decoder stack and version 1 fixtures define acceptance for
// shipped builds. Re-run the fixtures when changing the lockfile or backend.
fn inflate_png(
    input: &[u8],
    output: &mut dyn Write,
    _: &lodepng::DecompressSettings,
) -> Result<(), lodepng::Error> {
    const MAX_SCANLINES: u64 = 8 * 1024 * 1024 + 7 * 1024;
    let invalid = || lodepng::Error::new(23);
    let mut decoder = Decompress::new(true);
    let mut remaining = input;
    let mut buffer = [0; 8192];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let status = decoder
            .decompress(remaining, &mut buffer, FlushDecompress::None)
            .map_err(|_| invalid())?;
        let read = (decoder.total_in() - before_in) as usize;
        let written = (decoder.total_out() - before_out) as usize;
        if decoder.total_out() > MAX_SCANLINES {
            return Err(invalid());
        }
        output
            .write_all(buffer.get(..written).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        remaining = remaining.get(read..).ok_or_else(invalid)?;
        if status == Status::StreamEnd {
            return remaining.is_empty().then_some(()).ok_or_else(invalid);
        }
        if read == 0 && written == 0 {
            return Err(invalid());
        }
    }
}

struct RiffChunks<'a>(&'a [u8]);

impl<'a> RiffChunks<'a> {
    fn next(&mut self) -> Result<(&'a [u8; 4], &'a [u8]), BrandingReason> {
        let (header, rest) = self.0.split_first_chunk::<8>().ok_or(Invalid)?;
        let (tag, len) = header.split_first_chunk::<4>().ok_or(Invalid)?;
        let len = u32::from_le_bytes(len.try_into().map_err(|_| Invalid)?) as usize;
        let (data, rest) = rest.split_at_checked(len).ok_or(Invalid)?;
        self.0 = if len.is_multiple_of(2) {
            rest
        } else {
            rest.strip_prefix(&[0]).ok_or(Invalid)?
        };
        Ok((tag, data))
    }
}

pub(super) fn webp(bytes: &[u8], decode: bool) -> Result<(), BrandingReason> {
    let mut riff = bytes.strip_prefix(b"RIFF").ok_or(Unsupported)?;
    let (size, rest) = riff.split_first_chunk::<4>().ok_or(Invalid)?;
    if u32::from_le_bytes(*size) as usize != rest.len() {
        return Err(Invalid);
    }
    riff = rest.strip_prefix(b"WEBP").ok_or(Unsupported)?;
    let mut riff = RiffChunks(riff);
    let (tag, data) = riff.next()?;
    let (canvas, frame) = match tag {
        b"VP8 " => (None, data),
        b"VP8X" => {
            let [0x10, 0, 0, 0, w0, w1, w2, h0, h1, h2] = data else {
                return Err(Unsupported);
            };
            let width = u32::from_le_bytes([*w0, *w1, *w2, 0]) + 1;
            let height = u32::from_le_bytes([*h0, *h1, *h2, 0]) + 1;
            match (riff.next()?, riff.next()?) {
                ((b"ALPH", [flags, alpha @ ..]), (b"VP8 ", frame))
                    if *flags & 0xe0 == 0 && *flags & 0x03 <= 1 && !alpha.is_empty() =>
                {
                    if flags & 0x03 == 0 && Some(alpha.len() as u32) != width.checked_mul(height) {
                        return Err(Invalid);
                    }
                    (Some((width, height)), frame)
                }
                _ => return Err(Unsupported),
            }
        }
        _ => return Err(Unsupported),
    };
    if !riff.0.is_empty() {
        return Err(Unsupported);
    }
    // The first frame must be a visible key frame with the VP8 start code and
    // no scaling bits. Verify dimensions before constructing the pixel decoder.
    let (header, _) = frame.split_first_chunk::<10>().ok_or(Invalid)?;
    let [flags, _, _, 0x9d, 0x01, 0x2a, w0, w1, h0, h1] = *header else {
        return Err(Invalid);
    };
    if flags & 0x11 != 0x10 || w1 & 0xc0 != 0 || h1 & 0xc0 != 0 {
        return Err(Invalid);
    }
    let width = u32::from(u16::from_le_bytes([w0, w1]));
    let height = u32::from(u16::from_le_bytes([h0, h1]));
    if !(1..=MAX_PIXELS_PER_SIDE).contains(&width) || !(1..=MAX_PIXELS_PER_SIDE).contains(&height) {
        return Err(Dimensions);
    }
    if canvas.is_some_and(|size| size != (width, height)) {
        return Err(Dimensions);
    }
    if decode {
        decode_pixels(|| {
            let decoder = WebPDecoder::new(Cursor::new(bytes)).map_err(|_| Invalid)?;
            if decoder.dimensions() != (width, height)
                || decoder.color_type().has_alpha() != canvas.is_some()
            {
                return Err(Invalid);
            }
            let len = usize::try_from(decoder.total_bytes()).map_err(|_| Dimensions)?;
            decoder.read_image(&mut vec![0; len]).map_err(|_| Invalid)
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};

    #[test]
    fn branding_png_inflation_cap() {
        // Exercise the inflater directly so the test can't pass by rejecting
        // a mismatch between the scanline length and the PNG dimensions.
        let limit = 8 * 1024 * 1024 + 7 * 1024;
        for size in [limit, limit + 1] {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(&vec![0; size]).unwrap();
            let input = encoder.finish().unwrap();
            let mut output = Vec::new();
            let result = inflate_png(&input, &mut output, &Default::default());
            assert_eq!(result.is_ok(), size == limit);
            assert!(output.len() <= limit);
            if result.is_ok() {
                assert_eq!(output.len(), limit);
            }
        }
    }
}
