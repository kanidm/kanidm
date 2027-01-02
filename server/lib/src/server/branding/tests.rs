use super::*;
use kanidm_proto::internal::{BrandingLayout, BrandingPalette, BrandingWelcome};

const GREY: &[u8] = include_bytes!("fixtures/grey.png");
const INDEXED: &[u8] = include_bytes!("fixtures/indexed.png");
const ADAM7: &[u8] = include_bytes!("fixtures/adam7.png");
const LOSSY_WEBP: &[u8] = include_bytes!("fixtures/lossy.webp");
const ALPHA_WEBP: &[u8] = include_bytes!("fixtures/alpha.webp");
const COMPRESSED_ALPHA: &[u8] = include_bytes!("fixtures/compressed-alpha.webp");
const TRAILING_ALPHA: &[u8] = include_bytes!("fixtures/compressed-alpha-trailing.webp");
const TRUNCATED_ALPHA: &[u8] = include_bytes!("fixtures/compressed-alpha-truncated.webp");
const READY: &[u8] = include_bytes!("fixtures/ready-v1.cbor");

fn png(data: &[u8]) -> BrandingImage {
    BrandingImage {
        media_type: BrandingMediaType::Png,
        data: data.to_vec(),
    }
}

fn theme() -> BrandingFields<BrandingImage> {
    BrandingFields {
        logo: Some(png(GREY)),
        ..Default::default()
    }
}

#[test]
fn branding_pinned_format() {
    const TRAILER: &[u8] = include_bytes!("fixtures/trailing-v1.cbor");
    assert_eq!(
        digest(READY),
        "85c31453cc5ffbedf8e01d97bb5fbb4245a50cc2543ade763486ae96c8a3d2fa"
    );
    assert_eq!(
        digest(TRAILER),
        "7af4ed6ce141c08c6876eb5385e5f0b8344df468d1f3b71d8c8a215eacd8829f"
    );
    assert_eq!(encode_theme(theme()).unwrap(), READY);
    assert!(parse_record(READY).is_ok());
    assert!(parse_record(TRAILER).is_err());
    let (_, record): (u64, serde_cbor::Value) = serde_cbor::from_slice(READY).unwrap();
    let serde_cbor::Value::Map(slots) = record else {
        panic!("expected map");
    };
    let serde_cbor::Value::Map(logo) = slots.get(&serde_cbor::Value::Text("logo".into())).unwrap()
    else {
        panic!("expected image map");
    };
    assert_eq!(
        logo.get(&serde_cbor::Value::Text("data".into())),
        Some(&serde_cbor::Value::Bytes(GREY.to_vec()))
    );
    assert!(matches!(
        parse_record(&[0x82, 0x02, 0xff]),
        Err(StoredBrandingError::UnknownVersion(2))
    ));
    let mut alternate = Vec::from([0x82, 0x18, 0x01]);
    alternate.extend_from_slice(&READY[2..]);
    assert!(parse_record(&alternate).is_err());
}

fn insert_chunk(png: &[u8], offset: usize, kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut data = png[..offset].to_vec();
    data.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    data.extend_from_slice(kind);
    data.extend_from_slice(payload);
    data.extend_from_slice(&[0; 4]);
    let crc = lodepng::ChunksIter::new(&data[offset..])
        .next()
        .unwrap()
        .unwrap()
        .crc()
        .to_be_bytes();
    data[offset + 8 + payload.len()..].copy_from_slice(&crc);
    data.extend_from_slice(&png[offset..]);
    data
}

#[test]
fn branding_png_rules() {
    for data in [GREY, INDEXED, ADAM7] {
        assert!(check_image(BrandingField::Logo, &png(data), true).is_ok());
    }
    let metadata = insert_chunk(GREY, 33, b"iCCP", b"invalid compressed profile");
    let metadata = insert_chunk(&metadata, 33, b"caBX", b"local fixture metadata");
    let metadata_theme = BrandingFields {
        logo: Some(png(&metadata)),
        ..Default::default()
    };
    assert_eq!(encode_theme(metadata_theme.clone()).unwrap(), READY);
    assert!(parse_record(&encode_record(&metadata_theme).unwrap()).is_err());
    let animated = insert_chunk(GREY, 33, b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]);
    let unknown = insert_chunk(GREY, 33, b"TEST", b"");
    let trailer = [GREY, b"extra"].concat();
    let mut corrupt = GREY.to_vec();
    corrupt[32] ^= 1;
    for data in [animated, unknown, trailer, corrupt] {
        assert!(check_image(BrandingField::Logo, &png(&data), true).is_err());
    }
    assert!(matches!(
        check_image(BrandingField::Icon, &png(GREY), true),
        Err(OperationError::InvalidBranding {
            reason: BrandingReason::Dimensions,
            ..
        })
    ));
}

#[test]
fn branding_webp_rules() {
    let webp = |bytes: &[u8]| BrandingImage {
        media_type: BrandingMediaType::Webp,
        data: bytes.to_vec(),
    };
    for data in [LOSSY_WEBP, ALPHA_WEBP] {
        assert!(check_image(BrandingField::SignIn, &webp(data), true).is_ok());
        assert!(check_image(BrandingField::Logo, &webp(data), true).is_err());
    }
    let mut animation = ALPHA_WEBP.to_vec();
    animation[20] |= 0x02;
    let mut canvas = ALPHA_WEBP.to_vec();
    canvas[24] ^= 0x01;
    let mut trailer = LOSSY_WEBP.to_vec();
    trailer.extend_from_slice(b"more bytes");
    for data in [animation, canvas, trailer] {
        assert!(check_image(BrandingField::Help, &webp(&data), true).is_err());
    }
}

#[test]
fn branding_compressed_alpha_v1() {
    for (data, expected_digest, accepted) in [
        (
            COMPRESSED_ALPHA,
            "ee521ecc335e459bfd464cc401531ff07fa2e459a9fad3008c296a6177a391ef",
            true,
        ),
        (
            TRAILING_ALPHA,
            "b67d60818eb0910770f42e0d870b4485a6a56e8a203d4a7ae6c2548998e3ac2c",
            true,
        ),
        (
            TRUNCATED_ALPHA,
            "c2f978311077dc3e95602e0cadb22d65f91325f99bcd9c00b94153cd32110885",
            false,
        ),
    ] {
        assert_eq!(digest(data), expected_digest);
        assert_eq!(data[38] & 3, 1);
        let fields = BrandingFields {
            sign_in: Some(BrandingImage {
                media_type: BrandingMediaType::Webp,
                data: data.to_vec(),
            }),
            ..Default::default()
        };
        let record = encode_theme(fields).unwrap();
        match parse_record(&record) {
            Ok(theme) => {
                assert!(accepted);
                assert_eq!(theme.sign_in.unwrap().data, data);
            }
            Err(StoredBrandingError::Invalid(OperationError::InvalidBranding {
                field: BrandingField::SignIn,
                reason: BrandingReason::Invalid,
            })) => assert!(!accepted),
            Err(other) => panic!("unexpected decode result: {other:?}"),
        }
    }
}

#[test]
fn branding_limits_and_text() {
    let sized = |size| BrandingImage {
        media_type: BrandingMediaType::Png,
        data: vec![0; size],
    };
    let mut cap = BrandingFields {
        logo: Some(sized(64 * 1024)),
        sidebar_mark: Some(sized(32 * 1024)),
        icon: Some(sized(32 * 1024)),
        sign_in: Some(sized(256 * 1024)),
        sign_in_compact: Some(sized(256 * 1024)),
        help: Some(sized(128 * 1024 - 1)),
        signed_out: Some(sized(1)),
        ..Default::default()
    };
    assert!(check_fields(cap.clone()).is_ok());
    assert!(encode_record(&cap).unwrap().len() < MAX_BRANDING_RECORD);
    cap.signed_out.as_mut().unwrap().data.push(0);
    assert!(matches!(
        check_fields(cap),
        Err(OperationError::InvalidBranding {
            field: BrandingField::Theme,
            reason: BrandingReason::Size
        })
    ));
    assert!(matches!(
        check_fields(BrandingFields {
            logo: Some(sized(64 * 1024 + 1)),
            ..Default::default()
        }),
        Err(OperationError::InvalidBranding {
            field: BrandingField::Logo,
            reason: BrandingReason::Size
        })
    ));
    assert!(matches!(
        parse_record(&vec![0; MAX_BRANDING_RECORD + 1]),
        Err(StoredBrandingError::Invalid(
            OperationError::InvalidBranding {
                reason: BrandingReason::Size,
                ..
            }
        ))
    ));
    for valid in ["Welcome", "A\u{0301}rea ٢", "南門", "L’entrée (2): Ready!"] {
        assert!(valid_heading(valid));
    }
    for invalid in [
        "",
        " Welcome",
        "Welcome ",
        "A\u{202e}B",
        "A/B",
        "Ⅱ",
        "²",
        "...",
        "A\u{202f}B",
        "<E>",
    ] {
        assert!(!valid_heading(invalid));
    }
    assert!(valid_heading("\u{1c89}")); // Cyrillic Tje, added in Unicode 16.
    assert!(!valid_heading("A\u{16ea0}")); // Unassigned in Unicode 16.
    for blank in [
        "\u{115f}",
        "\u{1160}",
        "\u{3164}",
        "\u{ffa0}",
        "A\u{fe0f}",
        "A\u{034f}",
    ] {
        assert!(!valid_heading(blank));
    }
    assert!(valid_heading(&"A".repeat(64)));
    assert!(!valid_heading(&"A".repeat(65)));

    let palette = |lettering: &str, accent: &str| BrandingFields {
        palette: Some(BrandingPalette {
            panel: "#ffffff".into(),
            lettering: lettering.into(),
            accent: accent.into(),
        }),
        ..Default::default()
    };
    assert_eq!(
        check_fields(palette("#767676", "#767676"))
            .unwrap()
            .palette
            .unwrap()
            .panel,
        "#FFFFFF"
    );
    assert!(matches!(
        check_fields(palette("#777777", "#767676")),
        Err(OperationError::InvalidBranding {
            field: BrandingField::Lettering,
            reason: BrandingReason::Contrast
        })
    ));
    assert!(matches!(
        check_fields(palette("#767676", "#777777")),
        Err(OperationError::InvalidBranding {
            field: BrandingField::Accent,
            reason: BrandingReason::Contrast
        })
    ));
    assert!(check_fields(palette("var(--text)", "#767676")).is_err());
}

fn png_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    insert_chunk(&[], 0, kind, payload)
}

fn with_scanlines(scanlines: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut compressor =
        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    compressor.write_all(scanlines).unwrap();
    [
        &GREY[..33],
        &png_chunk(b"IDAT", &compressor.finish().unwrap()),
        &GREY[GREY.len() - 12..],
    ]
    .concat()
}

fn riff_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut chunk = [kind.as_slice(), &(data.len() as u32).to_le_bytes()].concat();
    chunk.extend_from_slice(data);
    if !data.len().is_multiple_of(2) {
        chunk.push(0);
    }
    chunk
}

fn riff(chunks: &[&[u8]]) -> Vec<u8> {
    let size = 4 + chunks.iter().map(|chunk| chunk.len()).sum::<usize>();
    [
        b"RIFF".as_slice(),
        &(size as u32).to_le_bytes(),
        b"WEBP",
        &chunks.concat(),
    ]
    .concat()
}

#[test]
fn branding_decoder_mutations() {
    // Keep the PNG framing, CRC and zlib stream valid so each sample reaches
    // pixel unfiltering. Filters 0–4 are valid for a one-pixel scanline.
    for filter in 0..=255 {
        for pixel in [0, 127, 255] {
            let data = with_scanlines(&[filter, pixel]);
            assert!(image::png(&data, |_, _| Ok(()), false).is_ok());
            assert_eq!(image::png(&data, |_, _| Ok(()), true).is_ok(), filter < 5);
        }
    }
    for scanlines in [&[0][..], &[0, 1, 0, 1]] {
        assert!(image::png(&with_scanlines(scanlines), |_, _| Ok(()), true).is_err());
    }

    // Rewrite the RIFF container around VP8 payload mutations. Leave the
    // key-frame header intact to reach the codec's partition parser.
    let frame =
        &LOSSY_WEBP[20..20 + u32::from_le_bytes(LOSSY_WEBP[16..20].try_into().unwrap()) as usize];
    let mut rejected = 0;
    let mut accepted = 0;
    for length in 10..=frame.len() {
        for mask in [0, 1, 0x80, 0xff] {
            let mut modified = frame[..length].to_vec();
            if let Some(last) = modified.last_mut().filter(|_| length > 10) {
                *last ^= mask;
            }
            let data = riff(&[&riff_chunk(b"VP8 ", &modified)]);
            assert!(image::webp(&data, false).is_ok());
            if image::webp(&data, true).is_ok() {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert!(rejected > 0 && accepted > 0);

    // Keep VP8 intact and change the lossless alpha stream, retaining its
    // compression flag and repairing the enclosing RIFF lengths and padding.
    let size = u32::from_le_bytes(COMPRESSED_ALPHA[34..38].try_into().unwrap()) as usize;
    let alpha = &COMPRESSED_ALPHA[38..38 + size];
    let vp8 = &COMPRESSED_ALPHA[38 + size.next_multiple_of(2)..];
    let mut rejected = 0;
    let mut accepted = 0;
    for length in 2..=alpha.len() {
        for mask in [0, 1, 0x80, 0xff] {
            let mut modified = alpha[..length].to_vec();
            modified[length - 1] ^= mask;
            let data = riff(&[
                &COMPRESSED_ALPHA[12..30],
                &riff_chunk(b"ALPH", &modified),
                vp8,
            ]);
            assert!(image::webp(&data, false).is_ok());
            if image::webp(&data, true).is_ok() {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert!(rejected > 0 && accepted > 0);
}

#[test]
fn branding_format_v1_acceptance() {
    for (sample, revision) in [
        (
            &include_bytes!("fixtures/all-fields-v1.cbor")[..],
            "dedbb03d696dd7d6f6ac9feefe1aa69f7b938a084bd7996ec1c194491cc8b79d",
        ),
        (
            &include_bytes!("fixtures/centred-plain-v1.cbor")[..],
            "15a9517abe4a622e2ef9d2924544da99983b6e7ae89ebaa4563a43956139a931",
        ),
    ] {
        assert_eq!(digest(sample), revision);
        let record = parse_record(sample).unwrap();
        assert_eq!(encode_record(&record).unwrap(), sample);
    }
    for hex in [
        "8201a2666c61796f75746573706c6974666c61796f75746573706c6974", // duplicate
        "8201a1656f7468657201",                                       // unknown
        "8201a1666c61796f7574f6",                                     // null
        "8201a0",                                                     // empty map
        "8201a2677375726661636565706c61696e666c61796f75746573706c6974", // wrong order
        "8201bf666c61796f75746573706c6974ff",                         // indefinite map
    ] {
        assert!(parse_record(&hex::decode(hex).unwrap()).is_err(), "{hex}");
    }
    let mut image_as_array = READY[..35].to_vec();
    image_as_array.extend(serde_cbor::to_vec(&GREY.to_vec()).unwrap());
    assert!(parse_record(&image_as_array).is_err());
    let lowered = BrandingFields::<BrandingImage> {
        palette: Some(BrandingPalette {
            panel: "#000000".into(),
            lettering: "#ffffff".into(),
            accent: "#aaaaaa".into(),
        }),
        ..Default::default()
    };
    assert!(parse_record(&encode_record(&lowered).unwrap()).is_err());
    assert!(encode_theme(lowered).is_ok());
}

#[test]
fn branding_image_container_boundaries() {
    for data in [
        &include_bytes!("fixtures/bad-compression.png")[..],
        &include_bytes!("fixtures/bad-filter.png")[..],
        &include_bytes!("fixtures/bad-interlace.png")[..],
    ] {
        assert!(check_image(BrandingField::Logo, &png(data), false).is_err());
    }
    for width in [0u32, 1025, u32::MAX] {
        let mut header = GREY[16..29].to_vec();
        header[..4].copy_from_slice(&width.to_be_bytes());
        let data = [&GREY[..8], &png_chunk(b"IHDR", &header), &GREY[33..]].concat();
        assert!(matches!(
            check_image(BrandingField::Help, &png(&data), true),
            Err(OperationError::InvalidBranding {
                reason: BrandingReason::Dimensions,
                ..
            })
        ));
    }
    let original_idat = &GREY[41..GREY.len() - 16];
    let split = [
        &GREY[..33],
        &png_chunk(b"IDAT", &original_idat[..2]),
        &png_chunk(b"IDAT", &original_idat[2..]),
        &GREY[GREY.len() - 12..],
    ]
    .concat();
    assert!(check_image(BrandingField::Logo, &png(&split), true).is_ok());
    let separated = insert_chunk(&split, 47, b"tEXt", b"sample");
    assert!(check_image(BrandingField::Logo, &png(&separated), true).is_err());
    let after_zlib = [
        &GREY[..33],
        &png_chunk(b"IDAT", &[original_idat, &[0]].concat()),
        &GREY[GREY.len() - 12..],
    ]
    .concat();
    assert!(check_image(BrandingField::Logo, &png(&after_zlib), true).is_err());
    let wrong_order = insert_chunk(INDEXED, 33, b"tRNS", &[0]);
    assert!(check_image(BrandingField::Logo, &png(&wrong_order), true).is_err());

    for tag in [b"VP8L", b"EXIF", b"XMP ", b"ICCP"] {
        assert!(image::webp(&riff(&[&riff_chunk(tag, &[1]), &LOSSY_WEBP[12..]]), true).is_err());
    }
    let mut padded = ALPHA_WEBP.to_vec();
    padded[43] = 1;
    assert!(image::webp(&padded, true).is_err());
    let overlong_alpha = riff(&[
        &ALPHA_WEBP[12..30],
        &riff_chunk(b"ALPH", &[0, 0, 0, 0, 0, 0]),
        &ALPHA_WEBP[44..],
    ]);
    assert!(image::webp(&overlong_alpha, true).is_err());
    let mut wide = LOSSY_WEBP.to_vec();
    wide[26..28].copy_from_slice(&1025u16.to_le_bytes());
    assert_eq!(image::webp(&wide, true), Err(BrandingReason::Dimensions));
}

#[qs_test]
async fn test_branding_snapshot_and_cid(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let private_heading = "Synthetic text for log redaction 83";
    let value = encode_theme(BrandingFields {
        layout: Some(BrandingLayout::Split),
        welcome: Some(BrandingWelcome {
            heading: Some(private_heading.into()),
        }),
        ..theme()
    })
    .unwrap();
    let mut tx = server.write(ct).await.unwrap();
    let edit = ModifyList::new_purge_and_set(
        Attribute::DomainUiBranding,
        Value::PrivateBinary(value.clone()),
    );
    tx.internal_modify_uuid(UUID_DOMAIN_INFO, &edit).unwrap();
    tx.commit().unwrap();
    let mut read = server.read().await.unwrap();
    let snapshot = read.domain_info().branding().clone();
    let domain_entry = read.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
    let prior = domain_entry
        .get_changestate()
        .get_attr_cid(&Attribute::DomainUiBranding)
        .copied();
    let BrandingSnapshot::Ready(ready) = &snapshot else {
        panic!("expected ready");
    };
    assert_eq!(ready.asset(&digest(GREY)).unwrap().data, GREY);
    for logged in [
        format!("{snapshot:?}"),
        format!("{:?}", read.domain_info()),
        format!("{domain_entry:?}"),
        format!("{edit:?}"),
    ] {
        assert!(!logged.contains(private_heading));
        assert!(!logged.contains("137, 80, 78, 71"));
        assert!(!logged.contains("130, 1,"));
    }
    drop(read);
    let mut tx = server.write(ct).await.unwrap();
    tx.internal_modify_uuid(UUID_DOMAIN_INFO, &edit).unwrap();
    assert_eq!(
        tx.internal_search_uuid(UUID_DOMAIN_INFO)
            .unwrap()
            .get_changestate()
            .get_attr_cid(&Attribute::DomainUiBranding)
            .copied(),
        prior,
    );
    tx.internal_modify_uuid(
        UUID_DOMAIN_INFO,
        &ModifyList::new_purge_and_set(
            Attribute::DomainDisplayName,
            Value::new_utf8s("Synthetic site"),
        ),
    )
    .unwrap();
    tx.commit().unwrap();
    let read = server.read().await.unwrap();
    let BrandingSnapshot::Ready(new) = read.domain_info().branding() else {
        panic!("expected ready");
    };
    assert!(Arc::ptr_eq(ready, new));
    drop(read);
    let mut tx = server.write(ct).await.unwrap();
    assert!(tx
        .internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(
                Attribute::DomainUiBranding,
                Value::PrivateBinary(vec![0])
            )
        )
        .is_err());
    assert_eq!(
        tx.internal_search_uuid(UUID_DOMAIN_INFO)
            .unwrap()
            .get_ava_single_private_binary(Attribute::DomainUiBranding),
        Some(value.as_slice())
    );
}

#[test]
fn branding_bad_cardinality_is_unavailable() {
    use crate::valueset::ValueSetPrivateBinary;
    let domain = Uuid::new_v4();
    let diagnostics = BrandingDiagnostics::default();
    for input in [vec![], vec![vec![1], vec![2]]] {
        let value = ValueSetPrivateBinary::from_dbvs2(input).unwrap();
        let (revision, _) = stored_revision(Some(&value));
        let snapshot =
            BrandingSnapshot::Unset.reload(Some(&value), false, domain, domain, &diagnostics);
        assert_eq!(snapshot.state(), "unavailable");
        assert_eq!(snapshot.revision(), revision);
        assert_ne!(revision, "unset");
    }
}

#[qs_test]
async fn test_branding_codec_unwind_rejects_write_and_falls_back(server: &QueryServer) {
    let webp_record = encode_theme(BrandingFields {
        sign_in: Some(BrandingImage {
            media_type: BrandingMediaType::Webp,
            data: COMPRESSED_ALPHA.to_vec(),
        }),
        ..Default::default()
    })
    .unwrap();
    let edit = |bytes: &[u8]| {
        ModifyList::new_purge_and_set(
            Attribute::DomainUiBranding,
            Value::PrivateBinary(bytes.to_vec()),
        )
    };
    let ct = duration_from_epoch_now();
    let mut tx = server.write(ct).await.unwrap();
    tx.internal_modify_uuid(UUID_DOMAIN_INFO, &edit(READY))
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        server
            .read()
            .await
            .unwrap()
            .domain_info()
            .branding()
            .state(),
        "ready"
    );

    for (slot, bytes) in [
        (BrandingField::SignIn, webp_record.as_slice()),
        (BrandingField::Logo, READY),
    ] {
        let mut tx = server.write(ct).await.unwrap();
        image::PANIC_IN_DECODER.with(|flag| flag.set(true));
        assert!(matches!(
            tx.internal_modify_uuid(UUID_DOMAIN_INFO, &edit(bytes)),
            Err(OperationError::InvalidBranding {
                field,
                reason: BrandingReason::Invalid,
            }) if field == slot
        ));

        tx.internal_modify_uuid(UUID_DOMAIN_INFO, &edit(bytes))
            .unwrap();
        // The plugin has validated the write. Force an unwind when commit
        // reloads the domain and rebuilds the public snapshot.
        image::PANIC_IN_DECODER.with(|flag| flag.set(true));
        tx.commit().unwrap();

        let mut read = server.read().await.unwrap();
        let snapshot = read.domain_info().branding();
        assert!(matches!(snapshot, BrandingSnapshot::Unavailable { .. }));
        assert_eq!(snapshot.revision(), digest(bytes));
        let domain = read.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
        assert_eq!(
            domain.get_ava_single_private_binary(Attribute::DomainUiBranding),
            Some(bytes)
        );
    }
}

#[test]
fn branding_invalid_diagnostics_are_bounded() {
    let diagnostics = BrandingDiagnostics::default();
    let domain = Uuid::new_v4();
    for i in 0..256 {
        let revision = format!("{i:064x}");
        diagnostics.rejected(
            domain,
            domain,
            &revision,
            3,
            StoredBrandingError::UnknownVersion(2),
        );
        assert_eq!(diagnostics.rejected.lock().unwrap().len(), (i + 1).min(128));
    }
    let before = diagnostics.rejected.lock().unwrap().clone();
    let (_, revision) = before.last().unwrap();
    diagnostics.rejected(
        domain,
        domain,
        revision,
        3,
        StoredBrandingError::UnknownVersion(2),
    );
    assert_eq!(*diagnostics.rejected.lock().unwrap(), before);
}

#[qs_test]
async fn test_branding_write_gate_and_batch_validation(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut tx = server.write(ct).await.unwrap();
    let change = ModifyList::new_purge_and_set(
        Attribute::DomainUiBranding,
        Value::PrivateBinary(READY.to_vec()),
    );
    tx.d_info.get_mut().d_patch_level = PATCH_LEVEL_10;
    assert_eq!(
        tx.internal_modify_uuid(UUID_DOMAIN_INFO, &change),
        Err(OperationError::InvalidState)
    );
    tx.d_info.get_mut().d_patch_level = PATCH_LEVEL_11;

    let invalid =
        ModifyList::new_purge_and_set(Attribute::DomainUiBranding, Value::PrivateBinary(vec![0]));
    assert!(matches!(
        tx.internal_batch_modify([(UUID_DOMAIN_INFO, invalid)].into_iter()),
        Err(OperationError::InvalidBranding { .. })
    ));
    assert!(!tx
        .internal_search_uuid(UUID_DOMAIN_INFO)
        .unwrap()
        .attribute_pres(Attribute::DomainUiBranding));
    tx.internal_batch_modify([(UUID_DOMAIN_INFO, change)].into_iter())
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        server
            .read()
            .await
            .unwrap()
            .domain_info()
            .branding()
            .state(),
        "ready"
    );
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn test_branding_schema_absent(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert!(check_schema(&tx).is_err());
    assert!(tx
        .internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(
                Attribute::DomainUiBranding,
                Value::PrivateBinary(READY.to_vec()),
            )
        )
        .is_err());
}
