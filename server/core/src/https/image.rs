//! Shared helpers for image upload endpoints.

use kanidm_proto::constants::VALID_IMAGE_UPLOAD_CONTENT_TYPES;
use kanidm_proto::internal::{ImageType, ImageValue};
use kanidmd_lib::prelude::*;

/// Read the first file field of a multipart form as an [ImageValue].
///
/// Returns `Ok(None)` if the form has no file field. Problems with the upload
/// itself (an unsupported or missing content type, a broken form) are returned
/// as [OperationError::InvalidAttribute] so the reason reaches the caller.
///
/// This only checks the declared content type. The image contents are
/// validated later, in `handle_image_update`.
pub(crate) async fn image_from_multipart(
    mut multipart: axum::extract::Multipart,
) -> Result<Option<ImageValue>, OperationError> {
    while let Some(field) = multipart.next_field().await.map_err(|err| {
        debug!(?err, "Failed to read multipart field");
        OperationError::InvalidAttribute(format!("Invalid multipart upload: {err}"))
    })? {
        let Some(filename) = field.file_name().map(str::to_string) else {
            continue;
        };

        let content_type = field.content_type().map(str::to_string).ok_or_else(|| {
            OperationError::InvalidAttribute(
                "The uploaded image has no content type".to_string(),
            )
        })?;

        if !VALID_IMAGE_UPLOAD_CONTENT_TYPES.contains(&content_type.as_str()) {
            return Err(OperationError::InvalidAttribute(format!(
                "Unsupported image content type '{content_type}', expected one of: {}",
                VALID_IMAGE_UPLOAD_CONTENT_TYPES.join(", ")
            )));
        }

        let filetype =
            ImageType::try_from_content_type(&content_type).map_err(OperationError::InvalidAttribute)?;

        let contents = field.bytes().await.map_err(|err| {
            debug!(?err, "Failed to read uploaded image");
            OperationError::InvalidAttribute(format!("Failed to read uploaded image: {err}"))
        })?;

        return Ok(Some(ImageValue {
            filename,
            filetype,
            contents: contents.to_vec(),
        }));
    }

    Ok(None)
}
