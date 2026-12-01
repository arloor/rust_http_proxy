//! Bounded response transforms. Unsupported responses are replayed byte-for-byte, including trailers.
use std::{io, time::Duration};

use futures_util::{StreamExt, stream};
use http::{HeaderMap, Method, Request, Response, header};
use http_body_util::{BodyExt, BodyStream, StreamBody, combinators::BoxBody};
use hyper::body::{Bytes, Frame};

use super::capture::{DecoderPipeline, is_human_readable_media_type};
use crate::{
    mitm_rules::{BodyEdit, BodyOperation, HeaderEdit, apply_headers},
    proxy::http::full_body,
};

const BODY_LIMIT: usize = 4 * 1024 * 1024;
const BUFFER_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn prepare_request<B>(req: &mut Request<B>, edits: &[BodyEdit]) {
    if edits.iter().any(|edit| edit.enabled) && matches!(*req.method(), Method::GET | Method::HEAD) {
        // A 304 has no representation to transform. Do not change conditional write semantics.
        req.headers_mut().remove(header::IF_NONE_MATCH);
        req.headers_mut().remove(header::IF_MODIFIED_SINCE);
    }
}

pub(super) async fn rewrite_response(
    mut response: Response<BoxBody<Bytes, io::Error>>, header_edits: &[HeaderEdit], edits: &[BodyEdit], head: bool,
) -> io::Result<(Response<BoxBody<Bytes, io::Error>>, Option<String>)> {
    if !edits.iter().any(|edit| edit.enabled) {
        apply_headers(response.headers_mut(), header_edits);
        return Ok((response, None));
    }
    let skip = if head || response.status().is_informational() || matches!(response.status().as_u16(), 204 | 205 | 304)
    {
        Some("response has no body")
    } else if response.status() == http::StatusCode::PARTIAL_CONTENT
        || response.headers().contains_key(header::CONTENT_RANGE)
    {
        Some("partial response")
    } else if !editable_content_type(response.headers()) {
        Some("requires a UTF-8 text response; streaming content is excluded")
    } else if response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n > BODY_LIMIT as u64)
    {
        Some("body exceeds 4 MiB")
    } else {
        None
    };
    let encodings = response
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .map(|v| v.to_str().unwrap_or("unsupported"))
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("identity"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    // Decode using the upstream metadata, then apply configured headers. Representation
    // metadata is normalized last when a rewrite actually changes the payload.
    apply_headers(response.headers_mut(), header_edits);
    if let Some(reason) = skip {
        return Ok((response, Some(format!("body rewrite skipped: {reason}"))));
    }
    let mut decoder = match DecoderPipeline::new(&encodings) {
        Ok(decoder) => decoder,
        Err(_) => return Ok((response, Some("body rewrite skipped: unsupported content encoding".into()))),
    };
    let (mut parts, mut body) = response.into_parts();
    let mut frames = Vec::new();
    let mut encoded_len = 0usize;
    let mut decoded = Vec::new();
    let deadline = tokio::time::Instant::now() + BUFFER_TIMEOUT;
    let mut skip_reason = None;
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(frame)) => frame?,
            Ok(None) => break,
            Err(_) => {
                skip_reason = Some("buffering exceeded 10 seconds");
                break;
            }
        };
        if let Some(data) = frame.data_ref() {
            encoded_len = encoded_len.saturating_add(data.len());
            if encoded_len > BODY_LIMIT {
                skip_reason = Some("encoded body exceeds 4 MiB");
            } else {
                match decoder.decode_chunk(data, BODY_LIMIT + 1 - decoded.len()) {
                    Ok((bytes, truncated)) => {
                        decoded.extend_from_slice(&bytes);
                        if truncated || decoded.len() > BODY_LIMIT {
                            skip_reason = Some("decoded body exceeds 4 MiB");
                        }
                    }
                    Err(_) => skip_reason = Some("content decoding failed"),
                }
            }
        }
        frames.push(frame);
        if frames.len() >= 4096 {
            skip_reason = Some("too many body frames");
        }
        if skip_reason.is_some() {
            break;
        }
    }
    if skip_reason.is_none() {
        match decoder.finish(BODY_LIMIT + 1 - decoded.len()) {
            Ok((bytes, truncated)) => {
                decoded.extend_from_slice(&bytes);
                if truncated || decoded.len() > BODY_LIMIT {
                    skip_reason = Some("decoded body exceeds 4 MiB");
                }
            }
            Err(_) => skip_reason = Some("content decoding failed"),
        }
    }
    let rewritten = if skip_reason.is_none() {
        match std::str::from_utf8(&decoded) {
            Ok(text) => match apply_edits(text, edits) {
                Some(text) => Some(text),
                None => {
                    skip_reason = Some("rewritten body exceeds 4 MiB");
                    None
                }
            },
            Err(_) => {
                skip_reason = Some("body is not valid UTF-8");
                None
            }
        }
    } else {
        None
    };
    if let Some(text) = rewritten.filter(|text| text.as_bytes() != decoded) {
        // The representation changed: framing, validators and integrity metadata are now stale.
        for name in [
            "content-encoding",
            "content-length",
            "transfer-encoding",
            "trailer",
            "etag",
            "last-modified",
            "content-md5",
            "digest",
            "content-digest",
            "repr-digest",
            "accept-ranges",
        ] {
            parts.headers.remove(name);
        }
        parts.headers.insert(header::CONTENT_LENGTH, text.len().into());
        parts
            .headers
            .insert(header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
        return Ok((Response::from_parts(parts, full_body(text)), Some("response body rewritten".into())));
    }
    // A timeout/limit/no-match must not truncate the original response or discard its trailers.
    let replay = BodyExt::boxed(StreamBody::new(
        stream::iter(frames.into_iter().map(Ok::<Frame<Bytes>, io::Error>)).chain(BodyStream::new(body)),
    ));
    Ok((
        Response::from_parts(parts, replay),
        Some(match skip_reason {
            Some(reason) => format!("body rewrite skipped: {reason}"),
            None => "body rewrite: no change".into(),
        }),
    ))
}

fn editable_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let content_type = content_type.to_ascii_lowercase();
    let mut parts = content_type.split(';');
    let media_type = parts.next().unwrap_or_default().trim();
    if !is_human_readable_media_type(media_type) || media_type == "text/event-stream" {
        return false;
    }
    parts.all(|parameter| match parameter.trim().split_once('=') {
        Some((name, value)) if name.trim() == "charset" => {
            matches!(value.trim().trim_matches('"'), "utf-8" | "utf8" | "us-ascii")
        }
        _ => true,
    })
}

fn apply_edits(text: &str, edits: &[BodyEdit]) -> Option<String> {
    let mut text = text.to_owned();
    for edit in edits.iter().filter(|edit| edit.enabled) {
        let replacement = match edit.op {
            BodyOperation::Replace => edit.value.clone(),
            BodyOperation::InsertBefore => format!("{}{}", edit.value, edit.find),
            BodyOperation::InsertAfter => format!("{}{}", edit.find, edit.value),
            BodyOperation::Prepend | BodyOperation::Append => {
                if text.len().checked_add(edit.value.len())? > BODY_LIMIT {
                    return None;
                }
                if edit.op == BodyOperation::Prepend {
                    text.insert_str(0, &edit.value);
                } else {
                    text.push_str(&edit.value);
                }
                continue;
            }
        };
        if edit.find.is_empty() {
            continue;
        } // Persisted inputs are validated, but never expand empty anchors.
        let count = if edit.all {
            text.matches(&edit.find).count()
        } else {
            usize::from(text.contains(&edit.find))
        };
        let new_len = text
            .len()
            .checked_sub(count.checked_mul(edit.find.len())?)?
            .checked_add(count.checked_mul(replacement.len())?)?;
        if new_len > BODY_LIMIT {
            return None;
        }
        text = text.replacen(&edit.find, &replacement, count);
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn edit(op: BodyOperation, find: &str, value: &str, all: bool) -> BodyEdit {
        BodyEdit {
            enabled: true,
            op,
            find: find.into(),
            value: value.into(),
            all,
        }
    }

    #[test]
    fn literal_operations_preserve_anchors_and_order() {
        let edits = [
            edit(BodyOperation::InsertAfter, "<head>", "脚本$1", false),
            edit(BodyOperation::Replace, "x", "y", true),
            edit(BodyOperation::InsertBefore, "y", "!", false),
            edit(BodyOperation::Prepend, "", "[", false),
            edit(BodyOperation::Append, "", "]", false),
        ];
        assert_eq!(apply_edits("<head>xx", &edits).as_deref(), Some("[<head>脚本$1!yy]"));
        assert_eq!(apply_edits("xx", &[edit(BodyOperation::Replace, "x", "", false)]).as_deref(), Some("x"));
        let mut disabled = edit(BodyOperation::Append, "", "ignored", false);
        disabled.enabled = false;
        assert_eq!(apply_edits("x", &[disabled]).as_deref(), Some("x"));
        assert!(apply_edits(&"x".repeat(BODY_LIMIT), &[edit(BodyOperation::Replace, "x", "xx", true)]).is_none());
    }

    #[tokio::test]
    async fn compressed_html_preserves_status_cookies_and_csp() -> Result<(), crate::DynError> {
        let text = b"<!doctype html><head></head><body>ok</body>";
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(text)?;
        let gzip = gzip.finish()?;
        let mut deflate = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        deflate.write_all(text)?;
        let mut br = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut br, 4096, 3, 22);
            writer.write_all(text)?;
        }
        let mut stacked = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut stacked, 4096, 3, 22);
            writer.write_all(&gzip)?;
        }
        for (encoding, payload) in [
            ("gzip", gzip),
            ("deflate", deflate.finish()?),
            ("br", br),
            ("zstd", zstd::stream::encode_all(text.as_slice(), 1)?),
            ("gzip, br", stacked),
            ("identity", text.to_vec()),
        ] {
            let response = Response::builder()
                .status(201)
                .header("content-type", "text/html; charset=utf-8")
                .header("content-encoding", encoding)
                .header("content-length", payload.len())
                .header("etag", "old")
                .header("last-modified", "old")
                .header("content-digest", "old")
                .header("cache-control", "public, max-age=3600")
                .header("set-cookie", "session=test; Secure")
                .header("set-cookie", "another=test; Secure")
                .header("content-security-policy", "script-src 'self'")
                .body(full_body(payload))?;
            let (response, note) = rewrite_response(
                response,
                &serde_json::from_value::<Vec<HeaderEdit>>(serde_json::json!([
                    {"op":"set","name":"content-encoding","value":"incorrect"},
                    {"op":"set","name":"etag","value":"stale"},
                    {"op":"set","name":"cache-control","value":"public"}
                ]))?,
                &[edit(
                    BodyOperation::InsertAfter,
                    "<head>",
                    "<script>patch()</script>",
                    false,
                )],
                false,
            )
            .await?;
            assert_eq!(response.status(), 201);
            assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
            assert_eq!(response.headers()["content-security-policy"], "script-src 'self'");
            assert!(!response.headers().contains_key("content-encoding"));
            assert!(!response.headers().contains_key("etag"));
            assert!(!response.headers().contains_key("content-digest"));
            assert_eq!(response.headers()["cache-control"], "no-store");
            let len = response.headers()["content-length"].to_str()?.parse::<usize>()?;
            let body = response.into_body().collect().await?.to_bytes();
            assert_eq!(body.len(), len);
            assert_eq!(body, "<!doctype html><head><script>patch()</script></head><body>ok</body>");
            assert_eq!(note.as_deref(), Some("response body rewritten"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn no_match_preserves_compressed_bytes_and_trailers() -> Result<(), crate::DynError> {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(b"unchanged")?;
        let gzip = gzip.finish()?;
        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", http::HeaderValue::from_static("original"));
        let frames = vec![
            Ok::<_, io::Error>(Frame::data(Bytes::from(gzip.clone()))),
            Ok(Frame::trailers(trailers.clone())),
        ];
        let response = Response::builder()
            .header("content-type", "text/plain")
            .header("content-encoding", "gzip")
            .header("etag", "keep")
            .body(BodyExt::boxed(StreamBody::new(stream::iter(frames))))?;
        let (response, _) =
            rewrite_response(response, &[], &[edit(BodyOperation::Replace, "missing", "new", true)], false).await?;
        assert_eq!(response.headers()["content-encoding"], "gzip");
        assert_eq!(response.headers()["etag"], "keep");
        let collected = response.into_body().collect().await?;
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes(), gzip);
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_or_oversized_bodies_are_passed_through() -> Result<(), crate::DynError> {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&vec![b'x'; BODY_LIMIT + 1])?;
        let edits = [edit(BodyOperation::Append, "", "changed", false)];
        for (mime, encoding, status, head, bytes) in [
            ("image/png", "identity", 200, false, vec![0, 255]),
            ("text/plain", "identity", 200, false, vec![255]),
            ("text/html; charset=gbk", "identity", 200, false, b"old".to_vec()),
            ("text/event-stream", "identity", 200, false, b"data: old\n\n".to_vec()),
            ("text/plain", "identity", 206, false, b"partial".to_vec()),
            ("text/plain", "identity", 200, true, vec![]),
            ("text/plain", "identity", 304, false, vec![]),
            ("text/plain", "unsupported", 200, false, b"raw".to_vec()),
            ("text/plain", "gzip", 200, false, b"invalid gzip".to_vec()),
            ("text/plain", "gzip", 200, false, gzip.finish()?),
            ("text/plain", "identity", 200, false, vec![b'x'; BODY_LIMIT + 1]),
        ] {
            let response = Response::builder()
                .status(status)
                .header("content-type", mime)
                .header("content-encoding", encoding)
                .header("etag", "keep")
                .body(full_body(bytes.clone()))?;
            let (response, note) = rewrite_response(response, &[], &edits, head).await?;
            assert_eq!(response.headers()["etag"], "keep");
            assert!(note.unwrap().contains("skipped"), "{mime}/{encoding}/{status}");
            assert_eq!(response.into_body().collect().await?.to_bytes(), bytes);
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn buffering_timeout_replays_prefix_and_rest_of_stream() -> Result<(), crate::DynError> {
        let delayed = stream::once(async {
            tokio::time::sleep(Duration::from_secs(11)).await;
            Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"tail")))
        });
        let frames = stream::iter([Ok(Frame::data(Bytes::from_static(b"prefix")))]).chain(Box::pin(delayed));
        let response = Response::builder()
            .header("content-type", "text/plain")
            .body(BodyExt::boxed(StreamBody::new(frames)))?;
        let (response, note) =
            rewrite_response(response, &[], &[edit(BodyOperation::Append, "", "changed", false)], false).await?;
        assert!(note.unwrap().contains("10 seconds"));
        assert_eq!(response.into_body().collect().await?.to_bytes(), "prefixtail");
        Ok(())
    }

    #[test]
    fn only_conditional_reads_are_adjusted() {
        for method in [Method::GET, Method::HEAD, Method::POST] {
            let mut request = Request::builder()
                .method(method.clone())
                .header("if-none-match", "old")
                .header("if-modified-since", "old")
                .header("range", "bytes=0-10")
                .body(())
                .unwrap();
            prepare_request(&mut request, &[edit(BodyOperation::Append, "", "x", false)]);
            assert_eq!(request.headers().contains_key("if-none-match"), method == Method::POST);
            assert!(request.headers().contains_key("range"));
        }
    }
}
