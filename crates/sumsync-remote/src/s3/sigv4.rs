//! Minimal pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signer for S3 `CopyObject`
//! (with signed `x-amz-copy-source-if-match`) and single-`GET` streaming `GetObject` (with
//! signed `If-Match` / `Range`) (`docs/specs/remote.md` §8.4.3, Invariant **I12**).
//!
//! `opendal 0.57.0`'s `S3Core::s3_copy_object` does not emit `x-amz-copy-source-if-match`, and
//! injecting any `x-amz-*` header post-signing causes `403 SignatureDoesNotMatch`. Signing
//! `CopyObject` and streaming `GetObject` directly here uses `sha2` (zero extra crypto crates,
//! zero OpenSSL / `aws-lc-sys`).

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::{AUTHORIZATION, HOST, IF_MATCH, IF_NONE_MATCH, RANGE};
use http::{HeaderName, HeaderValue, Method, Request};
use opendal::Buffer;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// SHA-256 hex digest of an empty HTTP request body.
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

static HDR_X_AMZ_DATE: HeaderName = HeaderName::from_static("x-amz-date");
static HDR_X_AMZ_CONTENT_SHA256: HeaderName = HeaderName::from_static("x-amz-content-sha256");
static HDR_X_AMZ_COPY_SOURCE: HeaderName = HeaderName::from_static("x-amz-copy-source");
static HDR_X_AMZ_COPY_SOURCE_IF_MATCH: HeaderName =
    HeaderName::from_static("x-amz-copy-source-if-match");

/// Parameters for building and signing an S3 `CopyObject` HTTP `PUT` request.
pub(crate) struct SignedCopyObjectParams<'a> {
    pub endpoint_url: Option<&'a str>,
    pub region: &'a str,
    pub bucket: &'a str,
    pub path_style: bool,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a SecretString,
    /// Bucket-root-relative source key (no leading `/`).
    pub from_key: &'a str,
    /// Bucket-root-relative destination key (no leading `/`).
    pub to_key: &'a str,
    /// Optional strong `ETag` of the source object (`x-amz-copy-source-if-match`).
    pub copy_source_if_match: Option<&'a str>,
    /// Optional strong `ETag` of an existing destination object (`If-Match`).
    pub dest_if_match: Option<&'a str>,
    /// When `true`, sends `If-None-Match: *` so copy fails with `412` if destination exists.
    pub dest_if_not_exists: bool,
}

/// Parameters for building and signing an S3 `GetObject` HTTP `GET` request.
pub(crate) struct SignedGetObjectParams<'a> {
    pub endpoint_url: Option<&'a str>,
    pub region: &'a str,
    pub bucket: &'a str,
    pub path_style: bool,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a SecretString,
    /// Bucket-root-relative object key (no leading `/`).
    pub key: &'a str,
    /// Optional strong `ETag` precondition (`If-Match`).
    pub if_match: Option<&'a str>,
    /// Optional byte range header value (e.g. `"bytes=1024-"`).
    pub range: Option<&'a str>,
}

/// Computes `x-amz-date` and the `Authorization` header value for an empty-body S3 request.
fn sign_s3_request(
    method: &str,
    canonical_uri: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &SecretString,
    mut canonical_headers: Vec<(String, String)>,
) -> Result<(String, HeaderValue), String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock before Unix epoch: {e}"))?
        .as_secs();
    let (amz_date, date_stamp) = format_amz_timestamps(now_secs);

    canonical_headers.push((
        "x-amz-content-sha256".to_owned(),
        EMPTY_SHA256_HEX.to_owned(),
    ));
    canonical_headers.push(("x-amz-date".to_owned(), amz_date.clone()));
    canonical_headers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers_str = String::new();
    let mut signed_headers_list = Vec::with_capacity(canonical_headers.len());
    for (k, v) in &canonical_headers {
        let _ = writeln!(canonical_headers_str, "{k}:{v}");
        signed_headers_list.push(k.as_str());
    }
    let signed_headers = signed_headers_list.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers_str}\n{signed_headers}\n{EMPTY_SHA256_HEX}"
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let secret_key = Zeroizing::new(format!("AWS4{}", secret_access_key.expose_secret()));
    let k_date = hmac_sha256(secret_key.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&*k_date, region.as_bytes());
    let k_service = hmac_sha256(&*k_region, b"s3");
    let k_signing = hmac_sha256(&*k_service, b"aws4_request");
    let signature = hex_lower(&*hmac_sha256(&*k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let mut auth_header = HeaderValue::from_str(&authorization)
        .map_err(|e| format!("invalid authorization header: {e}"))?;
    auth_header.set_sensitive(true);
    Ok((amz_date, auth_header))
}

/// Builds and SigV4-signs an S3 `GetObject` `GET` request.
pub(crate) fn build_signed_get_object_request(
    params: &SignedGetObjectParams<'_>,
) -> Result<Request<Buffer>, String> {
    let (scheme, host_port, canonical_uri) = resolve_target_url(
        params.endpoint_url,
        params.region,
        params.bucket,
        params.path_style,
        params.key,
    )?;
    let full_url = format!("{scheme}://{host_port}{canonical_uri}");

    let mut canonical_headers: Vec<(String, String)> = vec![("host".to_owned(), host_port)];
    if let Some(etag) = params.if_match {
        canonical_headers.push(("if-match".to_owned(), etag.trim().to_owned()));
    }
    if let Some(range) = params.range {
        canonical_headers.push(("range".to_owned(), range.trim().to_owned()));
    }

    let (amz_date, auth_header) = sign_s3_request(
        "GET",
        &canonical_uri,
        params.region,
        params.access_key_id,
        params.secret_access_key,
        canonical_headers,
    )?;

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(&full_url)
        .header(
            HDR_X_AMZ_CONTENT_SHA256.clone(),
            HeaderValue::from_static(EMPTY_SHA256_HEX),
        )
        .header(
            HDR_X_AMZ_DATE.clone(),
            HeaderValue::from_str(&amz_date).map_err(|e| format!("invalid amz date: {e}"))?,
        )
        .header(AUTHORIZATION, auth_header);

    if let Some(etag) = params.if_match {
        builder = builder.header(
            IF_MATCH,
            HeaderValue::from_str(etag.trim())
                .map_err(|e| format!("invalid if-match header: {e}"))?,
        );
    }
    if let Some(range) = params.range {
        builder = builder.header(
            RANGE,
            HeaderValue::from_str(range.trim())
                .map_err(|e| format!("invalid range header: {e}"))?,
        );
    }

    // Do NOT attach an explicit `Host` header: `reqwest` derives `Host` from the request URI
    // automatically and avoids HTTP/2 `PROTOCOL_ERROR` rejections.
    let _ = HOST;

    builder
        .body(Buffer::new())
        .map_err(|e| format!("failed to build signed GetObject request: {e}"))
}

/// Builds and SigV4-signs an S3 `CopyObject` `PUT` request.
pub(crate) fn build_signed_copy_object_request(
    params: &SignedCopyObjectParams<'_>,
) -> Result<Request<Buffer>, String> {
    let (scheme, host_port, canonical_uri) = resolve_target_url(
        params.endpoint_url,
        params.region,
        params.bucket,
        params.path_style,
        params.to_key,
    )?;
    let full_url = format!("{scheme}://{host_port}{canonical_uri}");
    let copy_source = format!("/{}/{}", params.bucket, encode_s3_path(params.from_key));

    let mut canonical_headers: Vec<(String, String)> = vec![
        ("host".to_owned(), host_port),
        ("x-amz-copy-source".to_owned(), copy_source.clone()),
    ];
    if let Some(src_etag) = params.copy_source_if_match {
        canonical_headers.push((
            "x-amz-copy-source-if-match".to_owned(),
            src_etag.trim().to_owned(),
        ));
    }
    if params.dest_if_not_exists {
        canonical_headers.push(("if-none-match".to_owned(), "*".to_owned()));
    } else if let Some(dst_etag) = params.dest_if_match {
        canonical_headers.push(("if-match".to_owned(), dst_etag.trim().to_owned()));
    }

    let (amz_date, auth_header) = sign_s3_request(
        "PUT",
        &canonical_uri,
        params.region,
        params.access_key_id,
        params.secret_access_key,
        canonical_headers,
    )?;

    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri(&full_url)
        .header(
            HDR_X_AMZ_CONTENT_SHA256.clone(),
            HeaderValue::from_static(EMPTY_SHA256_HEX),
        )
        .header(
            HDR_X_AMZ_COPY_SOURCE.clone(),
            HeaderValue::from_str(&copy_source).map_err(|e| format!("invalid copy source: {e}"))?,
        )
        .header(
            HDR_X_AMZ_DATE.clone(),
            HeaderValue::from_str(&amz_date).map_err(|e| format!("invalid amz date: {e}"))?,
        )
        .header(AUTHORIZATION, auth_header);

    if let Some(src_etag) = params.copy_source_if_match {
        builder = builder.header(
            HDR_X_AMZ_COPY_SOURCE_IF_MATCH.clone(),
            HeaderValue::from_str(src_etag.trim())
                .map_err(|e| format!("invalid copy-source-if-match header: {e}"))?,
        );
    }
    if params.dest_if_not_exists {
        builder = builder.header(IF_NONE_MATCH, HeaderValue::from_static("*"));
    } else if let Some(dst_etag) = params.dest_if_match {
        builder = builder.header(
            IF_MATCH,
            HeaderValue::from_str(dst_etag.trim())
                .map_err(|e| format!("invalid if-match header: {e}"))?,
        );
    }

    // Do NOT attach an explicit `Host` header: `reqwest` derives `Host` from the request URI
    // automatically and avoids HTTP/2 `PROTOCOL_ERROR` rejections.
    let _ = HOST;

    builder
        .body(Buffer::new())
        .map_err(|e| format!("failed to build signed CopyObject request: {e}"))
}

fn resolve_target_url(
    endpoint_url: Option<&str>,
    region: &str,
    bucket: &str,
    path_style: bool,
    key: &str,
) -> Result<(String, String, String), String> {
    let encoded_key = encode_s3_path(key);
    let Some(endpoint) = endpoint_url else {
        return if path_style {
            Ok((
                "https".to_owned(),
                format!("s3.{region}.amazonaws.com"),
                format!("/{bucket}/{encoded_key}"),
            ))
        } else {
            Ok((
                "https".to_owned(),
                format!("{bucket}.s3.{region}.amazonaws.com"),
                format!("/{encoded_key}"),
            ))
        };
    };

    let trimmed = endpoint.trim_end_matches('/');
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(format!("invalid S3 endpoint URL '{endpoint}'"));
    };
    let (authority, base_path) = rest
        .find('/')
        .map_or((rest, ""), |idx| (&rest[..idx], &rest[idx..]));
    let scheme_lower = scheme.to_ascii_lowercase();
    let norm_authority = normalize_authority_for_sigv4(&scheme_lower, authority);
    let base_prefix = base_path.trim_end_matches('/');

    if path_style {
        Ok((
            scheme_lower,
            norm_authority,
            format!("{base_prefix}/{bucket}/{encoded_key}"),
        ))
    } else {
        Ok((
            scheme_lower,
            format!("{bucket}.{norm_authority}"),
            format!("{base_prefix}/{encoded_key}"),
        ))
    }
}

/// Lowercases host and strips explicit default ports (`:443` for `https`, `:80` for `http`) so the
/// signed `SigV4` canonical `host` header matches what `reqwest` emits on the wire.
fn normalize_authority_for_sigv4(scheme_lower: &str, authority: &str) -> String {
    let lower = authority.to_ascii_lowercase();
    let (host, port) = if let Some(after_bracket) = lower.strip_prefix('[') {
        if let Some((ipv6, rest)) = after_bracket.split_once(']') {
            if let Some(p) = rest.strip_prefix(':') {
                (format!("[{ipv6}]"), Some(p))
            } else {
                (lower.clone(), None)
            }
        } else {
            (lower.clone(), None)
        }
    } else if let Some((h, p)) = lower.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (lower.clone(), None)
    };
    let is_default_port = matches!(
        (scheme_lower, port),
        ("https", Some("443")) | ("http", Some("80"))
    );
    if is_default_port { host } else { lower }
}

/// RFC 3986 URI encoding preserving `/` path separators (per AWS `SigV4` S3 spec).
pub(crate) fn encode_s3_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_hash = Zeroizing::new(inner.finalize());

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(*inner_hash);
    let outer_hash = outer.finalize();

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&outer_hash);
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn format_amz_timestamps(secs: u64) -> (String, String) {
    let days = (secs / 86_400).cast_signed();
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_vector_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_lower(&*mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn resolve_target_url_lowercases_host_and_strips_default_ports() {
        let (s, h, p) = resolve_target_url(
            Some("HTTPS://S3.Example.COM:443/prefix"),
            "us-east-1",
            "my-bucket",
            true,
            "a/b.txt",
        )
        .unwrap();
        assert_eq!(s, "https");
        assert_eq!(h, "s3.example.com");
        assert_eq!(p, "/prefix/my-bucket/a/b.txt");

        let (s2, h2, p2) = resolve_target_url(
            Some("http://LOCALHOST:80"),
            "us-east-1",
            "my-bucket",
            true,
            "k.txt",
        )
        .unwrap();
        assert_eq!(s2, "http");
        assert_eq!(h2, "localhost");
        assert_eq!(p2, "/my-bucket/k.txt");

        // Non-default port MUST be preserved.
        let (_, h3, _) = resolve_target_url(
            Some("https://MINIO.Example.COM:9000"),
            "us-east-1",
            "my-bucket",
            true,
            "k.txt",
        )
        .unwrap();
        assert_eq!(h3, "minio.example.com:9000");

        // IPv6 bracketed default port stripped, non-default kept.
        let (_, h4, _) = resolve_target_url(
            Some("http://[::1]:80"),
            "us-east-1",
            "my-bucket",
            true,
            "k.txt",
        )
        .unwrap();
        assert_eq!(h4, "[::1]");
        let (_, h5, _) = resolve_target_url(
            Some("https://[::1]:8443"),
            "us-east-1",
            "my-bucket",
            true,
            "k.txt",
        )
        .unwrap();
        assert_eq!(h5, "[::1]:8443");
    }

    #[test]
    fn signed_copy_object_includes_copy_source_if_match_in_signed_headers() {
        let secret = SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());
        let req = build_signed_copy_object_request(&SignedCopyObjectParams {
            endpoint_url: Some("http://127.0.0.1:9000"),
            region: "us-east-1",
            bucket: "my-bucket",
            path_style: true,
            access_key_id: "AKIAEXAMPLE",
            secret_access_key: &secret,
            from_key: "dir/src file.txt",
            to_key: "dir/dst.txt",
            copy_source_if_match: Some("\"abc-1\""),
            dest_if_match: None,
            dest_if_not_exists: true,
        })
        .expect("build signed copy request");

        assert_eq!(
            req.headers()
                .get("x-amz-copy-source-if-match")
                .and_then(|v| v.to_str().ok()),
            Some("\"abc-1\"")
        );
        assert_eq!(
            req.headers()
                .get("if-none-match")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        let auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("authorization header");
        assert!(auth.contains("x-amz-copy-source-if-match"));
        assert!(auth.contains("x-amz-copy-source"));
        assert!(auth.contains("if-none-match"));
    }

    #[test]
    fn signed_get_object_includes_if_match_and_range_in_signed_headers() {
        let secret = SecretString::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());
        let req = build_signed_get_object_request(&SignedGetObjectParams {
            endpoint_url: Some("http://127.0.0.1:9000"),
            region: "us-east-1",
            bucket: "my-bucket",
            path_style: true,
            access_key_id: "AKIAEXAMPLE",
            secret_access_key: &secret,
            key: "dir/big file.bin",
            if_match: Some("\"abc-1\""),
            range: Some("bytes=1024-"),
        })
        .expect("build signed get request");

        assert_eq!(req.method(), Method::GET);
        assert_eq!(
            req.headers().get(IF_MATCH).and_then(|v| v.to_str().ok()),
            Some("\"abc-1\"")
        );
        assert_eq!(
            req.headers().get(RANGE).and_then(|v| v.to_str().ok()),
            Some("bytes=1024-")
        );
        assert!(req.headers().get(HOST).is_none());
        let auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("authorization header");
        assert!(auth.contains("if-match"));
        assert!(auth.contains("range"));
        assert!(auth.contains("x-amz-content-sha256"));
        assert!(auth.contains("x-amz-date"));
    }
}
