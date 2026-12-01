//! Local embedding provider and vector helpers (port of cortex.embeddings).

use std::time::Duration;

use serde_json::{json, Value};

use crate::config::{is_loopback_url, SemanticSearchConfig};

pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub const PROVIDERS: [&str; 1] = ["openai-compatible"];

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct EmbeddingError(pub String);

fn eerr(m: impl Into<String>) -> EmbeddingError {
    EmbeddingError(m.into())
}

pub trait EmbeddingProvider: Send + Sync {
    fn identity(&self) -> String;
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f64>>, EmbeddingError>;
}

pub struct OpenAICompatibleEmbeddings {
    pub base_url: String,
    pub model: String,
    pub dimensions: Option<i64>,
    client: reqwest::blocking::Client,
}

impl OpenAICompatibleEmbeddings {
    pub fn new(
        base_url: &str,
        model: &str,
        api_key: Option<&str>,
        dimensions: Option<i64>,
        timeout_seconds: f64,
    ) -> Result<Self, EmbeddingError> {
        if model.is_empty() {
            return Err(eerr("an embedding model is required"));
        }
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("Content-Type", "application/json".parse().unwrap());
        if let Some(k) = api_key.filter(|k| !k.is_empty()) {
            headers.insert(
                "Authorization",
                format!("Bearer {}", k).parse().map_err(|_| eerr("invalid embedding api key"))?,
            );
        }
        let mut b = reqwest::blocking::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs_f64(timeout_seconds.max(0.001)));
        if is_loopback_url(base_url) {
            b = b.no_proxy();
        }
        Ok(OpenAICompatibleEmbeddings {
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            dimensions,
            client: b.build().map_err(|e| eerr(e.to_string()))?,
        })
    }
}

impl EmbeddingProvider for OpenAICompatibleEmbeddings {
    fn identity(&self) -> String {
        format!("openai-compatible:{}", self.model)
    }

    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f64>>, EmbeddingError> {
        if texts.is_empty() {
            return Ok(vec![]);
        }
        let resp = self
            .client
            .post(format!("{}/embeddings", self.base_url))
            .json(&json!({"model": self.model, "input": texts}))
            .send()
            .map_err(|e| eerr(format!("embedding request failed: {}", http_error_name(&e))))?;
        let status = resp.status().as_u16();
        let body = resp.bytes().map_err(|e| eerr(format!("embedding request failed: {}", http_error_name(&e))))?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(eerr("embedding response exceeds size limit"));
        }
        if status != 200 {
            return Err(eerr(format!("embedding endpoint returned HTTP {}", status)));
        }
        let malformed = || eerr("embedding response is malformed");
        let payload: Value = serde_json::from_slice(&body).map_err(|_| malformed())?;
        let rows = payload.get("data").and_then(|d| d.as_array()).ok_or_else(malformed)?;
        let mut keyed = Vec::new();
        for row in rows {
            let obj = row.as_object().ok_or_else(malformed)?;
            let idx = match obj.get("index") {
                None => 0,
                Some(v) => v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())).ok_or_else(malformed)?,
            };
            let emb = obj.get("embedding").and_then(|e| e.as_array()).ok_or_else(malformed)?;
            let mut vec = Vec::with_capacity(emb.len());
            for x in emb {
                vec.push(match x {
                    Value::Number(n) => n.as_f64().ok_or_else(malformed)?,
                    Value::Bool(b) => *b as i64 as f64,
                    Value::String(s) => crate::pyfmt::py_strip(s).replace('_', "").parse::<f64>().map_err(|_| malformed())?,
                    _ => return Err(malformed()),
                });
            }
            keyed.push((idx, vec));
        }
        keyed.sort_by_key(|(i, _)| *i);
        let vectors = keyed.into_iter().map(|(_, v)| v).collect();
        validate_vectors(vectors, texts.len(), self.dimensions)
    }
}

fn http_error_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "ReadTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "HTTPError"
    }
}

pub fn validate_vectors(
    vectors: Vec<Vec<f64>>,
    expected_count: usize,
    dimensions: Option<i64>,
) -> Result<Vec<Vec<f64>>, EmbeddingError> {
    if vectors.len() != expected_count {
        return Err(eerr(format!(
            "embedding response has {} vectors for {} inputs",
            vectors.len(),
            expected_count
        )));
    }
    if vectors.is_empty() {
        return Ok(vectors);
    }
    let width = vectors[0].len();
    if width == 0 {
        return Err(eerr("embedding response contains an empty vector"));
    }
    if let Some(d) = dimensions {
        if width as i64 != d {
            return Err(eerr(format!("embedding dimension {} does not match configured {}", width, d)));
        }
    }
    for v in &vectors {
        if v.len() != width {
            return Err(eerr("embedding response mixes vector dimensions"));
        }
        if !v.iter().all(|x| x.is_finite()) {
            return Err(eerr("embedding response contains a non-finite value"));
        }
    }
    Ok(vectors)
}

pub fn build_embedding_provider(
    cfg: &SemanticSearchConfig,
) -> Result<Option<Box<dyn EmbeddingProvider>>, EmbeddingError> {
    if !cfg.enabled {
        return Ok(None);
    }
    let api_key = cfg.api_key.clone().or_else(|| cfg.api_key_env.as_ref().and_then(|e| std::env::var(e).ok()));
    Ok(Some(Box::new(OpenAICompatibleEmbeddings::new(
        &cfg.base_url,
        &cfg.model,
        api_key.as_deref(),
        cfg.dimensions,
        cfg.timeout_seconds,
    )?)))
}

/// Correctly rounded sum (Python's `math.fsum`, Shewchuk's algorithm).
pub fn fsum(values: impl IntoIterator<Item = f64>) -> f64 {
    let mut partials: Vec<f64> = Vec::new();
    for mut x in values {
        let mut i = 0;
        for j in 0..partials.len() {
            let mut y = partials[j];
            if x.abs() < y.abs() {
                std::mem::swap(&mut x, &mut y);
            }
            let hi = x + y;
            let lo = y - (hi - x);
            if lo != 0.0 {
                partials[i] = lo;
                i += 1;
            }
            x = hi;
        }
        partials.truncate(i);
        partials.push(x);
    }
    // Sum partials from the top, with the half-way correction CPython applies.
    let mut n = partials.len();
    if n == 0 {
        return 0.0;
    }
    n -= 1;
    let mut hi = partials[n];
    let mut lo = 0.0;
    while n > 0 {
        let x = hi;
        n -= 1;
        let y = partials[n];
        hi = x + y;
        let yr = hi - x;
        lo = y - yr;
        if lo != 0.0 {
            break;
        }
    }
    if n > 0 && ((lo < 0.0 && partials[n - 1] < 0.0) || (lo > 0.0 && partials[n - 1] > 0.0)) {
        let y = lo * 2.0;
        let x = hi + y;
        let yr = x - hi;
        if y == yr {
            hi = x;
        }
    }
    hi
}

/// L2-normalize and pack as little-endian float32.
pub fn pack_normalized(vector: &[f64]) -> Result<Vec<u8>, EmbeddingError> {
    let norm = fsum(vector.iter().map(|x| x * x)).sqrt();
    if norm == 0.0 || !norm.is_finite() {
        return Err(eerr("cannot normalize a zero or non-finite vector"));
    }
    let mut out = Vec::with_capacity(vector.len() * 4);
    for x in vector {
        out.extend_from_slice(&((x / norm) as f32).to_le_bytes());
    }
    Ok(out)
}

pub fn unpack(blob: &[u8]) -> Vec<f64> {
    blob.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]) as f64).collect()
}

/// Dot product of float32-valued vectors: products are exact in f64, so a
/// correctly rounded sum matches Python's extended-precision `math.sumprod`.
pub fn dot(a: &[f64], b: &[f64]) -> f64 {
    fsum(a.iter().zip(b).map(|(x, y)| x * y))
}

pub fn normalized(vector: &[f64]) -> Result<Vec<f64>, EmbeddingError> {
    Ok(unpack(&pack_normalized(vector)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vectors() {
        assert_eq!(fsum([0.1; 10]), 1.0);
        assert_eq!(fsum([1e100, 1.0, -1e100, 1e-100, 1e50, -1.0, -1e50]), 1e-100);
        let v = normalized(&[3.0, 4.0]).unwrap();
        assert_eq!(v, vec![0.6000000238418579, 0.800000011920929]);
        assert!(pack_normalized(&[0.0, 0.0]).is_err());
        assert!(validate_vectors(vec![vec![1.0], vec![1.0, 2.0]], 2, None).is_err());
    }
}
