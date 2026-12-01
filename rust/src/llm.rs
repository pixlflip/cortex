//! LLM provider layer (port of cortex.llm): a thin synchronous
//! `complete(system, prompt)` interface behind `semantic_search`.

use std::time::Duration;

use serde_json::{json, Value};

use crate::config::LLMConfig;
use crate::yaml::Yaml;

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct LLMError(pub String);

#[derive(Debug, Clone, PartialEq)]
pub struct LLMResult {
    pub text: String,
    pub model: String,
}

pub trait LLMProvider: Send + Sync {
    fn complete(&self, system: &str, prompt: &str, max_tokens: i64) -> Result<LLMResult, LLMError>;
}

pub fn default_model(provider: &str) -> &'static str {
    match provider {
        "openrouter" => "anthropic/claude-sonnet-4.6",
        "anthropic" => "claude-sonnet-4-6",
        _ => "",
    }
}

pub fn default_base_url(provider: &str) -> &'static str {
    match provider {
        "openrouter" => "https://openrouter.ai/api/v1",
        "openai" => "https://api.openai.com/v1",
        "ollama" => "http://localhost:11434/v1",
        _ => "",
    }
}

fn client(timeout: u64, url: &str) -> Result<reqwest::blocking::Client, LLMError> {
    let mut b = reqwest::blocking::Client::builder().timeout(Duration::from_secs(timeout));
    if let Ok(u) = reqwest::Url::parse(url) {
        if matches!(u.host_str(), Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")) {
            b = b.no_proxy();
        }
    }
    b.build().map_err(|e| LLMError(format!("LLM request failed: {e}")))
}

pub struct OpenAICompatProvider {
    pub url: String,
    pub api_key: String,
    pub model: String,
    pub extra_headers: Vec<(String, String)>,
    client: reqwest::blocking::Client,
}

impl OpenAICompatProvider {
    pub fn new(base_url: &str, api_key: &str, model: &str, extra_headers: Vec<(String, String)>, timeout: u64) -> Result<Self, LLMError> {
        let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
        Ok(OpenAICompatProvider {
            client: client(timeout, &url)?,
            url,
            api_key: api_key.into(),
            model: model.into(),
            extra_headers,
        })
    }
}

fn truncate(s: &str, n: usize) -> String {
    crate::pyfmt::py_prefix(s, n).to_string()
}

impl LLMProvider for OpenAICompatProvider {
    fn complete(&self, system: &str, prompt: &str, max_tokens: i64) -> Result<LLMResult, LLMError> {
        let body = json!({
            "model": self.model,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        });
        let mut req = self
            .client
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Content-Type", "application/json")
            .header("HTTP-Referer", "https://github.com/pixlflip/cortex")
            .header("X-Title", "Cortex");
        for (k, v) in &self.extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req
            .body(crate::pyfmt::dumps(&body))
            .send()
            .map_err(|e| LLMError(format!("LLM request failed: {e}")))?;
        let status = resp.status();
        let bytes = resp.bytes().map_err(|e| LLMError(format!("LLM request failed: {e}")))?;
        if !status.is_success() {
            let detail = String::from_utf8_lossy(&bytes);
            return Err(LLMError(format!("LLM request failed ({}): {}", status.as_u16(), truncate(&detail, 500))));
        }
        let data: Value = serde_json::from_slice(&bytes)
            .map_err(|e| LLMError(format!("LLM request failed: {e}")))?;
        let text = &data["choices"][0]["message"]["content"];
        if text.is_null() && data["choices"][0]["message"].get("content").is_none() {
            return Err(LLMError(format!("unexpected LLM response shape: {}", truncate(&data.to_string(), 300))));
        }
        Ok(LLMResult {
            text: text.as_str().unwrap_or("").to_string(),
            model: data.get("model").and_then(|m| m.as_str()).unwrap_or(&self.model).to_string(),
        })
    }
}

/// The Anthropic Messages API, called directly (the Python service used the SDK).
pub struct AnthropicProvider {
    pub url: String,
    pub api_key: String,
    pub model: String,
    client: reqwest::blocking::Client,
}

impl AnthropicProvider {
    pub fn new(api_key: &str, model: &str, base_url: Option<&str>) -> Result<Self, LLMError> {
        let base = base_url.filter(|b| !b.is_empty()).unwrap_or("https://api.anthropic.com");
        let url = format!("{}/v1/messages", base.trim_end_matches('/'));
        Ok(AnthropicProvider {
            client: client(600, &url)?,
            url,
            api_key: api_key.into(),
            model: if model.is_empty() { "claude-sonnet-4-6".into() } else { model.into() },
        })
    }
}

impl LLMProvider for AnthropicProvider {
    fn complete(&self, system: &str, prompt: &str, max_tokens: i64) -> Result<LLMResult, LLMError> {
        let body = json!({
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": prompt}],
        });
        let fail = |m: String| LLMError(format!("Anthropic request failed: {m}"));
        let resp = self
            .client
            .post(&self.url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .map_err(|e| fail(e.to_string()))?;
        let status = resp.status();
        let bytes = resp.bytes().map_err(|e| fail(e.to_string()))?;
        if !status.is_success() {
            return Err(fail(format!("Error code: {} - {}", status.as_u16(), String::from_utf8_lossy(&bytes))));
        }
        let data: Value = serde_json::from_slice(&bytes).map_err(|e| fail(e.to_string()))?;
        let text: String = data["content"]
            .as_array()
            .map(|blocks| {
                blocks
                    .iter()
                    .filter(|b| b["type"] == "text")
                    .filter_map(|b| b["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default();
        Ok(LLMResult { text, model: data["model"].as_str().unwrap_or(&self.model).to_string() })
    }
}

/// Construct the configured provider, or None when `provider: none`.
pub fn build_provider(cfg: &LLMConfig) -> Result<Option<Box<dyn LLMProvider>>, LLMError> {
    let provider = if cfg.provider.is_empty() { "none".to_string() } else { cfg.provider.to_lowercase() };
    if provider == "none" {
        return Ok(None);
    }
    let model = if cfg.model.is_empty() { default_model(&provider).to_string() } else { cfg.model.clone() };
    if ["openrouter", "openai", "ollama"].contains(&provider.as_str()) {
        let base_url = cfg.base_url.clone().filter(|b| !b.is_empty()).unwrap_or_else(|| default_base_url(&provider).into());
        let api_key = cfg
            .api_key
            .clone()
            .filter(|k| !k.is_empty())
            .or_else(|| (provider == "ollama").then(|| "ollama".to_string()));
        let Some(api_key) = api_key else {
            return Err(LLMError(format!(
                "llm.provider '{provider}' requires an API key; set llm.api_key_env to an env var holding it."
            )));
        };
        if model.is_empty() {
            return Err(LLMError(format!("llm.provider '{provider}' requires llm.model to be set.")));
        }
        let mut headers = vec![];
        if let Some(Yaml::Map(h)) = cfg.options.get("headers") {
            for (k, v) in h {
                headers.push((k.py_str(), v.py_str()));
            }
        }
        let timeout = match cfg.options.get("timeout") {
            Some(Yaml::Int(i)) => *i as u64,
            Some(Yaml::Float(f)) => *f as u64,
            Some(Yaml::Str(s)) => s.trim().parse().map_err(|_| LLMError(format!("invalid literal for int() with base 10: '{s}'")))?,
            _ => 60,
        };
        return Ok(Some(Box::new(OpenAICompatProvider::new(&base_url, &api_key, &model, headers, timeout)?)));
    }
    if provider == "anthropic" {
        let Some(key) = cfg.api_key.clone().filter(|k| !k.is_empty()) else {
            return Err(LLMError("llm.provider 'anthropic' requires an API key; set llm.api_key_env.".into()));
        };
        return Ok(Some(Box::new(AnthropicProvider::new(&key, &model, cfg.base_url.as_deref())?)));
    }
    Err(LLMError(format!("unknown llm.provider '{}'", cfg.provider)))
}
