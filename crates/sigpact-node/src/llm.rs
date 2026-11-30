//! Executor that lets a real LLM do the work of a step. Uses the free, key-less Pollinations
//! OpenAI-compatible endpoint through `curl` (the endpoint allows 1 reply per 45 s per IP).
use crate::executor::*;
use sigpact_core::canon::*;
use sigpact_core::Value;
use std::process::Command;

pub struct LlmExecutor {
    pub model: String,
    pub endpoint: String,
    pub api_key: Option<String>,
    pub log: std::sync::Mutex<Vec<String>>,
}
impl LlmExecutor {
    pub fn pollinations(model: &str) -> LlmExecutor {
        LlmExecutor { model: model.into(), endpoint: "https://text.pollinations.ai/openai".into(), api_key: None, log: Default::default() }
    }
    /// Any OpenAI-compatible chat endpoint (e.g. a free-tier key from another vendor: OpenRouter ":free" models,
    /// Google AI Studio, Groq, Mistral). `endpoint` is the full /chat/completions URL. NOT exercised live in this repo
    /// (no keyless second vendor exists); only the request/response shape is shared with the Pollinations path.
    pub fn openai_compatible(endpoint: &str, api_key: &str, model: &str) -> LlmExecutor {
        LlmExecutor { model: model.into(), endpoint: endpoint.into(), api_key: Some(api_key.into()), log: Default::default() }
    }
    pub fn chat(&self, system: &str, user: &str) -> Result<String, String> {
        let body = serde_json::json!({"model": self.model, "messages": [{"role":"system","content":system},{"role":"user","content":user}]});
        for attempt in 0..4 {
            let mut cmd = Command::new("curl");
            cmd.args(["-s", "-m", "120", &self.endpoint, "-H", "content-type: application/json", "-d", &body.to_string()]);
            if let Some(k) = &self.api_key {
                cmd.args(["-H", &format!("Authorization: Bearer {}", k)]);
            }
            let out = cmd.output().map_err(|e| e.to_string())?;
            let j: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("bad response: {e}"))?;
            if let Some(c) = j.pointer("/choices/0/message/content").and_then(|c| c.as_str()) {
                self.log.lock().unwrap().push(format!("model={} reply={}", j.pointer("/model").and_then(|m| m.as_str()).unwrap_or("?"), c));
                return Ok(c.to_string());
            }
            if j.pointer("/error/code").and_then(|c| c.as_str()) == Some("FREE_LIMIT") {
                eprintln!("  (free-tier rate limit, waiting 46s, attempt {})", attempt + 1);
                std::thread::sleep(std::time::Duration::from_secs(46));
                continue;
            }
            return Err(format!("llm error: {}", j));
        }
        Err("rate limited".into())
    }
}
fn extract_json(s: &str) -> Option<serde_json::Value> {
    let a = s.find('{')?;
    let b = s.rfind('}')?;
    serde_json::from_str(&s[a..=b]).ok()
}
impl Executor for LlmExecutor {
    fn supports(&self, op: &str) -> bool {
        op == "agent.plan" || op == "agent.review"
    }
    fn execute(&self, r: &ExecRequest) -> Result<ExecOutput, ExecError> {
        let (sys, user) = match r.op.as_str() {
            "agent.plan" => (
                "You are a purchasing planner agent. Reply with ONLY a JSON object: {\"item\": string, \"quantity\": integer, \"unit_price_usd\": integer, \"total_usd\": integer}.".to_string(),
                format!("Request: {}", value_to_json(&r.input)),
            ),
            _ => (
                "You are a compliance reviewer agent. Policy: approve only if total_usd <= 200 and quantity <= 10. Reply with ONLY a JSON object: {\"approve\": true or false, \"reason\": string}.".to_string(),
                format!("Plan to review: {}", value_to_json(&r.ctx)),
            ),
        };
        let reply = self.chat(&sys, &user).map_err(|e| ExecError { msg: e, retryable: true, effect_maybe: false })?;
        match extract_json(&reply) {
            Some(j) => Ok(ExecOutput { output: json_to_value(&j), external_ref: None, provider_receipt: None }),
            None => Err(ExecError { msg: format!("model did not return JSON: {}", reply.chars().take(80).collect::<String>()), retryable: true, effect_maybe: false }),
        }
    }
    fn reconcile(&self, _k: &str, _op: &str) -> Reconcile {
        // READ_ONLY steps: repeating is safe, so "not executed, authoritative" is the honest answer
        Reconcile::NotExecuted { authoritative: true }
    }
    fn compensate(&self, _r: &CompRequest) -> Result<(), ExecError> {
        Ok(())
    }
}
