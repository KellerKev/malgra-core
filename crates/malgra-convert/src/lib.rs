//! Provider-agnostic conversion primitives between the OpenAI-chat pivot and the Anthropic wire format,
//! plus the generic OpenAI-pivot request transform. These carry **no** knowledge of any specific backend
//! (no model mapping, no vendor field-stripping baked in): callers pass the already-mapped model, whether
//! to use `max_completion_tokens`, and which keys to strip. Both the core gateway and the provider crates
//! depend on this, so the dialect conversions live in exactly one place.

use serde_json::{json, Value};

/// Convert an Anthropic `/v1/messages` request body into the OpenAI chat-completions pivot.
/// `mapped_model` is the upstream model the caller already resolved; `use_max_completion_tokens` selects
/// the `max_completion_tokens` vs `max_tokens` field. Returns `(pivot, is_streaming)`.
pub fn anthropic_to_openai(
    body: &[u8],
    mapped_model: &str,
    use_max_completion_tokens: bool,
) -> Result<(Value, bool), String> {
    let req: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let is_streaming = req.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    let max_tokens = req.get("max_tokens").and_then(|m| m.as_u64()).unwrap_or(4096);

    let mut messages: Vec<Value> = vec![];

    // System prompt: string or array of text blocks; plus any system turns inside `messages`
    // (Anthropic allows them there; Claude Code sends its environment that way). OpenAI-style
    // backends take one system message, first, so they are folded into it, in order.
    fn text_of(v: &Value) -> String {
        match v {
            Value::String(s) => s.clone(),
            Value::Array(arr) => arr
                .iter()
                .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        }
    }
    let mut system_parts: Vec<String> = vec![];
    if let Some(system) = req.get("system") {
        system_parts.push(text_of(system));
    }
    if let Some(msgs) = req.get("messages").and_then(|m| m.as_array()) {
        for msg in msgs.iter().filter(|m| m.get("role").and_then(|r| r.as_str()) == Some("system")) {
            system_parts.push(msg.get("content").map(text_of).unwrap_or_default());
        }
    }
    system_parts.retain(|t| !t.is_empty());
    if !system_parts.is_empty() {
        messages.push(json!({"role": "system", "content": system_parts.join("\n\n")}));
    }

    let mut pending_tool_calls: Vec<Value> = vec![];
    let mut pending_tool_call_ids: Vec<String> = vec![];
    let mut tool_id_to_name: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    if let Some(msgs) = req.get("messages").and_then(|m| m.as_array()) {
        for msg in msgs {
            let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("user");
            if role == "system" {
                continue; // folded into the system message above
            }
            let content = msg.get("content");

            match content {
                Some(Value::String(s)) => {
                    messages.push(json!({"role": role, "content": s}));
                }
                Some(Value::Array(blocks)) => {
                    let mut text_parts: Vec<String> = vec![];
                    let mut tool_calls: Vec<Value> = vec![];
                    let mut tool_results: Vec<(String, String)> = vec![];

                    for block in blocks {
                        let block_type = block.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        match block_type {
                            "text" => {
                                if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                                    text_parts.push(text.to_string());
                                }
                            }
                            "tool_use" => {
                                let id = block.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
                                let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                                let input = block.get("input").cloned().unwrap_or(json!({}));
                                tool_id_to_name.insert(id.clone(), name.clone());
                                tool_calls.push(json!({
                                    "id": id,
                                    "type": "function",
                                    "function": {"name": name, "arguments": serde_json::to_string(&input).unwrap_or_default()}
                                }));
                            }
                            "tool_result" => {
                                let tool_use_id = block.get("tool_use_id").and_then(|i| i.as_str()).unwrap_or("").to_string();
                                let result_text = match block.get("content") {
                                    Some(Value::String(s)) => s.clone(),
                                    Some(Value::Array(arr)) => {
                                        let mut parts: Vec<String> = vec![];
                                        for item in arr {
                                            if item.get("type").and_then(|t| t.as_str()) == Some("text") {
                                                if let Some(text) = item.get("text").and_then(|t| t.as_str()) {
                                                    parts.push(text.to_string());
                                                }
                                            } else {
                                                parts.push(serde_json::to_string(item).unwrap_or_default());
                                            }
                                        }
                                        parts.join("\n")
                                    }
                                    Some(other) => serde_json::to_string(other).unwrap_or_default(),
                                    None => String::new(),
                                };
                                tool_results.push((tool_use_id, result_text));
                            }
                            _ => {}
                        }
                    }

                    if role == "assistant" {
                        let content = text_parts.join("");
                        if !tool_calls.is_empty() {
                            if !content.is_empty() {
                                messages.push(json!({"role": "assistant", "content": content.clone()}));
                            }
                            pending_tool_call_ids = tool_calls
                                .iter()
                                .filter_map(|tc| tc.get("id").and_then(|i| i.as_str()).map(|s| s.to_string()))
                                .collect();
                            pending_tool_calls = tool_calls;
                        } else if !content.is_empty() {
                            messages.push(json!({"role": "assistant", "content": content}));
                        }
                    } else {
                        if !tool_results.is_empty() {
                            // Reorder tool_results to match the preceding tool_calls order.
                            let mut ordered_results: Vec<(String, String)> = vec![];
                            if !pending_tool_call_ids.is_empty() {
                                for id in &pending_tool_call_ids {
                                    if let Some(result) = tool_results.iter().find(|(tid, _)| tid == id) {
                                        ordered_results.push(result.clone());
                                    }
                                }
                                for result in &tool_results {
                                    if !ordered_results.iter().any(|(tid, _)| tid == &result.0) {
                                        ordered_results.push(result.clone());
                                    }
                                }
                            } else {
                                ordered_results = tool_results.clone();
                            }

                            if !pending_tool_calls.is_empty() {
                                for (tool_use_id, result_text) in ordered_results.iter() {
                                    if let Some(tc) = pending_tool_calls
                                        .iter()
                                        .find(|tc| tc.get("id").and_then(|i| i.as_str()) == Some(tool_use_id.as_str()))
                                        .cloned()
                                    {
                                        messages.push(json!({"role": "assistant", "content": Value::Null, "tool_calls": [tc]}));
                                    }
                                    let tool_name = tool_id_to_name.get(tool_use_id).cloned().unwrap_or_default();
                                    messages.push(json!({"role": "tool", "tool_call_id": tool_use_id, "name": tool_name, "content": result_text}));
                                }
                                pending_tool_calls.clear();
                                pending_tool_call_ids.clear();
                            } else {
                                for (tool_use_id, result_text) in ordered_results {
                                    let tool_name = tool_id_to_name.get(&tool_use_id).cloned().unwrap_or_default();
                                    messages.push(json!({"role": "tool", "tool_call_id": tool_use_id, "name": tool_name, "content": result_text}));
                                }
                            }
                        }
                        let combined_text = text_parts.join("");
                        let trimmed_text = combined_text.trim();
                        if !trimmed_text.is_empty() && tool_results.is_empty() {
                            messages.push(json!({"role": role, "content": combined_text}));
                        } else if !trimmed_text.is_empty() && !tool_results.is_empty() {
                            messages.push(json!({"role": "user", "content": combined_text}));
                        }
                    }
                }
                _ => {
                    messages.push(json!({"role": role, "content": ""}));
                }
            }
        }
    }

    let mut openai_req = json!({"model": mapped_model, "messages": messages, "stream": is_streaming});
    if use_max_completion_tokens {
        openai_req["max_completion_tokens"] = json!(max_tokens);
    } else {
        openai_req["max_tokens"] = json!(max_tokens);
    }

    if let Some(tools) = req.get("tools").and_then(|t| t.as_array()) {
        let openai_tools: Vec<Value> = tools
            .iter()
            .map(|tool| {
                let name = tool.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let description = tool.get("description").and_then(|d| d.as_str()).unwrap_or("");
                let input_schema = tool.get("input_schema").cloned().unwrap_or(json!({"type": "object"}));
                json!({"type": "function", "function": {"name": name, "description": description, "parameters": input_schema}})
            })
            .collect();
        if !openai_tools.is_empty() {
            openai_req["tools"] = json!(openai_tools);
        }
    }

    if let Some(temp) = req.get("temperature") { openai_req["temperature"] = temp.clone(); }
    if let Some(top_p) = req.get("top_p") { openai_req["top_p"] = top_p.clone(); }
    if let Some(stop) = req.get("stop_sequences") { openai_req["stop"] = stop.clone(); }

    Ok((openai_req, is_streaming))
}

/// Convert an OpenAI chat-completions response into an Anthropic `/v1/messages` response envelope.
pub fn openai_to_anthropic(openai_resp: &Value, model: &str, req_id: u128) -> Value {
    let choice = &openai_resp["choices"][0];
    let message = &choice["message"];
    let finish_reason = choice.get("finish_reason").and_then(|f| f.as_str());

    let mut content: Vec<Value> = vec![];
    let text = message
        .get("content")
        .and_then(|c| c.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| message.get("reasoning").and_then(|c| c.as_str()).filter(|s| !s.is_empty()));
    if let Some(text) = text {
        content.push(json!({"type": "text", "text": text}));
    }

    if let Some(tool_calls) = message.get("tool_calls").and_then(|t| t.as_array()) {
        for tc in tool_calls {
            let id = tc.get("id").and_then(|i| i.as_str()).unwrap_or("");
            let func = &tc["function"];
            let name = func.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args_str = func.get("arguments").and_then(|a| a.as_str()).unwrap_or("{}");
            let input: Value = serde_json::from_str(args_str).unwrap_or(json!({}));
            content.push(json!({"type": "tool_use", "id": id, "name": name, "input": input}));
        }
    }

    let has_tool_use = content.iter().any(|c| c.get("type").and_then(|t| t.as_str()) == Some("tool_use"));
    let stop_reason = if has_tool_use {
        "tool_use"
    } else {
        match finish_reason {
            Some("stop") => "end_turn",
            Some("tool_calls") => "tool_use",
            Some("length") | Some("max_tokens") => "max_tokens",
            _ => "end_turn",
        }
    };

    let usage = &openai_resp["usage"];
    json!({
        "id": format!("msg_{:06}", req_id),
        "type": "message",
        "role": "assistant",
        "content": content,
        "model": model,
        "stop_reason": stop_reason,
        "usage": {
            "input_tokens": usage.get("prompt_tokens").and_then(|p| p.as_u64()).unwrap_or(0),
            "output_tokens": usage.get("completion_tokens").and_then(|c| c.as_u64()).unwrap_or(0)
        }
    })
}

/// Convert an OpenAI chat-completions request (the pivot) into an Anthropic `/v1/messages` request body.
/// `mapped_model` is the upstream model the caller already resolved. Returns `(anthropic_req, is_streaming)`.
pub fn openai_to_anthropic_request(body: &[u8], mapped_model: &str) -> Result<(Value, bool), String> {
    let req: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let is_streaming = req.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    let max_tokens = req
        .get("max_tokens")
        .or_else(|| req.get("max_completion_tokens"))
        .and_then(|m| m.as_u64())
        .unwrap_or(4096);

    let mut system_text = String::new();
    let mut anthropic_msgs: Vec<Value> = vec![];

    if let Some(msgs) = req.get("messages").and_then(|m| m.as_array()) {
        let mut pending_tool_results: Vec<Value> = vec![];
        for msg in msgs {
            let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("user");
            match role {
                "system" => {
                    if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                        if !system_text.is_empty() {
                            system_text.push('\n');
                        }
                        system_text.push_str(content);
                    }
                }
                "assistant" => {
                    if !pending_tool_results.is_empty() {
                        anthropic_msgs.push(json!({"role": "user", "content": pending_tool_results.clone()}));
                        pending_tool_results.clear();
                    }
                    let mut content_blocks: Vec<Value> = vec![];
                    if let Some(text) = msg.get("content").and_then(|c| c.as_str()) {
                        if !text.is_empty() {
                            content_blocks.push(json!({"type": "text", "text": text}));
                        }
                    }
                    if let Some(tool_calls) = msg.get("tool_calls").and_then(|t| t.as_array()) {
                        for tc in tool_calls {
                            let id = tc.get("id").and_then(|i| i.as_str()).unwrap_or("");
                            let func = &tc["function"];
                            let name = func.get("name").and_then(|n| n.as_str()).unwrap_or("");
                            let args_str = func.get("arguments").and_then(|a| a.as_str()).unwrap_or("{}");
                            let input: Value = serde_json::from_str(args_str).unwrap_or(json!({}));
                            content_blocks.push(json!({"type": "tool_use", "id": id, "name": name, "input": input}));
                        }
                    }
                    if content_blocks.is_empty() {
                        content_blocks.push(json!({"type": "text", "text": ""}));
                    }
                    anthropic_msgs.push(json!({"role": "assistant", "content": content_blocks}));
                }
                "tool" => {
                    let tool_use_id = msg.get("tool_call_id").and_then(|i| i.as_str()).unwrap_or("");
                    let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
                    pending_tool_results.push(json!({"type": "tool_result", "tool_use_id": tool_use_id, "content": content}));
                }
                _ => {
                    if !pending_tool_results.is_empty() {
                        anthropic_msgs.push(json!({"role": "user", "content": pending_tool_results.clone()}));
                        pending_tool_results.clear();
                    }
                    let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
                    anthropic_msgs.push(json!({"role": "user", "content": content}));
                }
            }
        }
        if !pending_tool_results.is_empty() {
            anthropic_msgs.push(json!({"role": "user", "content": pending_tool_results}));
        }
    }

    let mut anthropic_req = json!({"model": mapped_model, "messages": anthropic_msgs, "max_tokens": max_tokens, "stream": is_streaming});
    if !system_text.is_empty() {
        anthropic_req["system"] = json!(system_text);
    }
    if let Some(tools) = req.get("tools").and_then(|t| t.as_array()) {
        let anthropic_tools: Vec<Value> = tools
            .iter()
            .map(|tool| {
                let func = tool.get("function").unwrap_or(tool);
                let name = func.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let description = func.get("description").and_then(|d| d.as_str()).unwrap_or("");
                let params = func.get("parameters").cloned().unwrap_or(json!({"type": "object"}));
                json!({"name": name, "description": description, "input_schema": params})
            })
            .collect();
        if !anthropic_tools.is_empty() {
            anthropic_req["tools"] = json!(anthropic_tools);
        }
    }
    if let Some(temp) = req.get("temperature") { anthropic_req["temperature"] = temp.clone(); }
    if let Some(top_p) = req.get("top_p") { anthropic_req["top_p"] = top_p.clone(); }
    if let Some(stop) = req.get("stop") { anthropic_req["stop_sequences"] = stop.clone(); }

    Ok((anthropic_req, is_streaming))
}

/// Convert a native Anthropic `/v1/messages` response into the OpenAI chat-completions pivot.
pub fn anthropic_response_to_openai(resp: &Value) -> Value {
    let mut content_text = String::new();
    let mut tool_calls: Vec<Value> = vec![];

    if let Some(content) = resp.get("content").and_then(|c| c.as_array()) {
        for block in content {
            match block.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                        content_text.push_str(text);
                    }
                }
                Some("tool_use") => {
                    let id = block.get("id").and_then(|i| i.as_str()).unwrap_or("");
                    let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let input = block.get("input").cloned().unwrap_or(json!({}));
                    tool_calls.push(json!({
                        "id": id,
                        "type": "function",
                        "function": {"name": name, "arguments": serde_json::to_string(&input).unwrap_or_default()}
                    }));
                }
                _ => {}
            }
        }
    }

    let stop_reason = resp.get("stop_reason").and_then(|r| r.as_str()).unwrap_or("end_turn");
    let finish_reason = match stop_reason {
        "end_turn" => "stop",
        "tool_use" => "tool_calls",
        "max_tokens" => "length",
        _ => "stop",
    };

    let usage = resp.get("usage").cloned().unwrap_or(json!({}));
    let prompt_tokens = usage.get("input_tokens").and_then(|t| t.as_u64()).unwrap_or(0);
    let completion_tokens = usage.get("output_tokens").and_then(|t| t.as_u64()).unwrap_or(0);

    let mut message = json!({
        "role": "assistant",
        "content": if content_text.is_empty() { Value::Null } else { json!(content_text) }
    });
    if !tool_calls.is_empty() {
        message["tool_calls"] = json!(tool_calls);
    }

    json!({
        "id": resp.get("id").and_then(|i| i.as_str()).unwrap_or("chatcmpl-proxy"),
        "object": "chat.completion",
        "model": resp.get("model").and_then(|m| m.as_str()).unwrap_or(""),
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens}
    })
}

/// Generic OpenAI-pivot request transform: set the (already-mapped) model, optionally swap
/// `max_tokens`→`max_completion_tokens`, and strip the given unsupported keys. Returns `(body, is_streaming)`.
pub fn transform_pivot(
    body: &[u8],
    mapped_model: &str,
    use_max_completion_tokens: bool,
    strip_keys: &[&str],
) -> (Vec<u8>, bool) {
    if body.is_empty() {
        return (Vec::new(), false);
    }
    let mut data: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (body.to_vec(), false),
    };
    let is_streaming = data.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    if data.get("model").is_some() {
        data["model"] = Value::String(mapped_model.to_string());
    }
    if use_max_completion_tokens {
        if let Some(mt) = data.get("max_tokens").cloned() {
            data["max_completion_tokens"] = mt;
            data.as_object_mut().map(|o| o.remove("max_tokens"));
        }
    }
    for key in strip_keys {
        data.as_object_mut().map(|o| o.remove(*key));
    }
    (serde_json::to_vec(&data).unwrap_or_default(), is_streaming)
}

/// Reasoning/service-tier fields that some OpenAI-compatible backends reject; providers that need to
/// strip them pass this to [`transform_pivot`].
pub const REASONING_STRIP_KEYS: &[&str] =
    &["reasoning", "reasoningBudgetTokens", "service_tier", "parallel_tool_calls", "logprobs", "seed"];


/// The text of a Responses API content value: a string, or an array of parts whose text is taken
/// (`input_text`, `output_text`, `text`, a part's `text` or `output`); other parts (images) give none.
pub fn responses_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| match p {
                Value::String(s) => Some(s.clone()),
                Value::Object(o) => o.get("text").or_else(|| o.get("output")).and_then(|t| t.as_str()).map(String::from),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// An OpenAI Responses API request (`/v1/responses`: `instructions`, `input`) read as the chat
/// messages it amounts to, for the gateway's checks only (the request itself is forwarded as it
/// came). `instructions` and system/developer items are system messages, user and assistant items
/// keep their role, a call the model made is an assistant tool call, and the output of any tool
/// (`function_call_output`, `custom_tool_call_output`, `local_shell_call_output`, …) is a `tool`
/// message, so it is checked as untrusted content. `None` when the body has no `input`.
pub fn responses_to_chat_messages(req: &Value) -> Option<Vec<Value>> {
    let input = req.get("input")?;
    let mut out = Vec::new();
    if let Some(i) = req.get("instructions").and_then(|i| i.as_str()).filter(|s| !s.is_empty()) {
        out.push(json!({"role": "system", "content": i}));
    }
    match input {
        Value::String(s) => out.push(json!({"role": "user", "content": s})),
        Value::Array(items) => {
            for it in items {
                let kind = it.get("type").and_then(|t| t.as_str()).unwrap_or("");
                if let Some(role) = it.get("role").and_then(|r| r.as_str()) {
                    if kind.is_empty() || kind == "message" {
                        let role = match role {
                            "system" | "developer" => "system",
                            "assistant" => "assistant",
                            _ => "user",
                        };
                        out.push(json!({"role": role, "content": responses_text(it.get("content").unwrap_or(&Value::Null))}));
                        continue;
                    }
                }
                let call_id = it.get("call_id").or_else(|| it.get("id")).and_then(|c| c.as_str()).unwrap_or("").to_string();
                if kind.ends_with("_output") || it.get("output").is_some() {
                    out.push(json!({"role": "tool", "tool_call_id": call_id,
                                    "content": responses_text(it.get("output").unwrap_or(&Value::Null))}));
                } else if kind.ends_with("_call") {
                    let name = it.get("name").and_then(|n| n.as_str()).unwrap_or(kind);
                    let args = match it.get("arguments").or_else(|| it.get("input")).or_else(|| it.get("action")) {
                        Some(Value::String(s)) => s.clone(),
                        Some(v) => v.to_string(),
                        None => String::new(),
                    };
                    out.push(json!({"role": "assistant", "content": null, "tool_calls": [
                        {"id": call_id, "type": "function", "function": {"name": name, "arguments": args}}]}));
                }
                // reasoning and other items carry nothing the checks read
            }
        }
        _ => {}
    }
    Some(out)
}

/// Move the system and developer messages of a Responses API `input` into `instructions` (after
/// what is there). Codex sends its permissions and environment as developer messages beside its
/// instructions; bridged to chat completions they become system messages after the first one, which
/// many open models' chat templates refuse ("System message must be at the beginning"). Returns
/// how many were moved.
pub fn responses_hoist_system(req: &mut Value) -> usize {
    let mut texts: Vec<String> = Vec::new();
    if let Some(items) = req.get_mut("input").and_then(|i| i.as_array_mut()) {
        items.retain(|it| {
            let kind = it.get("type").and_then(|t| t.as_str()).unwrap_or("message");
            let role = it.get("role").and_then(|r| r.as_str()).unwrap_or("");
            if kind == "message" && (role == "system" || role == "developer") {
                let t = responses_text(it.get("content").unwrap_or(&Value::Null));
                if !t.trim().is_empty() {
                    texts.push(t);
                }
                return false;
            }
            true
        });
    }
    if texts.is_empty() {
        return 0;
    }
    let n = texts.len();
    let mut all: Vec<String> = Vec::new();
    if let Some(i) = req.get("instructions").and_then(|i| i.as_str()).filter(|s| !s.is_empty()) {
        all.push(i.to_string());
    }
    all.extend(texts);
    req["instructions"] = Value::String(all.join("\n\n"));
    n
}

#[cfg(test)]
mod tests {
    #[test]
    fn responses_system_items_join_the_instructions() {
        let mut req = json!({"instructions": "be brief", "input": [
            {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "sandbox: workspace-write"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]},
            {"role": "system", "content": "env: linux"}]});
        assert_eq!(responses_hoist_system(&mut req), 2);
        assert_eq!(req["instructions"], "be brief\n\nsandbox: workspace-write\n\nenv: linux");
        assert_eq!(req["input"].as_array().unwrap().len(), 1);
        let mut plain = json!({"input": "hi"});
        assert_eq!(responses_hoist_system(&mut plain), 0);
        assert!(plain.get("instructions").is_none());
    }


    #[test]
    fn responses_body_reads_as_chat_messages() {
        let req = json!({"model": "m", "instructions": "be brief", "input": [
            {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "policy"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}, {"type": "input_image", "image_url": "x"}]},
            {"type": "reasoning", "summary": []},
            {"type": "function_call", "call_id": "c1", "name": "fetch", "arguments": "{\"u\":1}"},
            {"type": "function_call_output", "call_id": "c1", "output": "page text"},
            {"type": "custom_tool_call", "call_id": "c2", "name": "apply_patch", "input": "*** Begin Patch"},
            {"type": "custom_tool_call_output", "call_id": "c2", "output": [{"type": "input_text", "text": "done"}]},
            {"role": "assistant", "content": "ok"}]});
        let m = responses_to_chat_messages(&req).unwrap();
        let roles: Vec<&str> = m.iter().map(|x| x["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["system", "system", "user", "assistant", "tool", "assistant", "tool", "assistant"]);
        assert_eq!(m[0]["content"], "be brief");
        assert_eq!(m[2]["content"], "hello");
        assert_eq!(m[3]["tool_calls"][0]["function"]["arguments"], "{\"u\":1}");
        assert_eq!(m[4]["content"], "page text");
        assert_eq!(m[4]["tool_call_id"], "c1");
        assert_eq!(m[5]["tool_calls"][0]["function"]["arguments"], "*** Begin Patch");
        assert_eq!(m[6]["content"], "done");
        assert_eq!(responses_to_chat_messages(&json!({"input": "hi"})).unwrap()[0]["role"], "user");
        assert!(responses_to_chat_messages(&json!({"messages": []})).is_none());
    }

    use super::*;

    #[test]
    fn system_turns_inside_messages_are_folded_into_the_first_system_message() {
        let body = serde_json::to_vec(&json!({"model": "m", "max_tokens": 10,
            "system": [{"type": "text", "text": "you are helpful"}],
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]},
                         {"role": "system", "content": [{"type": "text", "text": "# Environment"}]},
                         {"role": "user", "content": "go on"}]})).unwrap();
        let (pivot, _) = anthropic_to_openai(&body, "m", false).unwrap();
        let msgs = pivot["messages"].as_array().unwrap();
        let roles: Vec<&str> = msgs.iter().map(|m| m["role"].as_str().unwrap()).collect();
        assert_eq!(roles, vec!["system", "user", "user"]);
        assert_eq!(msgs[0]["content"], "you are helpful\n\n# Environment");
    }

    #[test]
    fn a_system_turn_alone_still_makes_one_system_message() {
        let body = serde_json::to_vec(&json!({"model": "m",
            "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "hi"}]})).unwrap();
        let (pivot, _) = anthropic_to_openai(&body, "m", false).unwrap();
        let msgs = pivot["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!((msgs[0]["role"].as_str(), msgs[0]["content"].as_str()), (Some("system"), Some("be brief")));
    }
}
