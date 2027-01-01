use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Client preference shared by managed profiles and Chain Proxy nodes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct H2MuxOptions {
    pub enabled: bool,
    pub max_connections: u32,
    pub min_streams: u32,
    pub max_streams: u32,
    pub padding: bool,
}

impl Default for H2MuxOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            max_connections: 4,
            min_streams: 4,
            max_streams: 0,
            padding: false,
        }
    }
}

impl H2MuxOptions {
    pub fn is_disabled(&self) -> bool {
        !self.enabled
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_streams == 0 {
            if self.max_connections == 0 || self.min_streams == 0 {
                bail!("H2MUX 连接数模式要求 max_connections 和 min_streams 均至少为 1");
            }
        } else if self.max_connections != 0 || self.min_streams != 0 {
            bail!("H2MUX max_streams 模式不能同时设置 max_connections 或 min_streams");
        }
        if self.max_connections > 1024 || self.min_streams > 65535 || self.max_streams > 65535 {
            bail!("H2MUX 参数超过安全上限");
        }
        Ok(())
    }

    pub fn shoes_value(&self) -> Result<serde_json::Value> {
        self.validate()?;
        if !self.enabled {
            bail!("不能为关闭的 H2MUX 生成 shoes 配置");
        }
        // shoes v0.4.0 起，max_streams 大于 0 时不接受另外两个字段，写 0 也不行。
        if self.max_streams > 0 {
            return Ok(json!({
                "max_streams": self.max_streams,
                "padding": self.padding,
            }));
        }
        Ok(crate::yaml::to_value(json!({
            "max_connections": self.max_connections,
            "min_streams": self.min_streams,
            "max_streams": self.max_streams,
            "padding": self.padding,
        }))?)
    }

    pub fn sing_box_value(&self) -> Result<Value> {
        self.validate()?;
        if !self.enabled {
            bail!("不能为关闭的 H2MUX 生成 sing-box 配置");
        }
        Ok(json!({
            "enabled": true,
            "protocol": "h2mux",
            "max_connections": self.max_connections,
            "min_streams": self.min_streams,
            "max_streams": self.max_streams,
            "padding": self.padding,
        }))
    }
}

/// 把 v0.3.7 及更早版本写出的最大 streams 模式统一成 [`H2MuxOptions::shoes_value`] 的写法：
/// 在 `client_chains` 的值里逐层查找 `h2mux`，`max_streams` 大于 0 时删掉值为 0 的
/// `max_connections` 和 `min_streams`。不为 0 的值保留，由调用方按不一致处理。
pub(crate) fn normalize_client_chains(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                match field {
                    Value::Object(options) if key == "h2mux" => {
                        if options.get("max_streams").and_then(Value::as_u64) > Some(0) {
                            options.retain(|name, value| {
                                !matches!(name.as_str(), "max_connections" | "min_streams")
                                    || value.as_u64() != Some(0)
                            });
                        }
                    }
                    _ => normalize_client_chains(field),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize_client_chains),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_exclusive_modes() {
        let mut options = H2MuxOptions::default();
        assert!(options.is_disabled());
        options.enabled = true;
        options.validate().unwrap();
        assert!(options.shoes_value().unwrap().get("enabled").is_none());
        assert_eq!(options.sing_box_value().unwrap()["protocol"], "h2mux");
        options.max_connections = 0;
        assert!(options.validate().is_err());
        options.max_connections = 4;
        options.min_streams = 0;
        assert!(options.validate().is_err());
        options.min_streams = 4;
        options.max_streams = 8;
        assert!(options.validate().is_err());
        options.max_connections = 0;
        options.min_streams = 0;
        options.validate().unwrap();
    }

    #[test]
    fn shoes_value_writes_only_the_fields_of_the_selected_mode() {
        for padding in [false, true] {
            let connections = H2MuxOptions {
                enabled: true,
                max_connections: 2,
                min_streams: 3,
                max_streams: 0,
                padding,
            };
            assert_eq!(
                connections.shoes_value().unwrap(),
                json!({
                    "max_connections": 2,
                    "min_streams": 3,
                    "max_streams": 0,
                    "padding": padding,
                })
            );
            let streams = H2MuxOptions {
                enabled: true,
                max_connections: 0,
                min_streams: 0,
                max_streams: 8,
                padding,
            };
            assert_eq!(
                streams.shoes_value().unwrap(),
                json!({"max_streams": 8, "padding": padding})
            );
            assert_eq!(
                streams.sing_box_value().unwrap(),
                json!({
                    "enabled": true,
                    "protocol": "h2mux",
                    "max_connections": 0,
                    "min_streams": 0,
                    "max_streams": 8,
                    "padding": padding,
                })
            );
        }
    }

    #[test]
    fn normalizes_only_zero_limits_of_stream_mode() {
        let current = json!({"max_streams": 8, "padding": true});
        for (before, after) in [
            (
                json!({"max_connections": 0, "min_streams": 0, "max_streams": 8, "padding": true}),
                current.clone(),
            ),
            (current.clone(), current),
            (
                json!({"max_connections": 4, "min_streams": 4, "max_streams": 0, "padding": true}),
                json!({"max_connections": 4, "min_streams": 4, "max_streams": 0, "padding": true}),
            ),
            (
                json!({"max_connections": 0, "min_streams": 0, "max_streams": 0}),
                json!({"max_connections": 0, "min_streams": 0, "max_streams": 0}),
            ),
            (
                json!({"max_connections": 0, "min_streams": 0}),
                json!({"max_connections": 0, "min_streams": 0}),
            ),
            (
                json!({"max_connections": 4, "min_streams": 4, "max_streams": 8}),
                json!({"max_connections": 4, "min_streams": 4, "max_streams": 8}),
            ),
            (
                json!({"max_connections": 0, "min_streams": 4, "max_streams": 8}),
                json!({"min_streams": 4, "max_streams": 8}),
            ),
        ] {
            let mut value = json!({"protocol": {"type": "trojan", "h2mux": before}});
            normalize_client_chains(&mut value);
            assert_eq!(
                value,
                json!({"protocol": {"type": "trojan", "h2mux": after}})
            );
        }
    }

    #[test]
    fn normalizes_nodes_nested_in_chains_pools_and_transports() {
        fn node(wrappers: &[&str], h2mux: &Value) -> Value {
            let mut protocol = json!({"type": "vless", "h2mux": h2mux});
            for wrapper in wrappers {
                protocol = json!({"type": wrapper, "protocol": protocol});
            }
            json!({"address": "example.com:443", "protocol": protocol})
        }
        fn client_chains(h2mux: &Value) -> Value {
            json!([
                {"chain": [
                    node(&["tls"], h2mux),
                    {"pool": [node(&["websocket", "tls"], h2mux), node(&["reality"], h2mux)]},
                ]},
                {"chain": [node(&[], h2mux)]},
                {"protocol": {"type": "direct"}},
            ])
        }
        let legacy =
            json!({"max_connections": 0, "min_streams": 0, "max_streams": 8, "padding": false});
        let current = json!({"max_streams": 8, "padding": false});
        let mut value = client_chains(&legacy);
        normalize_client_chains(&mut value);
        assert_eq!(value, client_chains(&current));
        let mut single = client_chains(&legacy)[0].take();
        normalize_client_chains(&mut single);
        assert_eq!(single, client_chains(&current)[0]);
    }
}
