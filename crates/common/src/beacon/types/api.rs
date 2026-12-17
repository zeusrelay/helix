use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::beacon::error::ApiError;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(bound = "T: Serialize + serde::de::DeserializeOwned")]
#[serde(untagged)]
pub enum ApiResult<T: Serialize + DeserializeOwned> {
    Ok(T),
    Err(ApiError),
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(bound = "T: Serialize + serde::de::DeserializeOwned")]
pub struct BeaconResponse<T: Serialize + DeserializeOwned> {
    pub data: T,
    #[serde(flatten)]
    pub meta: FxHashMap<String, serde_json::Value>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BuilderSummary {
    #[serde(with = "serde_utils::quoted_u64")]
    pub index: u64,
    pub status: BuilderStatus,
    #[serde(default)]
    pub builder: Option<BuilderRecord>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BuilderRecord {
    #[serde(with = "serde_utils::quoted_u64")]
    pub balance: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuilderStatus {
    Pending,
    Active,
    Exited,
}

#[cfg(test)]
mod builder_summary_tests {
    use super::*;

    #[test]
    fn reads_the_balance_from_a_lighthouse_builders_response() {
        let body = r#"{"execution_optimistic":false,"finalized":false,"data":[{"index":"35","status":"active","builder":{"pubkey":"0x954b4a7d57af462ee2f1f46332b75fac6e293a1e806188775262bdc85cf7d70609b74a93898f95b510e812aa98b0cf7c","version":"0","execution_address":"0x6a543b3c067920952b2c1bbdad6766d93e43305e","balance":"2000000000","deposit_epoch":"143798","withdrawable_epoch":"18446744073709551615"}}]}"#;
        #[derive(Deserialize)]
        struct Resp {
            data: Vec<BuilderSummary>,
        }
        let resp: Resp = serde_json::from_str(body).unwrap();
        assert_eq!(resp.data[0].index, 35);
        assert_eq!(resp.data[0].status, BuilderStatus::Active);
        assert_eq!(resp.data[0].builder.as_ref().unwrap().balance, 2_000_000_000);

        let bare: BuilderSummary =
            serde_json::from_str(r#"{"index":"35","status":"active"}"#).unwrap();
        assert!(bare.builder.is_none(), "a node that omits the record reads as balance unknown");
    }
}
