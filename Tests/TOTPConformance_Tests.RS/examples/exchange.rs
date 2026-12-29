use open_charging_cloud_totp::{
    generate_totps_at, process_url_template, verify_totp_at, TotpConfig, UrlTemplateParams,
};
use serde_json::{json, Value};

fn execute(row: &Value) -> Value {
    let config: TotpConfig = match serde_json::from_str(row["json"].as_str().unwrap()) {
        Ok(config) => config,
        Err(_) if row["timestamp"].is_null() => return Value::Null,
        Err(_) => panic!("invalid test configuration"),
    };
    let Some(at) = row["timestamp"].as_i64() else {
        return json!(serde_json::to_string(&config).unwrap());
    };
    let options = config.to_options();
    if let Some(token) = row["token"].as_str() {
        return json!(verify_totp_at(token, &options, at).unwrap());
    }
    let token = generate_totps_at(&options, at).unwrap().current;
    let Some(template) = row["template"].as_str() else {
        return json!(token);
    };
    let p = &row["params"];
    let params = UrlTemplateParams {
        version: p["version"].as_str(),
        charging_station_id: p["chargingStationId"].as_str(),
        evse_id: p["evseId"].as_str(),
        ev_roaming_evse_id: p["evRoamingEVSEId"].as_str(),
        ..Default::default()
    };
    json!(process_url_template(template, &token, &params))
}

fn main() {
    let rows: Vec<Value> = serde_json::from_reader(std::io::stdin()).unwrap();
    for row in rows {
        println!("{}", execute(&row));
    }
}
