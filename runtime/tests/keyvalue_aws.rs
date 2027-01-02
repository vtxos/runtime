//! The KV store against LocalEmu's DynamoDB.
//!
//! ```bash
//! scripts/localemu-image.sh
//! cargo test -p enclave-runtime --test keyvalue_aws -- --ignored
//! ```

use std::sync::Arc;

use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::GenericImage;

use enclave_runtime::keyvalue::dynamo::{DynamoTable, TableConfig};
use enclave_runtime::keyvalue::{KeyValue, MAX_VALUE};
use enclave_runtime::OperatorMaster;

/// Built by `scripts/localemu-image.sh`.
const IMAGE: (&str, &str) = ("enclave-runtime/localemu", "1.3.2");
const REGION: &str = "us-east-1";

/// What a deployment makes for the KV store.
async fn create_table(endpoint: &str, name: &str) {
    use aws_sdk_dynamodb::types::{
        AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
    };
    let credentials =
        aws_credential_types::Credentials::new("test", "test", None, None, "localemu");
    let client = aws_sdk_dynamodb::Client::from_conf(
        aws_sdk_dynamodb::Config::builder()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .region(aws_config::Region::new(REGION))
            .credentials_provider(credentials)
            .endpoint_url(endpoint)
            .build(),
    );
    let mut table = client
        .create_table()
        .table_name(name)
        .billing_mode(BillingMode::PayPerRequest);
    for (name, kind) in [("pk", KeyType::Hash), ("sk", KeyType::Range)] {
        let attribute = AttributeDefinition::builder()
            .attribute_name(name)
            .attribute_type(ScalarAttributeType::S);
        let key = KeySchemaElement::builder()
            .attribute_name(name)
            .key_type(kind);
        table = table
            .attribute_definitions(attribute.build().unwrap())
            .key_schema(key.build().unwrap());
    }
    table.send().await.expect("create the table");
}

#[tokio::test]
#[ignore = "needs Docker and scripts/localemu-image.sh"]
async fn the_kv_store_works_on_dynamodb() {
    // The runtime's client takes the default credential chain, which reads these first.
    std::env::set_var("AWS_ACCESS_KEY_ID", "test");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
    let container = GenericImage::new(IMAGE.0, IMAGE.1)
        .with_exposed_port(4566.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Ready."))
        .start()
        .await
        .expect("LocalEmu container start; is the image there? scripts/localemu-image.sh");
    let port = container.get_host_port_ipv4(4566).await.unwrap();
    let mut config = TableConfig {
        table: "kv".into(),
        region: REGION.into(),
        endpoint: Some(format!("http://127.0.0.1:{port}")),
    };
    create_table(config.endpoint.as_ref().unwrap(), "kv").await;
    let table = Arc::new(DynamoTable::connect(&config).await.unwrap());
    config.table = "missing".into();
    assert!(DynamoTable::connect(&config).await.is_err());

    let master = Arc::new(OperatorMaster::fixed([7; 32]));
    let kv = KeyValue::new(table, master);
    let guest = kv.guest("s");
    assert_eq!(guest.get("k").await.unwrap(), None);
    guest.set("k", b"1").await.unwrap();
    guest.set("k", b"2").await.unwrap();
    assert_eq!(guest.get("k").await.unwrap().unwrap(), b"2");

    // A swap goes through over what was read, and over nothing else.
    let read = guest.compare("k").await.unwrap();
    assert_eq!(read.current(), Some(&b"2"[..]));
    let late = read.clone();
    assert!(read.swap(b"3").await.unwrap().is_ok());
    let now = late.swap(b"4").await.unwrap().unwrap_err();
    assert_eq!(now.current(), Some(&b"3"[..]));
    guest.delete("k").await.unwrap();
    guest.delete("k").await.unwrap();
    let absent = now.swap(b"4").await.unwrap().unwrap_err();
    assert_eq!(absent.current(), None);
    let late = absent.clone();
    assert!(absent.swap(b"5").await.unwrap().is_ok());
    assert!(late.swap(b"6").await.unwrap().is_err());
    assert_eq!(guest.get("k").await.unwrap().unwrap(), b"5");
    guest.delete("k").await.unwrap();

    // Large values. Not the largest: AWS counts the bytes of a binary value and has room for it,
    // but LocalEmu counts their base64, a third more, and refuses it.
    let longest = "k".repeat(255);
    let large = vec![1; MAX_VALUE * 3 / 4];
    let id = "g".repeat(32);
    kv.guest(&id).set(&longest, &large).await.unwrap();
    let found = kv.guest(&id).get(&longest).await.unwrap().unwrap();
    assert!(found == large);

    // Pages, which large values make shorter than they might be: 1.1 MB here, of 1 MB at most.
    for n in 0..4 {
        guest.set(&format!("large{n}"), &large).await.unwrap();
    }
    kv.guest("t").set("not listed", b"").await.unwrap();
    let (mut keys, mut next) = guest.list(None).await.unwrap();
    while let Some(after) = next {
        let (more, then) = guest.list(Some(&after)).await.unwrap();
        keys.extend(more);
        next = then;
    }
    assert_eq!(keys, ["large0", "large1", "large2", "large3"]);
}
