//! The KV store's table in DynamoDB, `<name>-kv`, which the deployment creates: a string `pk` to
//! partition by and a string `sk` to sort by.
//!
//! Called as the instance's role, the way [`crate::tasks::aws`] calls its table. The parent holds
//! that role too; what that lets it do is in [`super`].

use anyhow::{Context, Result};
use async_trait::async_trait;
use aws_sdk_dynamodb::operation::put_item::builders::PutItemFluentBuilder;
use aws_sdk_dynamodb::types::AttributeValue;

use super::{version, Table, PAGE};
use crate::tasks::aws::{aws_error, b, credentials, s, timeouts};

/// Where the table is.
#[derive(Debug, Clone)]
pub struct TableConfig {
    pub table: String,
    pub region: String,
    /// For tests and the emulator, which have a stand-in for DynamoDB. Values are sealed before
    /// they are sent, and keys are not.
    pub endpoint: Option<String>,
}

#[derive(Debug)]
pub struct DynamoTable {
    client: aws_sdk_dynamodb::Client,
    table: String,
}

impl DynamoTable {
    /// Connects, and reads once: a table that is not there, or that the role may not read, stops
    /// the boot and not the first guest.
    pub async fn connect(config: &TableConfig) -> Result<Self> {
        let region = aws_config::Region::new(config.region.clone());
        let mut client = aws_sdk_dynamodb::Config::builder()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .region(region.clone())
            .credentials_provider(credentials(region).await)
            .timeout_config(timeouts());
        if let Some(endpoint) = &config.endpoint {
            client = client.endpoint_url(endpoint);
        }
        let table = DynamoTable {
            client: aws_sdk_dynamodb::Client::from_conf(client.build()),
            table: config.table.clone(),
        };
        let probe = table.get("probe", "probe").await;
        probe.with_context(|| format!("reading the table {}", config.table))?;
        Ok(table)
    }

    fn writing(&self, scope: &str, name: &str, sealed: Vec<u8>) -> PutItemFluentBuilder {
        self.client
            .put_item()
            .table_name(&self.table)
            .item("pk", s(scope))
            .item("sk", s(name))
            .item("version", b(version(&sealed)))
            .item("sealed", AttributeValue::B(sealed.into()))
    }
}

#[async_trait]
impl Table for DynamoTable {
    async fn get(&self, scope: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let found = self
            .client
            .get_item()
            .table_name(&self.table)
            .key("pk", s(scope))
            .key("sk", s(name))
            .consistent_read(true)
            .send()
            .await
            .map_err(aws_error)?;
        let Some(item) = found.item else {
            return Ok(None);
        };
        let sealed = item.get("sealed").and_then(|value| value.as_b().ok());
        Ok(Some(
            sealed.context("an item without a value")?.as_ref().to_vec(),
        ))
    }

    async fn put(&self, scope: &str, name: &str, sealed: Vec<u8>) -> Result<()> {
        let put = self.writing(scope, name, sealed).send().await;
        put.map(drop).map_err(aws_error)
    }

    async fn swap(
        &self,
        scope: &str,
        name: &str,
        sealed: Vec<u8>,
        expected: Option<&[u8]>,
    ) -> Result<bool> {
        let put = self.writing(scope, name, sealed);
        let put = match expected {
            None => put.condition_expression("attribute_not_exists(pk)"),
            Some(expected) => put
                .condition_expression("#v = :expected")
                .expression_attribute_names("#v", "version")
                .expression_attribute_values(":expected", b(expected)),
        };
        match put.send().await {
            Ok(_) => Ok(true),
            Err(e)
                if (e.as_service_error())
                    .is_some_and(|e| e.is_conditional_check_failed_exception()) =>
            {
                Ok(false)
            }
            Err(e) => Err(aws_error(e)),
        }
    }

    async fn delete(&self, scope: &str, name: &str) -> Result<()> {
        let delete = self
            .client
            .delete_item()
            .table_name(&self.table)
            .key("pk", s(scope))
            .key("sk", s(name));
        delete.send().await.map(drop).map_err(aws_error)
    }

    // ponytail: DynamoDB reads, and charges for, whole items up to 1 MB a page, so large values
    // make short pages. An index of the keys alone is what fixes that.
    async fn list(&self, scope: &str, after: Option<&str>) -> Result<(Vec<String>, bool)> {
        let query = self
            .client
            .query()
            .table_name(&self.table)
            .key_condition_expression("pk = :pk AND sk > :after")
            .expression_attribute_values(":pk", s(scope))
            // Names are hex, and this sorts before every digit.
            .expression_attribute_values(":after", s(after.unwrap_or("-")))
            .projection_expression("sk")
            .consistent_read(true)
            .limit(PAGE as i32);
        let page = query.send().await.map_err(aws_error)?;
        let names = page.items.unwrap_or_default().into_iter().map(|item| {
            let name = item.get("sk").and_then(|name| name.as_s().ok());
            name.cloned().context("an item without sk")
        });
        let names = names.collect::<Result<Vec<_>>>()?;
        Ok((names, page.last_evaluated_key.is_some()))
    }
}
