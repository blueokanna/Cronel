use super::store::{self, Store};
use crate::http::{Method, Response, request};
use crate::proto::base64::{decode_url, encode_url};
use anyhow::{Context, Result, bail, ensure};
use nextjson::{NsonDeserialize, NsonSerialize, Value, json};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use std::{io::ErrorKind, time::Duration};

const DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const JOSE: &[(&str, &str)] = &[("content-type", "application/jose+json")];

#[derive(NsonDeserialize, NsonSerialize)]
struct SavedAccount {
    id: String,
    key_pkcs8: String,
    directory: Option<String>,
    #[njson(skip_serializing_if = "Option::is_none")]
    urls: Option<Directory>,
}

#[derive(NsonDeserialize, NsonSerialize)]
#[njson(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(NsonSerialize)]
struct Jwk {
    crv: &'static str,
    kty: &'static str,
    x: String,
    y: String,
}

#[derive(NsonSerialize)]
struct Protected<'a> {
    alg: &'static str,
    #[njson(skip_serializing_if = "Option::is_none")]
    jwk: Option<&'a Jwk>,
    #[njson(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    nonce: &'a str,
    url: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Pending,
    Processing,
    Ready,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

impl<'de> NsonDeserialize<'de> for Status {
    fn nextdecode_into<D: nextjson::FormatDecoder<'de>>(
        decoder: &mut D,
        out: &mut nextjson::DecodeSlot<Self>,
    ) -> Result<(), D::Error> {
        use nextjson::FormatError;
        out.write(match String::nextdecode(decoder)?.as_str() {
            "pending" => Self::Pending,
            "processing" => Self::Processing,
            "ready" => Self::Ready,
            "valid" => Self::Valid,
            "invalid" => Self::Invalid,
            "deactivated" => Self::Deactivated,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            _ => return Err(D::Error::custom("unknown ACME status")),
        });
        Ok(())
    }
}

#[derive(NsonDeserialize)]
pub(super) struct Authorization {
    pub status: Status,
    pub identifier: Identifier,
    pub challenges: Vec<Challenge>,
}

#[derive(NsonDeserialize)]
pub(super) struct Identifier {
    #[njson(rename = "type")]
    pub kind: String,
    pub value: String,
}

#[derive(NsonDeserialize)]
pub(super) struct Challenge {
    #[njson(rename = "type")]
    pub kind: String,
    pub url: String,
    pub token: String,
}

#[derive(NsonDeserialize)]
pub(super) struct OrderState {
    pub status: Status,
    pub authorizations: Vec<String>,
    pub finalize: String,
    pub certificate: Option<String>,
}

pub(super) struct Order {
    pub url: String,
    pub state: OrderState,
}

pub(super) struct Account {
    pub id: String,
    directory: Directory,
    key: EcdsaKeyPair,
    jwk: Jwk,
    nonce: Option<String>,
}

impl Account {
    pub async fn load_or_create(store: &Store) -> Result<Self> {
        let path = store.acme_account_path();
        match std::fs::read(&path) {
            Ok(raw) => {
                let saved: SavedAccount = nextjson::nextdecode(&raw)
                    .map_err(|_| anyhow::anyhow!("invalid ACME account file"))?;
                let directory = match (saved.directory.as_deref(), saved.urls) {
                    (Some(url), _) => Self::load_directory(url).await?,
                    (None, Some(urls)) => urls,
                    (None, None) => bail!("ACME account directory missing"),
                };
                let key =
                    decode_url(saved.key_pkcs8.as_bytes()).context("invalid ACME key encoding")?;
                Self::new(saved.id, directory, &key)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let rng = SystemRandom::new();
                let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| anyhow::anyhow!("generate ACME account key"))?;
                let directory = Self::load_directory(DIRECTORY).await?;
                let mut account = Self::new(String::new(), directory, key.as_ref())?;
                let payload = json!({"termsOfServiceAgreed": true});
                let response = account
                    .signed(&account.directory.new_account.clone(), Some(&payload))
                    .await?;
                account.id = field(&response, "location")?.to_owned();
                let saved = SavedAccount {
                    id: account.id.clone(),
                    key_pkcs8: encode_url(key.as_ref()),
                    directory: Some(DIRECTORY.to_owned()),
                    urls: None,
                };
                let serialized = nextjson::to_vec_pretty(&saved)
                    .map_err(|_| anyhow::anyhow!("encode ACME account"))?;
                store::write_private(&path, &serialized).context("write ACME account")?;
                Ok(account)
            }
            Err(error) => Err(error).context("read ACME account"),
        }
    }

    async fn load_directory(url: &str) -> Result<Directory> {
        request(Method::GET, url, &[], "", REQUEST_TIMEOUT)
            .await?
            .json()
    }

    fn new(id: String, directory: Directory, key: &[u8]) -> Result<Self> {
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key, &SystemRandom::new())
                .map_err(|error| anyhow::anyhow!("invalid ACME P-256 account key: {error}"))?;
        let public = key.public_key().as_ref();
        ensure!(
            public.len() == 65 && public[0] == 4,
            "invalid ACME public key"
        );
        let jwk = Jwk {
            crv: "P-256",
            kty: "EC",
            x: encode_url(&public[1..33]),
            y: encode_url(&public[33..65]),
        };
        Ok(Self {
            id,
            directory,
            key,
            jwk,
            nonce: None,
        })
    }

    pub fn key_thumbprint(&self) -> Result<String> {
        let canonical =
            nextjson::nextencode(&self.jwk).map_err(|_| anyhow::anyhow!("encode ACME JWK"))?;
        Ok(encode_url(&courierust::courierust_crypto::sha256::sha256(
            &canonical,
        )))
    }

    pub async fn new_order(&mut self, domains: &[String]) -> Result<Order> {
        let identifiers: Vec<_> = domains
            .iter()
            .map(|domain| json!({"type": "dns", "value": domain}))
            .collect();
        let payload = json!({"identifiers": identifiers});
        let response = self
            .signed(&self.directory.new_order.clone(), Some(&payload))
            .await?;
        Ok(Order {
            url: field(&response, "location")?.into(),
            state: response.json()?,
        })
    }

    pub async fn authorization(&mut self, url: &str) -> Result<Authorization> {
        self.signed(url, None).await?.json()
    }

    pub async fn ready(&mut self, url: &str) -> Result<()> {
        self.signed(url, Some(&json!({}))).await?;
        Ok(())
    }

    pub async fn finalize(&mut self, order: &mut Order, csr: &[u8]) -> Result<()> {
        let response = self
            .signed(
                &order.state.finalize,
                Some(&json!({"csr": encode_url(csr)})),
            )
            .await?;
        order.state = response.json()?;
        Ok(())
    }

    pub async fn poll(
        &mut self,
        order: &mut Order,
        target: Status,
        deadline: Duration,
    ) -> Result<()> {
        tokio::time::timeout(deadline, async {
            loop {
                match order.state.status {
                    status if status == target => return Ok(()),
                    Status::Pending if target == Status::Ready => {}
                    Status::Processing | Status::Ready if target == Status::Valid => {}
                    status => bail!("unexpected ACME order status: {status:?}"),
                }
                let response = self.signed(&order.url, None).await?;
                order.state = response.json()?;
                if order.state.status != target {
                    tokio::time::sleep(poll_delay(&response)).await;
                }
            }
        })
        .await
        .context("ACME polling deadline expired")?
    }

    pub async fn certificate(&mut self, order: &Order) -> Result<String> {
        let url = order
            .state
            .certificate
            .as_deref()
            .context("ACME order has no certificate URL")?;
        let response = self.signed(url, None).await?;
        String::from_utf8(response.body).context("ACME certificate chain is not UTF-8 PEM")
    }

    async fn signed(&mut self, url: &str, payload: Option<&Value>) -> Result<Response> {
        let payload = match payload {
            Some(value) => encode_url(
                &nextjson::nextencode(value).map_err(|_| anyhow::anyhow!("encode ACME request"))?,
            ),
            None => String::new(),
        };
        for _ in 0..3 {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => {
                    let response = request(
                        Method::HEAD,
                        &self.directory.new_nonce,
                        &[],
                        "",
                        REQUEST_TIMEOUT,
                    )
                    .await?;
                    ensure!(
                        response.status.is_success(),
                        "ACME nonce request returned {}",
                        response.status
                    );
                    field(&response, "replay-nonce")?.into()
                }
            };
            let is_registration = self.id.is_empty();
            let protected = Protected {
                alg: "ES256",
                jwk: is_registration.then_some(&self.jwk),
                kid: (!is_registration).then_some(self.id.as_str()),
                nonce: &nonce,
                url,
            };
            let protected = encode_url(
                &nextjson::nextencode(&protected)
                    .map_err(|_| anyhow::anyhow!("encode ACME protected header"))?,
            );
            let input = format!("{protected}.{payload}");
            let signature = self
                .key
                .sign(&SystemRandom::new(), input.as_bytes())
                .map_err(|_| anyhow::anyhow!("sign ACME request"))?;
            let envelope = json!({"protected": protected, "payload": &payload, "signature": encode_url(signature.as_ref())});
            let body =
                nextjson::to_string(&envelope).map_err(|_| anyhow::anyhow!("encode ACME JWS"))?;
            let response = request(Method::POST, url, JOSE, &body, REQUEST_TIMEOUT).await?;
            self.nonce = field(&response, "replay-nonce").ok().map(str::to_owned);
            if response.status.is_success() {
                return Ok(response);
            }
            let problem = nextjson::nextdecode::<Value>(&response.body).ok();
            let problem_type = problem
                .as_ref()
                .and_then(|value| value.get("type"))
                .and_then(Value::as_str);
            if response.status.as_u16() == 400
                && problem_type == Some("urn:ietf:params:acme:error:badNonce")
            {
                continue;
            }
            let status = response.status;
            if let Some(code) = problem_type
                .and_then(|value| value.strip_prefix("urn:ietf:params:acme:error:"))
                .filter(|code| code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                bail!("ACME request returned {status} ({code})");
            }
            bail!("ACME request returned {status}");
        }
        bail!("ACME nonce retry limit exceeded")
    }
}

fn field<'a>(response: &'a Response, name: &'static str) -> Result<&'a str> {
    response
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .with_context(|| format!("missing ACME {name} field"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{StatusCode, TEST_HTTP};
    use courierust::courierust_http::header::HeaderMap;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn signs_post_as_get_and_retries_only_with_a_fresh_nonce() {
        let key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        let mut account = Account::new(
            "https://ca.test/account/1".into(),
            Directory {
                new_nonce: "https://ca.test/new-nonce".into(),
                new_account: "https://ca.test/new-account".into(),
                new_order: "https://ca.test/new-order".into(),
            },
            key.as_ref(),
        )
        .unwrap();
        let public = account.key.public_key().as_ref().to_vec();
        let requests = AtomicUsize::new(0);
        let exchange = move |method: &Method, url: &str, body: &[u8]| {
            let step = requests.fetch_add(1, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            let (status, body) = if step == 0 {
                assert_eq!(method, &Method::HEAD);
                assert_eq!(url, "https://ca.test/new-nonce");
                headers.insert("replay-nonce".into(), "bm9uY2Ux".into());
                (StatusCode::OK, Vec::new())
            } else {
                assert_eq!(method, &Method::POST);
                assert_eq!(url, "https://ca.test/order/1");
                let envelope: Value = nextjson::nextdecode(body).unwrap();
                let protected = envelope["protected"].as_str().unwrap();
                let payload = envelope["payload"].as_str().unwrap();
                let signature =
                    decode_url(envelope["signature"].as_str().unwrap().as_bytes()).unwrap();
                assert!(payload.is_empty());
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public)
                    .verify(format!("{protected}.{payload}").as_bytes(), &signature)
                    .unwrap();
                let decoded = decode_url(protected.as_bytes()).unwrap();
                let protected: Value = nextjson::nextdecode(&decoded).unwrap();
                assert_eq!(protected["url"].as_str(), Some(url));
                assert_eq!(protected["kid"].as_str(), Some("https://ca.test/account/1"));
                assert!(protected.get("jwk").is_none());
                if step == 1 {
                    assert_eq!(protected["nonce"].as_str(), Some("bm9uY2Ux"));
                    headers.insert("replay-nonce".into(), "bm9uY2Uy".into());
                    (
                        StatusCode::BAD_REQUEST,
                        br#"{"type":"urn:ietf:params:acme:error:badNonce"}"#.to_vec(),
                    )
                } else {
                    assert_eq!(step, 2);
                    assert_eq!(protected["nonce"].as_str(), Some("bm9uY2Uy"));
                    (StatusCode::OK, Vec::new())
                }
            };
            Ok(Response {
                status,
                headers,
                body,
            })
        };
        TEST_HTTP
            .scope(
                Box::new(exchange),
                account.signed("https://ca.test/order/1", None),
            )
            .await
            .unwrap();
    }
}

fn poll_delay(response: &Response) -> Duration {
    let seconds = field(response, "retry-after")
        .ok()
        .and_then(|value| {
            value.parse::<u64>().ok().or_else(|| {
                let at = jiff::fmt::rfc2822::parse(value).ok()?.timestamp();
                Some(
                    at.as_second()
                        .saturating_sub(jiff::Timestamp::now().as_second())
                        .max(0) as u64,
                )
            })
        })
        .unwrap_or(2);
    Duration::from_secs(seconds.max(1))
}
